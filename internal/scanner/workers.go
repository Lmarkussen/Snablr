package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"

	"snablr/internal/metrics"
)

type ContentLoader func(context.Context, FileMetadata) ([]byte, error)
type JobCallback func(FileMetadata, Evaluation, error)

type Evaluator interface {
	NeedsContent(FileMetadata) bool
	Evaluate(FileMetadata, []byte) Evaluation
}

type ContextEvaluator interface {
	EvaluateContext(context.Context, FileMetadata, []byte) Evaluation
}

// RandomAccessFile is a file read in parts at arbitrary offsets instead of
// loaded whole. Err reports the first transfer error of its reads.
type RandomAccessFile interface {
	io.ReaderAt
	Size() int64
	Err() error
	Close() error
}

// RandomAccessOpener opens a job's file for reads at arbitrary offsets.
type RandomAccessOpener func(context.Context, FileMetadata) (RandomAccessFile, error)

// RandomAccessEvaluator evaluates files that are better read in parts
// (large deployment images) when the job can open them that way.
type RandomAccessEvaluator interface {
	NeedsRandomAccess(FileMetadata) bool
	EvaluateRandomAccess(context.Context, FileMetadata, RandomAccessFile) Evaluation
}

type Logger interface {
	Infof(string, ...any)
	Debugf(string, ...any)
	Warnf(string, ...any)
}

type Job struct {
	Metadata    FileMetadata
	LoadContent ContentLoader
	// OpenRandomAccess, when set, lets the evaluator read the file in parts
	// instead of loading it whole (see RandomAccessEvaluator).
	OpenRandomAccess RandomAccessOpener
	OnComplete       JobCallback
	// Findings, when set, are written as they are: the job reads and
	// evaluates nothing. Share-level results (such as sensitive folder
	// summaries) use it so they reach the sink through the same collector
	// as every file finding.
	Findings []Finding
}

type Result struct {
	Metadata   FileMetadata
	Evaluation Evaluation
	Err        error
	// onComplete is invoked by the collector only after the result's findings
	// were handed to the sink, so a file is never recorded as completed while
	// its findings can still be dropped by cancellation.
	onComplete JobCallback
}

type WorkerPool struct {
	processor      Evaluator
	sink           FindingSink
	logger         Logger
	recorder       metrics.Recorder
	workers        int
	validationMode bool
}

func ResolveWorkerCount(requested int) int {
	if requested > 0 {
		return requested
	}
	workers := runtime.GOMAXPROCS(0) * 4
	switch {
	case workers < 4:
		return 4
	case workers > 64:
		return 64
	default:
		return workers
	}
}

func NewWorkerPool(processor Evaluator, sink FindingSink, logger Logger, recorder metrics.Recorder, workers int) *WorkerPool {
	workers = ResolveWorkerCount(workers)

	return &WorkerPool{
		processor:      processor,
		sink:           sink,
		logger:         logger,
		recorder:       recorder,
		workers:        workers,
		validationMode: evaluatorValidationMode(processor),
	}
}

func (p *WorkerPool) Scan(ctx context.Context, jobs <-chan Job) error {
	if p == nil || p.processor == nil {
		return fmt.Errorf("worker pool requires a file processor")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan Result, p.workers)
	var workerWG sync.WaitGroup

	for i := 0; i < p.workers; i++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			p.runWorker(runCtx, jobs, results)
		}()
	}

	done := make(chan struct{})
	var collectErr error
	go func() {
		defer close(done)
		collectErr = p.collectResults(runCtx, results)
		if collectErr != nil {
			cancel()
		}
	}()

	workerWG.Wait()
	close(results)
	<-done

	if collectErr != nil {
		return collectErr
	}
	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func (p *WorkerPool) runWorker(ctx context.Context, jobs <-chan Job, results chan<- Result) {
	for {
		select {
		case <-ctx.Done():
			return
		case job, ok := <-jobs:
			if !ok {
				return
			}

			result := p.processJob(ctx, job)
			select {
			case <-ctx.Done():
				return
			case results <- result:
			}
		}
	}
}

func (p *WorkerPool) processJob(ctx context.Context, job Job) (result Result) {
	meta := job.Metadata.Normalized()
	result = Result{Metadata: meta, onComplete: job.OnComplete}
	if len(job.Findings) > 0 {
		result.Evaluation = Evaluation{Findings: job.Findings}
		if p.recorder != nil {
			p.recorder.AddMatchesFound(len(job.Findings))
		}
		return result
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err := fmt.Errorf("scanner worker panic for %s: %v", meta.FilePath, recovered)
			p.logError("%v", err)
			p.recordReadError(meta, err)
			result.Evaluation = Evaluation{
				Skipped:    true,
				SkipReason: "worker panic recovered",
			}
			result.Err = err
		}
	}()

	var content []byte
	var err error

	if meta.BundleDependency {
		if p.recorder != nil {
			p.recorder.IncDependencyReload()
		}
	} else {
		p.recordFile(meta)
	}

	randomAccess, _ := p.processor.(RandomAccessEvaluator)
	var file RandomAccessFile
	if randomAccess != nil && job.OpenRandomAccess != nil && randomAccess.NeedsRandomAccess(meta) {
		file, err = job.OpenRandomAccess(ctx, meta)
		if err != nil {
			file = nil
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				p.logError("open failed for %s: %v", meta.FilePath, err)
				p.recordReadError(meta, err)
			}
		}
	} else if p.processor.NeedsContent(meta) {
		if job.LoadContent == nil {
			err = fmt.Errorf("content loader is required for %s", meta.FilePath)
			p.logError("%v", err)
			p.recordReadError(meta, err)
		} else {
			content, err = job.LoadContent(ctx, meta)
			if err != nil {
				if len(content) == 0 && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					p.logError("read failed for %s: %v", meta.FilePath, err)
					p.recordReadError(meta, err)
				} else if len(content) > 0 {
					// The SMB layer delivered the file's bytes and then reported a
					// trailing status (for example at end-of-file). The delivered
					// content is real and must still be analyzed; only count the
					// read when bytes were produced.
					if p.recorder != nil && !meta.BundleDependency {
						p.recorder.IncFilesRead()
					}
				}
			} else if p.recorder != nil && !meta.BundleDependency {
				p.recorder.IncFilesRead()
			}
		}
	}

	if file != nil {
		result.Evaluation = randomAccess.EvaluateRandomAccess(ctx, meta, file)
		_ = file.Close()
		if readErr := file.Err(); readErr != nil {
			// A transfer failure leaves the file unfinished, so it is
			// scanned again on resume.
			err = readErr
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				p.logError("read failed for %s: %v", meta.FilePath, err)
				p.recordReadError(meta, err)
			}
		} else if p.recorder != nil && !meta.BundleDependency {
			p.recorder.IncFilesRead()
		}
	} else if evaluator, ok := p.processor.(ContextEvaluator); ok {
		result.Evaluation = evaluator.EvaluateContext(ctx, meta, content)
	} else {
		result.Evaluation = p.processor.Evaluate(meta, content)
	}
	evaluation := result.Evaluation
	if evaluation.Skipped {
		p.logSkip(meta, evaluation.SkipReason)
	}
	if p.recorder != nil && len(evaluation.Findings) > 0 {
		p.recorder.AddMatchesFound(len(evaluation.Findings))
	}
	if err == nil && ctx.Err() != nil {
		// Cancellation may have cut the evaluation short (for example inside an
		// archive or WIM image). Keep any findings, but report the file as
		// interrupted so it is not recorded as completed and is rescanned on
		// resume.
		err = ctx.Err()
	}
	for _, binary := range evaluation.BinaryArtifacts {
		_ = binary.Close()
	}
	if evaluation.Cleanup != nil {
		_ = evaluation.Cleanup()
	}

	result.Evaluation = evaluation
	result.Err = err
	return result
}

func (p *WorkerPool) collectResults(ctx context.Context, results <-chan Result) error {
	for {
		select {
		case <-ctx.Done():
			if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case result, ok := <-results:
			if !ok {
				return nil
			}
			if p.sink != nil {
				for _, finding := range result.Evaluation.Findings {
					if err := p.sink.WriteFinding(finding); err != nil {
						return err
					}
				}
			}
			if result.onComplete != nil {
				p.invokeCompletion(result.onComplete, result.Metadata, result.Evaluation, result.Err)
			}
		}
	}
}

func (p *WorkerPool) logSkip(meta FileMetadata, reason string) {
	if p.recorder != nil {
		p.recorder.IncFilesSkipped()
	}
	if observer, ok := p.sink.(ScanObserver); ok {
		observer.RecordSkip(meta, reason)
	}
	if p.logger == nil {
		return
	}
	if p.validationMode {
		if reason == "" {
			p.logger.Infof("validation: skipped %s", meta.FilePath)
			return
		}
		p.logger.Infof("validation: skipped %s reason=%s", meta.FilePath, reason)
		return
	}
	if reason == "" {
		p.logger.Debugf("skipped %s", meta.FilePath)
		return
	}
	p.logger.Debugf("skipped %s: %s", meta.FilePath, reason)
}

func evaluatorValidationMode(processor Evaluator) bool {
	if processor == nil {
		return false
	}
	type validationModeProvider interface {
		ValidationMode() bool
	}
	provider, ok := processor.(validationModeProvider)
	return ok && provider.ValidationMode()
}

func (p *WorkerPool) logError(format string, args ...any) {
	if p.logger == nil {
		return
	}
	p.logger.Warnf(format, args...)
}

func (p *WorkerPool) recordFile(meta FileMetadata) {
	if p.recorder != nil {
		p.recorder.IncFilesVisited()
	}
	if observer, ok := p.sink.(ScanObserver); ok {
		observer.RecordFile(meta)
	}
}

func (p *WorkerPool) recordReadError(meta FileMetadata, err error) {
	if observer, ok := p.sink.(ScanObserver); ok {
		observer.RecordReadError(meta, err)
	}
}

func (p *WorkerPool) invokeCompletion(cb JobCallback, meta FileMetadata, evaluation Evaluation, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			p.logError("job completion callback panic for %s: %v", meta.FilePath, recovered)
		}
	}()
	cb(meta, evaluation, err)
}
