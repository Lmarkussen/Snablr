package wiminspect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"snablr/internal/artifact"
	"snablr/internal/wimfile"
)

// ErrReadBudget reports that reading a deployment image in place would take
// more than MaxDeploymentReadBytes.
var ErrReadBudget = errors.New("wim read budget exhausted")

// InspectReaderAt inspects a WIM in place through r, which is typically a
// remote file: only the header, lookup table, image metadata and the
// targeted members are read, at most opts.MaxDeploymentReadBytes bytes in
// all. It is used for deployment images that are not read whole, and needs
// no external tools.
func InspectReaderAt(ctx context.Context, r io.ReaderAt, size int64, opts Options, origin artifact.Origin) (Result, error) {
	opts = withDefaults(opts)
	budget := &budgetReaderAt{ctx: ctx, r: r, left: opts.MaxDeploymentReadBytes}
	image, err := wimfile.Open(budget, size, wimfile.Options{})
	if err != nil {
		return Result{}, nativeError(err)
	}
	run := &nativeRunner{image: image, files: map[int][]wimfile.File{}, maxFile: nativeMaxFile(opts)}
	keep := false
	result, err := inspectImages(ctx, run, "", opts, origin, func() error { return nil }, &keep)
	if err != nil {
		return Result{}, nativeError(err)
	}
	return result, nil
}

func nativeError(err error) error {
	if errors.Is(err, ErrReadBudget) {
		return err
	}
	return fmt.Errorf("in-place wim read: %w", err)
}

// nativeMaxFile is the largest member worth decompressing: the larger of
// the text member limit and the binary artifact limits in use.
func nativeMaxFile(opts Options) int64 {
	max := opts.MaxMemberBytes
	if !opts.DeploymentTextOnly {
		for _, limit := range []int64{opts.MaxSAMBytes, opts.MaxSYSTEMBytes, opts.MaxSECURITYBytes, opts.MaxNTDSBytes} {
			if limit > max {
				max = limit
			}
		}
	}
	return max
}

// budgetReaderAt fails reads once the budget is spent and stops on
// cancellation between reads.
type budgetReaderAt struct {
	ctx  context.Context
	r    io.ReaderAt
	mu   sync.Mutex
	left int64
}

func (b *budgetReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	b.mu.Lock()
	if b.left > 0 && int64(len(p)) > b.left {
		b.mu.Unlock()
		return 0, ErrReadBudget
	}
	if b.left > 0 {
		b.left -= int64(len(p))
	}
	b.mu.Unlock()
	return b.r.ReadAt(p, off)
}

// nativeRunner answers the wimlib-imagex questions from wimfile.
type nativeRunner struct {
	image   *wimfile.Reader
	files   map[int][]wimfile.File
	maxFile int64
}

func (n *nativeRunner) LookPath(string) (string, error) { return "", nil }

func (n *nativeRunner) ListImages(context.Context, string) ([]int, error) {
	images := make([]int, n.image.ImageCount())
	for i := range images {
		images[i] = i + 1
	}
	return images, nil
}

func (n *nativeRunner) imageFiles(image int) ([]wimfile.File, error) {
	if files, ok := n.files[image]; ok {
		return files, nil
	}
	files, err := n.image.Files(image)
	if err != nil {
		return nil, err
	}
	n.files[image] = files
	return files, nil
}

func (n *nativeRunner) ListPaths(_ context.Context, _ string, image int) ([]string, error) {
	files, err := n.imageFiles(image)
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(files))
	for i, file := range files {
		paths[i] = file.Path
	}
	return paths, nil
}

func (n *nativeRunner) ExtractFile(ctx context.Context, _ string, image int, memberPath string, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	files, err := n.imageFiles(image)
	if err != nil {
		return err
	}
	want := normalizeWIMPath(memberPath)
	for _, file := range files {
		if normalizeWIMPath(file.Path) != want {
			continue
		}
		if n.maxFile > 0 && file.Size > n.maxFile {
			return artifact.ErrTooLarge
		}
		data, err := n.image.ReadFile(file, n.maxFile)
		if err != nil {
			return err
		}
		_, err = dst.Write(data)
		return err
	}
	return fmt.Errorf("wim member %s not found", memberPath)
}
