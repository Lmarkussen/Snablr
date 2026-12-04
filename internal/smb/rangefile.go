package smb

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/hirochachacha/go-smb2"
)

// rangeReadPiece is the largest single request of a RangeFile read; the idle
// watchdog restarts after each piece.
const rangeReadPiece = 1 << 20

// RangeFile is a remote file opened for reads at arbitrary offsets, used to
// read parts of large container files (deployment images) without
// transferring them whole. It holds its tree connection and an idle watchdog
// until Close. It is used from one goroutine.
type RangeFile struct {
	client   *Client
	share    string
	path     string
	fs       *smb2.Share
	cached   bool
	file     *smb2.File
	watchdog *idleWatchdog
	size     int64
	err      error
}

// OpenRangeFile opens path on share for reads at arbitrary offsets.
func (c *Client) OpenRangeFile(share, path string) (*RangeFile, error) {
	if err := c.pace(); err != nil {
		return nil, fmt.Errorf("open %s on %s: %w", path, share, err)
	}
	watchdog, err := c.operationWatchdog()
	if err != nil {
		return nil, fmt.Errorf("open %s on %s: %w", path, share, err)
	}
	fs, cached, err := c.readShare(share)
	if err != nil {
		watchdog.stop()
		return nil, err
	}
	file, err := fs.WithContext(watchdog.ctx).Open(path)
	if err != nil {
		if !cached {
			closeShare(fs)
		}
		if readShareUnusable(err) {
			c.forgetReadShare(share, fs)
		}
		watchdog.stop()
		if os.IsPermission(err) {
			return nil, fmt.Errorf("open %s on %s: %w", path, share, os.ErrPermission)
		}
		return nil, fmt.Errorf("open %s on %s: %w", path, share, c.observe(err))
	}
	watchdog.touch()
	info := file.OpenStat()
	if info.IsDir() {
		_ = file.Close()
		if !cached {
			closeShare(fs)
		}
		watchdog.stop()
		return nil, fmt.Errorf("%s on %s %w", path, share, errIsDirectory)
	}
	return &RangeFile{client: c, share: share, path: path, fs: fs, cached: cached, file: file, watchdog: watchdog, size: info.Size()}, nil
}

// Size is the file size reported when it was opened.
func (f *RangeFile) Size() int64 { return f.size }

// Err is the first transfer error of a read, if any.
func (f *RangeFile) Err() error { return f.err }

// ReadAt reads len(p) bytes at off. Unlike the underlying SMB file it
// reports io.ErrUnexpectedEOF when the file ends early.
func (f *RangeFile) ReadAt(p []byte, off int64) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if off < 0 || off+int64(len(p)) > f.size {
		return 0, io.ErrUnexpectedEOF
	}
	read := 0
	for read < len(p) {
		end := read + rangeReadPiece
		if end > len(p) {
			end = len(p)
		}
		n, err := f.file.ReadAt(p[read:end], off+int64(read))
		if n > 0 {
			f.watchdog.touch()
		}
		read += n
		if err != nil && !(errors.Is(err, io.EOF) && read == len(p)) {
			if errors.Is(err, io.EOF) {
				return read, io.ErrUnexpectedEOF
			}
			f.err = fmt.Errorf("read %s on %s: %w", f.path, f.share, f.client.observe(err))
			return read, f.err
		}
		if n == 0 {
			return read, io.ErrUnexpectedEOF
		}
	}
	_ = f.client.observe(nil)
	return read, nil
}

// Close closes the file and releases its tree connection and watchdog.
func (f *RangeFile) Close() error {
	err := f.file.Close()
	if !f.cached {
		closeShare(f.fs)
	} else if f.err != nil && readShareUnusable(f.err) {
		f.client.forgetReadShare(f.share, f.fs)
	}
	f.watchdog.stop()
	return err
}
