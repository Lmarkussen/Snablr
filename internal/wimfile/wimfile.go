// Package wimfile reads files out of a Windows Imaging (WIM) archive through
// an io.ReaderAt, touching only the header, the lookup table, an image's
// metadata and the resources of the files asked for. A multi-hundred
// megabyte boot image can be searched for its Bootstrap.ini with a few
// megabytes of reads.
//
// Supported: XPRESS, LZX and uncompressed resources of non-solid WIMs.
// Not supported: LZMS and solid resources (ESD files), split (SWM) images.
// Every file read is checked against its SHA-1 from the image.
package wimfile

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
)

var (
	ErrNotWIM      = errors.New("wim: not a WIM image")
	ErrUnsupported = errors.New("wim: unsupported WIM feature")
	ErrCorrupt     = errors.New("wim: corrupt WIM image")
	ErrTooLarge    = errors.New("wim: resource exceeds the configured limit")
)

const (
	headerSize = 208

	headerFlagCompression = 0x00000002
	headerFlagSpanned     = 0x00000008
	compressXpress        = 0x00020000
	compressLZX           = 0x00040000
	compressLZMS          = 0x00080000
	compressXpress2       = 0x00200000

	resFlagMetadata   = 0x02
	resFlagCompressed = 0x04
	resFlagSpanned    = 0x08
	resFlagSolid      = 0x10

	lookupEntrySize = 50

	attrDirectory    = 0x10
	attrReparsePoint = 0x400

	defaultChunkSize = 32768
)

type compression int

const (
	compressionNone compression = iota
	compressionXpress
	compressionLZX
)

type resource struct {
	sizeInWIM    int64
	flags        byte
	offset       int64
	originalSize int64
}

func parseResource(b []byte) resource {
	packed := binary.LittleEndian.Uint64(b[0:8])
	return resource{
		sizeInWIM:    int64(packed & 0x00ffffffffffffff),
		flags:        byte(packed >> 56),
		offset:       int64(binary.LittleEndian.Uint64(b[8:16])),
		originalSize: int64(binary.LittleEndian.Uint64(b[16:24])),
	}
}

// Options bound what one Reader may read and hold in memory.
type Options struct {
	// MaxMetadataBytes caps the uncompressed size of an image's metadata
	// (its directory tree). Zero means 256 MiB.
	MaxMetadataBytes int64
	// MaxLookupBytes caps the size of the lookup table. Zero means 64 MiB.
	MaxLookupBytes int64
}

// Reader reads one WIM image file.
type Reader struct {
	r           io.ReaderAt
	size        int64
	opts        Options
	compression compression
	chunkSize   int
	imageCount  int
	metadata    []resource
	streams     map[[20]byte]resource
}

// File is a regular file in an image.
type File struct {
	Path string // "/Windows/System32/config/SAM", as stored in the image
	Size int64
	hash [20]byte
}

// Open reads the header and lookup table of the WIM in r.
func Open(r io.ReaderAt, size int64, opts Options) (*Reader, error) {
	if opts.MaxMetadataBytes <= 0 {
		opts.MaxMetadataBytes = 256 << 20
	}
	if opts.MaxLookupBytes <= 0 {
		opts.MaxLookupBytes = 64 << 20
	}
	if size < headerSize {
		return nil, ErrNotWIM
	}
	header := make([]byte, headerSize)
	if _, err := r.ReadAt(header, 0); err != nil {
		return nil, fmt.Errorf("wim: read header: %w", err)
	}
	if !bytes.Equal(header[0:8], []byte("MSWIM\x00\x00\x00")) {
		if bytes.Equal(header[0:8], []byte("WLPWM\x00\x00\x00")) {
			return nil, fmt.Errorf("%w: pipable WIM", ErrUnsupported)
		}
		return nil, ErrNotWIM
	}
	flags := binary.LittleEndian.Uint32(header[16:20])
	w := &Reader{r: r, size: size, opts: opts, chunkSize: int(binary.LittleEndian.Uint32(header[20:24]))}
	if flags&headerFlagSpanned != 0 || binary.LittleEndian.Uint16(header[42:44]) > 1 {
		return nil, fmt.Errorf("%w: split WIM", ErrUnsupported)
	}
	switch {
	case flags&headerFlagCompression == 0:
		w.compression = compressionNone
	case flags&compressXpress != 0:
		w.compression = compressionXpress
	case flags&compressLZX != 0:
		w.compression = compressionLZX
	case flags&(compressLZMS|compressXpress2) != 0:
		return nil, fmt.Errorf("%w: LZMS compression", ErrUnsupported)
	default:
		return nil, fmt.Errorf("%w: unknown compression flags %#x", ErrUnsupported, flags)
	}
	if w.chunkSize == 0 {
		w.chunkSize = defaultChunkSize
	}
	if w.chunkSize < 4096 || w.chunkSize > 1<<21 || w.chunkSize&(w.chunkSize-1) != 0 ||
		(w.compression == compressionXpress && w.chunkSize > 65536) {
		return nil, fmt.Errorf("%w: chunk size %d", ErrUnsupported, w.chunkSize)
	}
	w.imageCount = int(binary.LittleEndian.Uint32(header[44:48]))

	lookup := parseResource(header[48:72])
	if lookup.originalSize > opts.MaxLookupBytes {
		return nil, ErrTooLarge
	}
	table, err := w.readResource(lookup, opts.MaxLookupBytes)
	if err != nil {
		return nil, fmt.Errorf("wim: read lookup table: %w", err)
	}
	w.streams = make(map[[20]byte]resource, len(table)/lookupEntrySize)
	for off := 0; off+lookupEntrySize <= len(table); off += lookupEntrySize {
		entry := table[off : off+lookupEntrySize]
		res := parseResource(entry[0:24])
		if res.flags&resFlagMetadata != 0 {
			w.metadata = append(w.metadata, res)
			continue
		}
		var hash [20]byte
		copy(hash[:], entry[30:50])
		w.streams[hash] = res
	}
	if w.imageCount > len(w.metadata) {
		w.imageCount = len(w.metadata)
	}
	return w, nil
}

// ImageCount is the number of images in the WIM.
func (w *Reader) ImageCount() int { return w.imageCount }

// readResource reads and decompresses a whole resource.
func (w *Reader) readResource(res resource, max int64) ([]byte, error) {
	if res.flags&(resFlagSolid|resFlagSpanned) != 0 {
		return nil, fmt.Errorf("%w: solid or spanned resource", ErrUnsupported)
	}
	if res.originalSize < 0 || res.sizeInWIM < 0 || res.offset < 0 || res.offset+res.sizeInWIM > w.size {
		return nil, ErrCorrupt
	}
	if max > 0 && res.originalSize > max {
		return nil, ErrTooLarge
	}
	if res.originalSize == 0 {
		return []byte{}, nil
	}
	raw := make([]byte, res.sizeInWIM)
	if _, err := w.r.ReadAt(raw, res.offset); err != nil {
		return nil, err
	}
	if res.flags&resFlagCompressed == 0 || w.compression == compressionNone {
		if res.sizeInWIM != res.originalSize {
			return nil, ErrCorrupt
		}
		return raw, nil
	}

	chunks := int((res.originalSize + int64(w.chunkSize) - 1) / int64(w.chunkSize))
	entrySize := 4
	if res.originalSize > 0xffffffff {
		entrySize = 8
	}
	tableSize := (chunks - 1) * entrySize
	if tableSize > len(raw) {
		return nil, ErrCorrupt
	}
	starts := make([]int, chunks+1)
	for i := 1; i < chunks; i++ {
		entry := raw[(i-1)*entrySize:]
		if entrySize == 4 {
			starts[i] = int(binary.LittleEndian.Uint32(entry))
		} else {
			starts[i] = int(binary.LittleEndian.Uint64(entry))
		}
	}
	data := raw[tableSize:]
	starts[chunks] = len(data)

	out := make([]byte, 0, res.originalSize)
	for i := 0; i < chunks; i++ {
		begin, end := starts[i], starts[i+1]
		if begin < 0 || end < begin || end > len(data) {
			return nil, ErrCorrupt
		}
		want := w.chunkSize
		if remaining := int(res.originalSize) - len(out); remaining < want {
			want = remaining
		}
		chunk := data[begin:end]
		if len(chunk) == want {
			out = append(out, chunk...)
			continue
		}
		var plain []byte
		var err error
		switch w.compression {
		case compressionXpress:
			plain, err = decompressXpress(chunk, want)
		case compressionLZX:
			plain, err = decompressLZX(chunk, want, w.chunkSize)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: chunk %d: %v", ErrCorrupt, i, err)
		}
		if len(plain) != want {
			return nil, ErrCorrupt
		}
		out = append(out, plain...)
	}
	return out, nil
}

// Files lists the regular files of an image (1-based index), with their
// paths as stored in the image. Directories, reparse points and alternate
// data streams are left out.
func (w *Reader) Files(image int) ([]File, error) {
	if image < 1 || image > w.imageCount {
		return nil, fmt.Errorf("wim: no image %d", image)
	}
	meta, err := w.readResource(w.metadata[image-1], w.opts.MaxMetadataBytes)
	if err != nil {
		return nil, fmt.Errorf("wim: read image %d metadata: %w", image, err)
	}
	if len(meta) < 8 {
		return nil, ErrCorrupt
	}
	securityLength := int64(binary.LittleEndian.Uint32(meta[0:4]))
	if securityLength < 8 {
		securityLength = 8
	}
	rootOffset := (securityLength + 7) &^ 7
	root, ok := parseDentry(meta, rootOffset)
	if !ok {
		return nil, ErrCorrupt
	}

	var files []File
	type dir struct {
		offset int64
		path   string
	}
	queue := []dir{{offset: root.subdir, path: ""}}
	visited := map[int64]bool{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if current.offset == 0 || visited[current.offset] {
			continue
		}
		visited[current.offset] = true
		for offset := current.offset; ; {
			entry, ok := parseDentry(meta, offset)
			if !ok {
				return nil, ErrCorrupt
			}
			if entry.length == 0 {
				break
			}
			full := current.path + "/" + entry.name
			switch {
			case entry.attributes&attrDirectory != 0:
				if entry.attributes&attrReparsePoint == 0 {
					queue = append(queue, dir{offset: entry.subdir, path: full})
				}
			case entry.attributes&attrReparsePoint != 0:
			default:
				file := File{Path: full, hash: entry.hash}
				if res, ok := w.streams[entry.hash]; ok {
					file.Size = res.originalSize
				}
				files = append(files, file)
			}
			offset = entry.next
		}
	}
	return files, nil
}

type dentry struct {
	length     int64
	attributes uint32
	subdir     int64
	hash       [20]byte
	name       string
	next       int64
}

// parseDentry reads the directory entry at offset. An entry whose length is
// 8 or less ends a directory (length 0 is returned for it).
func parseDentry(meta []byte, offset int64) (dentry, bool) {
	if offset < 0 || offset+8 > int64(len(meta)) {
		return dentry{}, false
	}
	length := int64(binary.LittleEndian.Uint64(meta[offset:]))
	if length <= 8 {
		return dentry{}, true
	}
	const fixed = 102
	if length < fixed || offset+length > int64(len(meta)) {
		return dentry{}, false
	}
	b := meta[offset : offset+length]
	entry := dentry{
		length:     length,
		attributes: binary.LittleEndian.Uint32(b[8:12]),
		subdir:     int64(binary.LittleEndian.Uint64(b[16:24])),
	}
	copy(entry.hash[:], b[64:84])
	extraStreams := int(binary.LittleEndian.Uint16(b[96:98]))
	nameBytes := int(binary.LittleEndian.Uint16(b[100:102]))
	if fixed+nameBytes > len(b) || nameBytes%2 != 0 {
		return dentry{}, false
	}
	units := make([]uint16, nameBytes/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[fixed+2*i:])
	}
	entry.name = string(utf16.Decode(units))

	next := offset + (length+7)&^7
	var zero [20]byte
	for i := 0; i < extraStreams; i++ {
		if next+8 > int64(len(meta)) {
			return dentry{}, false
		}
		streamLength := int64(binary.LittleEndian.Uint64(meta[next:]))
		if streamLength < 38 || next+streamLength > int64(len(meta)) {
			return dentry{}, false
		}
		stream := meta[next : next+streamLength]
		// Newer images keep the unnamed data stream as an extra stream with
		// an empty name and leave the entry's own hash zero.
		if binary.LittleEndian.Uint16(stream[36:38]) == 0 && entry.hash == zero {
			copy(entry.hash[:], stream[16:36])
		}
		next += (streamLength + 7) &^ 7
	}
	entry.next = next
	return entry, true
}

// ReadFile returns the contents of a file, at most max bytes (zero: no
// limit). The data is checked against the file's SHA-1.
func (w *Reader) ReadFile(file File, max int64) ([]byte, error) {
	var zero [20]byte
	if file.hash == zero {
		return []byte{}, nil
	}
	res, ok := w.streams[file.hash]
	if !ok {
		return nil, fmt.Errorf("%w: no stream for %s", ErrCorrupt, file.Path)
	}
	data, err := w.readResource(res, max)
	if err != nil {
		return nil, err
	}
	if sha1.Sum(data) != file.hash {
		return nil, fmt.Errorf("%w: checksum mismatch for %s", ErrCorrupt, file.Path)
	}
	return data, nil
}
