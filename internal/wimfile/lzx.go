package wimfile

import (
	"encoding/binary"
	"errors"
)

var errBadLZX = errors.New("wim: corrupt LZX data")

// LZX as used in WIM resources: every chunk is compressed on its own (window
// = chunk size, recent offsets and code lengths start fresh), there is no
// stream header, and x86 call translation is always on with the fixed file
// size 12000000.
const (
	lzxNumChars          = 256
	lzxLenCodeSymbols    = 249
	lzxPrecodeSymbols    = 20
	lzxAlignedSymbols    = 8
	lzxMinMatch          = 2
	lzxDefaultBlockSize  = 32768
	lzxWIMMagicFileSize  = 12000000
	lzxMaxCodeLen        = 16
	lzxLensOverrunMargin = 64
)

var lzxBlockTypes = struct{ verbatim, aligned, uncompressed int }{1, 2, 3}

// lzxOffsetSlots is the number of offset slots for window sizes 2^15..2^21.
var lzxOffsetSlots = map[uint]int{15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

var lzxSlotBase, lzxSlotExtra = func() ([51]uint32, [51]uint) {
	var base [51]uint32
	var extra [51]uint
	for slot := 0; slot < 51; slot++ {
		if slot >= 4 {
			extra[slot] = uint(slot/2 - 1)
			if extra[slot] > 17 {
				extra[slot] = 17
			}
		}
		if slot > 0 {
			base[slot] = base[slot-1] + 1<<extra[slot-1]
		}
	}
	return base, extra
}()

// lzxBits reads LZX's bitstream: 16-bit little-endian words, each read most
// significant bit first. Reads past the end yield zero bits; a corrupt
// stream is caught by the output length and the stream hash instead.
type lzxBits struct {
	in       []byte
	start    int // where this run of the bitstream began
	pos      int // next unread byte
	buf      uint64
	n        uint // valid bits at the top of buf
	consumed int  // bits consumed since the last re-alignment
	overrun  int
}

func (b *lzxBits) fill(k uint) {
	for b.n < k {
		var word uint64
		if b.pos+2 <= len(b.in) {
			word = uint64(binary.LittleEndian.Uint16(b.in[b.pos:]))
		} else {
			b.overrun++
		}
		b.pos += 2
		b.buf |= word << (64 - 16 - b.n)
		b.n += 16
	}
}

func (b *lzxBits) peek16() uint32 {
	b.fill(16)
	return uint32(b.buf >> 48)
}

func (b *lzxBits) skip(k uint) {
	b.buf <<= k
	b.n -= k
	b.consumed += int(k)
}

func (b *lzxBits) read(k uint) uint32 {
	if k == 0 {
		return 0
	}
	if k > 16 {
		high := b.read(k - 16)
		return high<<16 | b.read(16)
	}
	b.fill(k)
	value := uint32(b.buf >> (64 - k))
	b.skip(k)
	return value
}

// alignToBytes moves to the byte stream after the current 16-bit word for
// an uncompressed block: the rest of a partly read word is padding, and a
// whole word is padding when the stream is already on a word boundary.
func (b *lzxBits) alignToBytes() int {
	words := b.consumed/16 + 1
	return b.start + words*2
}

func (b *lzxBits) decode(h *huffman) (uint16, error) {
	symbol, length, err := h.decode(b.peek16(), 16)
	if err != nil {
		return 0, err
	}
	b.skip(length)
	return symbol, nil
}

// readLens reads code lengths for lens[start:end] as deltas from their
// previous values, through a precode. Runs may write past end, as in the
// reference decoder; the slice has room for that.
func (b *lzxBits) readLens(lens []uint8, start, end int) error {
	precodeLens := make([]uint8, lzxPrecodeSymbols)
	for i := range precodeLens {
		precodeLens[i] = uint8(b.read(4))
	}
	precode, err := newHuffman(precodeLens, lzxMaxCodeLen)
	if err != nil {
		return err
	}
	delta := func(old uint8, presym uint16) uint8 {
		value := int(old) - int(presym)
		if value < 0 {
			value += 17
		}
		return uint8(value)
	}
	for i := start; i < end; {
		presym, err := b.decode(precode)
		if err != nil {
			return err
		}
		if presym < 17 {
			lens[i] = delta(lens[i], presym)
			i++
			continue
		}
		var run int
		var value uint8
		switch presym {
		case 17:
			run = 4 + int(b.read(4))
		case 18:
			run = 20 + int(b.read(5))
		default:
			run = 4 + int(b.read(1))
			next, err := b.decode(precode)
			if err != nil {
				return err
			}
			if next > 17 {
				return errBadLZX
			}
			value = delta(lens[i], next)
		}
		if i+run > len(lens) {
			return errBadLZX
		}
		for ; run > 0; run-- {
			lens[i] = value
			i++
		}
	}
	return nil
}

// decompressLZX decodes one WIM LZX chunk into exactly outSize bytes.
// chunkSize is the resource's chunk size, which sets the window.
func decompressLZX(in []byte, outSize int, chunkSize int) ([]byte, error) {
	order := uint(15)
	for 1<<order < chunkSize {
		order++
	}
	slots, ok := lzxOffsetSlots[order]
	if !ok || outSize > 1<<order {
		return nil, errBadLZX
	}
	numMain := lzxNumChars + 8*slots
	mainLens := make([]uint8, numMain+lzxLensOverrunMargin)
	lenLens := make([]uint8, lzxLenCodeSymbols+lzxLensOverrunMargin)
	alignedLens := make([]uint8, lzxAlignedSymbols)
	recent := [3]uint32{1, 1, 1}

	out := make([]byte, 0, outSize)
	bits := &lzxBits{in: in}
	for len(out) < outSize {
		if bits.overrun > 2 {
			return nil, errBadLZX
		}
		blockType := int(bits.read(3))
		blockSize := lzxDefaultBlockSize
		if bits.read(1) == 0 {
			blockSize = int(bits.read(16))
			if order >= 16 {
				blockSize = blockSize<<8 | int(bits.read(8))
			}
		}
		if blockSize == 0 || len(out)+blockSize > outSize {
			// The last block may claim more than the chunk holds.
			blockSize = outSize - len(out)
		}

		if blockType == lzxBlockTypes.uncompressed {
			pos := bits.alignToBytes()
			if pos+12 > len(in) {
				return nil, errBadLZX
			}
			for i := range recent {
				recent[i] = binary.LittleEndian.Uint32(in[pos+4*i:])
				if recent[i] == 0 {
					return nil, errBadLZX
				}
			}
			pos += 12
			if pos+blockSize > len(in) {
				return nil, errBadLZX
			}
			out = append(out, in[pos:pos+blockSize]...)
			pos += blockSize
			if blockSize%2 == 1 {
				pos++
			}
			if pos > len(in) {
				pos = len(in)
			}
			bits = &lzxBits{in: in, start: pos, pos: pos}
			continue
		}
		if blockType != lzxBlockTypes.verbatim && blockType != lzxBlockTypes.aligned {
			return nil, errBadLZX
		}
		var alignedCode *huffman
		if blockType == lzxBlockTypes.aligned {
			for i := range alignedLens {
				alignedLens[i] = uint8(bits.read(3))
			}
			var err error
			if alignedCode, err = newHuffman(alignedLens, 7); err != nil {
				return nil, err
			}
		}
		if err := bits.readLens(mainLens, 0, lzxNumChars); err != nil {
			return nil, err
		}
		if err := bits.readLens(mainLens, lzxNumChars, numMain); err != nil {
			return nil, err
		}
		if err := bits.readLens(lenLens, 0, lzxLenCodeSymbols); err != nil {
			return nil, err
		}
		mainCode, err := newHuffman(mainLens[:numMain], lzxMaxCodeLen)
		if err != nil {
			return nil, err
		}
		lenCode, err := newHuffman(lenLens[:lzxLenCodeSymbols], lzxMaxCodeLen)
		if err != nil {
			return nil, err
		}

		blockEnd := len(out) + blockSize
		for len(out) < blockEnd {
			if bits.overrun > 2 {
				return nil, errBadLZX
			}
			symbol, err := bits.decode(mainCode)
			if err != nil {
				return nil, err
			}
			if symbol < lzxNumChars {
				out = append(out, byte(symbol))
				continue
			}
			symbol -= lzxNumChars
			matchLen := int(symbol & 7)
			slot := int(symbol >> 3)
			if matchLen == 7 {
				extraLen, err := bits.decode(lenCode)
				if err != nil {
					return nil, err
				}
				matchLen += int(extraLen)
			}
			matchLen += lzxMinMatch

			var offset uint32
			switch slot {
			case 0:
				offset = recent[0]
			case 1:
				recent[0], recent[1] = recent[1], recent[0]
				offset = recent[0]
			case 2:
				recent[0], recent[2] = recent[2], recent[0]
				offset = recent[0]
			default:
				extra := lzxSlotExtra[slot]
				formatted := lzxSlotBase[slot]
				if alignedCode != nil && extra >= 3 {
					formatted += bits.read(extra-3) << 3
					aligned, err := bits.decode(alignedCode)
					if err != nil {
						return nil, err
					}
					formatted += uint32(aligned)
				} else {
					formatted += bits.read(extra)
				}
				offset = formatted - 2
				recent[2], recent[1], recent[0] = recent[1], recent[0], offset
			}
			if offset == 0 || int(offset) > len(out) || len(out)+matchLen > outSize {
				return nil, errBadLZX
			}
			start := len(out) - int(offset)
			for i := 0; i < matchLen; i++ {
				out = append(out, out[start+i])
			}
		}
	}
	undoE8(out)
	return out, nil
}

// undoE8 reverses LZX's x86 call translation: absolute targets after 0xE8
// bytes are turned back into relative ones.
func undoE8(data []byte) {
	for i := 0; i+10 < len(data); i++ {
		if data[i] != 0xE8 {
			continue
		}
		abs := int32(binary.LittleEndian.Uint32(data[i+1:]))
		pos := int32(i)
		if abs >= 0 {
			if abs < lzxWIMMagicFileSize {
				binary.LittleEndian.PutUint32(data[i+1:], uint32(abs-pos))
			}
		} else if abs >= -pos {
			binary.LittleEndian.PutUint32(data[i+1:], uint32(abs+lzxWIMMagicFileSize))
		}
		i += 4
	}
}
