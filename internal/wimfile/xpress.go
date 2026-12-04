package wimfile

import (
	"encoding/binary"
	"errors"
)

var errBadXpress = errors.New("wim: corrupt XPRESS data")

// decompressXpress decodes one XPRESS (LZ77+Huffman, [MS-XCA] 2.2.4) chunk
// into exactly outSize bytes. WIM chunks are at most 64 KiB, so a chunk is
// a single XPRESS block.
func decompressXpress(in []byte, outSize int) ([]byte, error) {
	const tableBytes = 256
	if len(in) < tableBytes+4 || outSize > 65536 {
		return nil, errBadXpress
	}
	lengths := make([]uint8, 512)
	for i := 0; i < tableBytes; i++ {
		lengths[2*i] = in[i] & 0x0f
		lengths[2*i+1] = in[i] >> 4
	}
	code, err := newHuffman(lengths, 15)
	if err != nil {
		return nil, err
	}

	pos := tableBytes
	read16 := func() uint32 {
		if pos+2 > len(in) {
			pos += 2
			return 0
		}
		value := uint32(binary.LittleEndian.Uint16(in[pos:]))
		pos += 2
		return value
	}
	nextBits := read16()<<16 | read16()
	extra := 16
	consume := func(n uint) {
		nextBits <<= n
		extra -= int(n)
		if extra < 0 {
			nextBits |= read16() << uint(-extra)
			extra += 16
		}
	}

	out := make([]byte, 0, outSize)
	for len(out) < outSize {
		if pos > len(in)+4 {
			return nil, errBadXpress
		}
		symbol, length, err := code.decode(nextBits>>17, 15)
		if err != nil {
			return nil, err
		}
		consume(length)
		if symbol < 256 {
			out = append(out, byte(symbol))
			continue
		}
		symbol -= 256
		matchLength := int(symbol & 15)
		offsetBits := uint(symbol >> 4)
		if matchLength == 15 {
			if pos >= len(in) {
				return nil, errBadXpress
			}
			matchLength = int(in[pos])
			pos++
			if matchLength == 255 {
				if pos+2 > len(in) {
					return nil, errBadXpress
				}
				matchLength = int(binary.LittleEndian.Uint16(in[pos:]))
				pos += 2
				if matchLength < 15 {
					return nil, errBadXpress
				}
				matchLength -= 15
			}
			matchLength += 15
		}
		matchLength += 3
		offset := 1 << offsetBits
		if offsetBits > 0 {
			offset += int(nextBits >> (32 - offsetBits))
		}
		consume(offsetBits)
		if offset > len(out) || len(out)+matchLength > outSize {
			return nil, errBadXpress
		}
		start := len(out) - offset
		for i := 0; i < matchLength; i++ {
			out = append(out, out[start+i])
		}
	}
	return out, nil
}
