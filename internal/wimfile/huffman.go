package wimfile

import "errors"

var errBadHuffmanCode = errors.New("wim: invalid huffman code")

// huffman is a canonical Huffman decoder as used by XPRESS and LZX: codes
// are assigned in order of length, then symbol, and read most significant
// bit first. Decoding walks the code one bit at a time from a peeked value,
// which is plenty fast for the few megabytes read from an image.
type huffman struct {
	count   [17]uint16 // number of codes of each length
	symbols []uint16   // symbols ordered by code
	maxLen  uint
	empty   bool
}

func newHuffman(lengths []uint8, maxLen uint) (*huffman, error) {
	h := &huffman{maxLen: maxLen}
	for _, length := range lengths {
		if uint(length) > maxLen {
			return nil, errBadHuffmanCode
		}
		h.count[length]++
	}
	h.count[0] = 0
	// Reject over-subscribed codes; incomplete codes are allowed (a code
	// with one or no symbols is incomplete).
	left := 1
	for length := uint(1); length <= maxLen; length++ {
		left <<= 1
		left -= int(h.count[length])
		if left < 0 {
			return nil, errBadHuffmanCode
		}
	}
	var offsets [17]uint16
	total := uint16(0)
	for length := uint(1); length <= maxLen; length++ {
		offsets[length] = total
		total += h.count[length]
	}
	h.empty = total == 0
	h.symbols = make([]uint16, total)
	for symbol, length := range lengths {
		if length != 0 {
			h.symbols[offsets[length]] = uint16(symbol)
			offsets[length]++
		}
	}
	return h, nil
}

// decode decodes one symbol from the top peekBits bits of peek and returns
// it with its code length.
func (h *huffman) decode(peek uint32, peekBits uint) (uint16, uint, error) {
	if h.empty {
		return 0, 0, errBadHuffmanCode
	}
	code, first, index := 0, 0, 0
	for length := uint(1); length <= h.maxLen && length <= peekBits; length++ {
		code |= int(peek>>(peekBits-length)) & 1
		count := int(h.count[length])
		if code-first < count {
			return h.symbols[index+code-first], length, nil
		}
		index += count
		first += count
		first <<= 1
		code <<= 1
	}
	return 0, 0, errBadHuffmanCode
}
