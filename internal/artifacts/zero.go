package artifacts

import "bytes"

// zeroBlock backs IsZero: bytes.Equal against it runs the SIMD memequal.
var zeroBlock = make([]byte, 1<<20)

// IsZero reports whether every byte of block is zero.
func IsZero(block []byte) bool {
	for len(block) > 0 {
		n := min(len(block), len(zeroBlock))
		if !bytes.Equal(block[:n], zeroBlock[:n]) {
			return false
		}
		block = block[n:]
	}
	return true
}
