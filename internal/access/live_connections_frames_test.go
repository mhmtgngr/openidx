package access

import "testing"

// A data frame from the client is activity; a ping, a pong or a close is not,
// however the bytes are split across reads.
func TestOnlyWebSocketDataFramesCountAsActivity(t *testing.T) {
	// frame builds a masked client frame with a payload of n bytes whose
	// content would read as a text frame header if it were mistaken for one.
	frame := func(opcode byte, n int) []byte {
		b := []byte{0x80 | opcode}
		switch {
		case n < 126:
			b = append(b, 0x80|byte(n))
		case n <= 0xffff:
			b = append(b, 0x80|126, byte(n>>8), byte(n))
		default:
			b = append(b, 0x80|127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		}
		b = append(b, 1, 2, 3, 4)
		for i := 0; i < n; i++ {
			b = append(b, 0x81)
		}
		return b
	}
	for _, size := range []int{0, 5, 300, 70000} {
		for _, chunk := range []int{1, 3, 4096} {
			for opcode, want := range map[byte]bool{0x0: true, 0x1: true, 0x2: true, 0x8: false, 0x9: false, 0xA: false} {
				if opcode >= 0x8 && size > 125 {
					continue // a control frame carries at most 125 bytes
				}
				var f wsFrames
				seen := 0
				stream := append(frame(opcode, size), frame(opcode, size)...)
				for len(stream) > 0 {
					n := min(chunk, len(stream))
					if f.data(stream[:n]) {
						seen++
					}
					stream = stream[n:]
				}
				if (seen > 0) != want {
					t.Errorf("opcode %#x, %d bytes, reads of %d: data seen %d times, want seen=%v", opcode, size, chunk, seen, want)
				}
			}
		}
	}
}
