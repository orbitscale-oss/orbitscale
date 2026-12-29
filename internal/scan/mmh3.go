package scan

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// mmh3 implements MurmurHash3 x86 32-bit, which is what Shodan uses for
// favicon hashes. The return value is the signed 32-bit interpretation.
func mmh3(data []byte) int32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	var h uint32 = 0
	nblocks := len(data) / 4
	for i := range nblocks {
		k := binary.LittleEndian.Uint32(data[i*4:])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return int32(h)
}

// shodanFaviconHash reproduces Python's base64.encodebytes() input, including
// the 76-column line wrapping and trailing newline.
func shodanFaviconHash(data []byte) int32 {
	if len(data) == 0 {
		return 0
	}
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	b.WriteString(enc)
	b.WriteByte('\n')
	return mmh3([]byte(b.String()))
}
