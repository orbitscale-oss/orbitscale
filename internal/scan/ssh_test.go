package scan

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestParseHASSH(t *testing.T) {
	lists := []string{
		"curve25519-sha256", "ssh-ed25519",
		"aes128-ctr", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha2-256",
		"none", "none", "", "",
	}
	payload := make([]byte, 17)
	payload[0] = 20
	for _, l := range lists {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(l)))
		payload = append(payload, n[:]...)
		payload = append(payload, l...)
	}
	raw := "curve25519-sha256;aes128-ctr;hmac-sha2-256;none;"
	sum := md5.Sum([]byte(raw))
	want := hex.EncodeToString(sum[:])
	if got := parseHASSH(payload); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
