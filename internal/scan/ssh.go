package scan

import (
	"bufio"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// probeSSH reads the SSH banner, performs the version exchange, parses the
// server KEXINIT, and derives HASSH from the negotiated algorithm lists.
func (s *Scanner) probeSSH(conn net.Conn, svc *model.Service, timeout time.Duration) bool {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(io.LimitReader(conn, 512<<10))
	rawLine, sliceErr := br.ReadSlice('\n')
	var line string
	if sliceErr == bufio.ErrBufferFull {
		line = strings.TrimSpace(string(rawLine[:min(len(rawLine), 4096)]))
		for {
			_, dErr := br.ReadSlice('\n')
			if dErr != bufio.ErrBufferFull {
				break
			}
		}
	} else {
		if len(rawLine) == 0 && sliceErr != nil {
			return false
		}
		line = strings.TrimSpace(string(rawLine))
	}
	setBanner(svc, []byte(line))
	applyBannerFingerprint(svc, []byte(line))
	if svc.Protocol != "ssh" {
		return true
	}
	_, _ = io.WriteString(conn, "SSH-2.0-Orbitscale_0.1\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	for range 4 {
		payload, err := readSSHPacket(br, 256*1024)
		if err != nil || len(payload) == 0 {
			break
		}
		if payload[0] != 20 { // SSH_MSG_KEXINIT
			continue
		}
		if hassh := parseHASSH(payload); hassh != "" {
			svc.HASSH = hassh
			if svc.SSH != nil {
				svc.SSH.HASSH = hassh
			}
		}
		break
	}
	return true
}

func readSSHPacket(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 2 || n > max {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	pad := int(buf[0])
	if pad >= len(buf) {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[1 : len(buf)-pad], nil
}

func parseHASSH(payload []byte) string {
	if len(payload) < 17+4 {
		return ""
	}
	off := 17 // msg type + 16-byte cookie
	lists := make([]string, 0, 10)
	for range 10 {
		if off+4 > len(payload) {
			return ""
		}
		n := int(binary.BigEndian.Uint32(payload[off : off+4]))
		off += 4
		if n < 0 || off+n > len(payload) {
			return ""
		}
		lists = append(lists, string(payload[off:off+n]))
		off += n
	}
	raw := lists[0] + ";" + lists[3] + ";" + lists[5] + ";" + lists[7] + ";"
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}
