package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	jarm "github.com/hdm/jarm-go"
)

// jarmFingerprint runs the 10-probe JARM handshake set through the scanner
// egress. JARM is opt-in because it adds ten TLS connections per service.
func (s *Scanner) jarmFingerprint(ctx context.Context, ip string, port int, timeout time.Duration) (string, error) {
	probes := jarm.GetProbes(ip, port)
	if len(probes) == 0 {
		return "", errors.New("no JARM probes")
	}
	parts := make([]string, 0, len(probes))
	for _, probe := range probes {
		if s.limiter != nil {
			if err := s.limiter.Wait(ctx); err != nil {
				return "", err
			}
		}
		conn, err := s.dial(ctx, ip, port, timeout)
		if err != nil {
			parts = append(parts, "|||")
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(min(timeout, 2*time.Second)))
		_, _ = conn.Write(jarm.BuildProbe(probe))
		data := readJARMResponse(conn, timeout)
		_ = conn.Close()
		part, err := jarm.ParseServerHello(data, probe)
		if err != nil || part == "" {
			part = "|||"
		}
		parts = append(parts, part)
	}
	raw := strings.Join(parts, ",")
	hash := jarm.RawHashToFuzzyHash(raw)
	if hash == jarm.ZeroHash || hash == "" {
		return "", fmt.Errorf("no JARM server hello raw=%q", raw)
	}
	return hash, nil
}

func readJARMResponse(conn net.Conn, timeout time.Duration) []byte {
	var buf []byte
	tmp := make([]byte, 1484)
	deadline := time.Now().Add(min(timeout, 2*time.Second))
	for len(buf) < 1484 {
		if time.Now().After(deadline) {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, err := conn.Read(tmp[:min(len(tmp), 1484-len(buf))])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	return buf
}
