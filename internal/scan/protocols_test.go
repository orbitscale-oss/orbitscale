package scan

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func TestProbeRDP(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, 64)
		_, _ = server.Read(buf)
		_, _ = server.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02})
	}()
	svc := &model.Service{}
	if !New(Config{Timeout: time.Second}).probeRDP(client, svc, time.Second) || svc.Protocol != "rdp" {
		t.Fatalf("svc=%+v", svc)
	}
}

func TestProbeMQTT(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, 32)
		_, _ = io.ReadFull(server, buf[:14])
		_, _ = server.Write([]byte{0x20, 0x02, 0x00, 0x00})
	}()
	svc := &model.Service{}
	if !New(Config{Timeout: time.Second}).probeMQTT(client, svc, time.Second) || svc.Protocol != "mqtt" {
		t.Fatalf("svc=%+v", svc)
	}
}
