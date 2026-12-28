package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type countingDialer struct{ calls atomic.Int32 }

func (d *countingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.calls.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func TestScanHostTLSAndHTTP(t *testing.T) {
	favicon := []byte("fake-favicon-bytes")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Probe Test</title></head><body>hello</body></html>`)
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(favicon)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := 0
	_, _ = fmt.Sscanf(u.Port(), "%d", &port)
	dialer := &countingDialer{}
	sc := New(Config{Concurrency: 4, Timeout: 4 * time.Second, AllowPublic: false, Dialer: dialer})
	host, err := sc.ScanHost(t.Context(), "127.0.0.1", []int{port}, []string{"tcp", "tls", "http", "favicon"}, 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(host.Services) != 1 {
		t.Fatalf("services: %+v", host.Services)
	}
	s := host.Services[0]
	if s.Protocol != "https" || s.TLS == nil || s.HTTP == nil {
		t.Fatalf("service: %+v", s)
	}
	if s.HTTP.Title != "Probe Test" || s.HTTP.Status != 200 {
		t.Fatalf("http: %+v", s.HTTP)
	}
	if s.FaviconHash == nil {
		t.Fatal("expected favicon hash")
	}
	if s.TLS.SHA256 == "" || len(s.TLS.SANs) == 0 {
		t.Fatalf("tls: %+v", s.TLS)
	}
	if dialer.calls.Load() < 2 {
		t.Fatalf("expected scanner to use configured egress dialer, calls=%d", dialer.calls.Load())
	}
}

func TestScanHostPublicGuard(t *testing.T) {
	sc := New(Config{AllowPublic: false})
	_, err := sc.ScanHost(t.Context(), "1.1.1.1", []int{80}, nil, time.Second)
	if err == nil {
		t.Fatal("expected public guard error")
	}
}

type errorDialer struct{ err error }

func (d errorDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, d.err
}

func TestEgressFailurePropagates(t *testing.T) {
	sc := New(Config{Concurrency: 2, Timeout: time.Second, AllowPublic: false, Dialer: errorDialer{err: errors.New("socks5 authentication failed")}})
	_, err := sc.ScanHost(t.Context(), "127.0.0.1", []int{80, 443}, nil, time.Second)
	if err == nil {
		t.Fatal("expected egress failure")
	}
}

func TestClosedPortIsNotEgressFailure(t *testing.T) {
	sc := New(Config{Concurrency: 2, Timeout: time.Second, AllowPublic: false, Dialer: errorDialer{err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}})
	host, err := sc.ScanHost(t.Context(), "127.0.0.1", []int{80, 443}, nil, time.Second)
	if err != nil {
		t.Fatalf("closed port should not be an egress failure: %v", err)
	}
	if len(host.Services) != 0 {
		t.Fatalf("services: %+v", host.Services)
	}
}

func TestJARMFingerprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := 0
	_, _ = fmt.Sscanf(u.Port(), "%d", &port)
	sc := New(Config{Concurrency: 4, Timeout: 4 * time.Second})
	fp, err := sc.jarmFingerprint(t.Context(), "127.0.0.1", port, 4*time.Second)
	if err != nil || fp == "" {
		t.Fatalf("jarm=%q err=%v", fp, err)
	}
	t.Log(fp)
}

func TestJARMExternal(t *testing.T) {
	portStr := os.Getenv("ORBITSCALE_JARM_PORT")
	if portStr == "" {
		t.Skip("set ORBITSCALE_JARM_PORT")
	}
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	sc := New(Config{Concurrency: 4, Timeout: 5 * time.Second})
	fp, err := sc.jarmFingerprint(t.Context(), "127.0.0.1", port, 5*time.Second)
	if err != nil || fp == "" {
		t.Fatalf("jarm=%q err=%v", fp, err)
	}
	t.Log(fp)
}
