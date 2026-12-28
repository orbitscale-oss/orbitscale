package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestFromURL(t *testing.T) {
	valid := []string{"", "direct", "vpn", "vpn-de-1", "socks5://127.0.0.1:1080", "socks5h://user:pass@127.0.0.1:1080", "http://127.0.0.1:8888", "http://127.0.0.1:8888|http://127.0.0.1:8889"}
	for _, raw := range valid {
		d, err := FromURL(raw)
		if err != nil || d == nil {
			t.Fatalf("%q: %v", raw, err)
		}
	}
	for _, raw := range []string{"https://127.0.0.1:8080", "ftp://x", "http://"} {
		if _, err := FromURL(raw); err == nil {
			t.Fatalf("invalid egress %q was accepted", raw)
		}
	}
}

type funcDialer func(context.Context, string, string) (net.Conn, error)

func (f funcDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestRotatingFallsThroughAndMarksFailure(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	failed := errors.New("proxy down")
	r := &Rotating{dialers: []Dialer{
		funcDialer(func(context.Context, string, string) (net.Conn, error) { return nil, failed }),
		funcDialer(func(context.Context, string, string) (net.Conn, error) { return client, nil }),
	}}
	conn, err := r.DialContext(t.Context(), "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	if conn != client {
		t.Fatal("Rotating returned the wrong connection")
	}
	allBad := &Rotating{dialers: []Dialer{
		funcDialer(func(context.Context, string, string) (net.Conn, error) { return nil, failed }),
	}}
	if _, err := allBad.DialContext(t.Context(), "tcp", "example.com:80"); err == nil {
		t.Fatal("expected all-proxy failure")
	} else if _, ok := errors.AsType[*Error](err); !ok || !errors.Is(err, failed) {
		t.Fatalf("failure did not wrap egress error: %v", err)
	}
}

type blockingProxyDialer struct {
	started chan struct{}
	release chan struct{}
	conn    net.Conn
}

func (d *blockingProxyDialer) Dial(string, string) (net.Conn, error) {
	close(d.started)
	<-d.release
	return d.conn, nil
}

func TestSOCKS5ContextCancellationClosesCompletedDial(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	d := &blockingProxyDialer{started: make(chan struct{}), release: make(chan struct{}), conn: client}
	s := SOCKS5{d: d}
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() {
		_, err := s.DialContext(ctx, "tcp", "example.com:80")
		errCh <- err
	}()
	select {
	case <-d.started:
	case <-time.After(time.Second):
		t.Fatal("proxy dial did not start")
	}
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error=%v", err)
	}
	close(d.release)
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("completed dial was not closed: %v", err)
	}
}
