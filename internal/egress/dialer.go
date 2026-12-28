// Package egress centralizes how Orbitscale reaches the network. VPN sidecars can
// use Direct (the tunnel is the default route); multi-tunnel hosts can use a
// local SOCKS5 endpoint exposed by wireproxy or an equivalent tunnel.
package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// Error marks failures in the egress path itself (proxy auth, tunnel down,
// proxy refused) so scanners do not misreport them as closed target ports.
type Error struct{ Err error }

func (e *Error) Error() string { return "egress: " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Dialer is the only network entry point used by the scanner.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Direct dials normally. With a VPN sidecar/network namespace this already
// uses the tunnel because it is the default route.
type Direct struct{}

func (Direct) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{KeepAlive: -1}
	return d.DialContext(ctx, network, address)
}

// SOCKS5 routes all probes through a SOCKS5 endpoint.
type SOCKS5 struct {
	d proxy.Dialer
}

func (s SOCKS5) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if cd, ok := s.d.(proxy.ContextDialer); ok {
		c, err := cd.DialContext(ctx, network, address)
		if err != nil {
			return nil, &Error{Err: err}
		}
		return c, nil
	}
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result)
	go func() {
		c, err := s.d.Dial(network, address)
		select {
		case ch <- result{c, err}:
		case <-ctx.Done():
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, &Error{Err: r.err}
		}
		return r.c, nil
	}
}

// HTTPConnect tunnels arbitrary TCP through an HTTP CONNECT proxy. Gluetun
// exposes this shape; it is suitable for port scans and raw protocol probes,
// unlike a forward HTTP proxy.
type HTTPConnect struct {
	proxy  *url.URL
	dialer *net.Dialer
}

func (h HTTPConnect) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, &Error{Err: fmt.Errorf("HTTP CONNECT supports TCP only, got %s", network)}
	}
	proxyAddr := h.proxy.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		proxyAddr = net.JoinHostPort(proxyAddr, "80")
	}
	conn, err := h.dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, &Error{Err: err}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	if h.proxy.User != nil {
		user := h.proxy.User.Username()
		pass, _ := h.proxy.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("Proxy-Connection: keep-alive\r\n\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		return nil, &Error{Err: err}
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, &Error{Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, &Error{Err: fmt.Errorf("proxy CONNECT returned %s", resp.Status)}
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Rotating tries each proxy in order, advancing on every dial. A dead tunnel
// falls through to the next one instead of failing the scan.
type Rotating struct {
	dialers []Dialer
	next    atomic.Uint64
}

func (r *Rotating) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if r == nil || len(r.dialers) == 0 {
		return Direct{}.DialContext(ctx, network, address)
	}
	start := int(r.next.Add(1)-1) % len(r.dialers)
	var last error
	for i := range len(r.dialers) {
		d := r.dialers[(start+i)%len(r.dialers)]
		conn, err := d.DialContext(ctx, network, address)
		if err == nil {
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, &Error{Err: fmt.Errorf("all egress proxies failed: %w", last)}
}

// FromURL builds a dialer from a config string:
//
//	direct | vpn | socks5://[user:pass@]host:port | socks5h://...
//
// A "vpn" value means "do nothing special": the agent container/network
// namespace is already routed through the tunnel.
func FromURL(raw string) (Dialer, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Direct{}, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == '|' || r == ',' })
	if len(parts) > 1 {
		dialers := make([]Dialer, 0, len(parts))
		for _, part := range parts {
			if strings.TrimSpace(part) == "" {
				continue
			}
			d, err := singleFromURL(part)
			if err != nil {
				return nil, err
			}
			dialers = append(dialers, d)
		}
		if len(dialers) == 0 {
			return Direct{}, nil
		}
		return &Rotating{dialers: dialers}, nil
	}
	return singleFromURL(raw)
}

func singleFromURL(raw string) (Dialer, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "direct") || strings.HasPrefix(strings.ToLower(raw), "vpn") {
		return Direct{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse egress URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		host := u.Host
		if !strings.Contains(host, ":") {
			host += ":1080"
		}
		var auth *proxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pass}
		}
		d, err := proxy.SOCKS5("tcp", host, auth, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("socks5 egress: %w", err)
		}
		return SOCKS5{d: d}, nil
	case "http":
		if strings.TrimSpace(u.Host) == "" {
			return nil, errors.New("HTTP egress proxy host is required")
		}
		return HTTPConnect{proxy: u, dialer: &net.Dialer{KeepAlive: -1}}, nil
	case "direct", "vpn":
		return Direct{}, nil
	case "https":
		return nil, fmt.Errorf("HTTPS CONNECT proxies are not supported; use http:// for the local gluetun proxy")
	default:
		return nil, fmt.Errorf("unknown egress scheme %q (use direct, vpn, socks5://..., or http://...)", u.Scheme)
	}
}

// DialTimeout is a small helper for callers that need a per-attempt budget.
func DialTimeout(ctx context.Context, d Dialer, network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		return d.DialContext(ctx, network, address)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return d.DialContext(cctx, network, address)
}
