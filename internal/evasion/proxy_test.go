package evasion

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/frameworktraffic"
)

func startTestProxy(t *testing.T, cfg ProxyConfig) (*Proxy, string) {
	t.Helper()
	cfg.AllowPrivate = true
	if cfg.CADir == "" {
		cfg.CADir = t.TempDir()
	}
	proxy, err := NewProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- proxy.ServeListener(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("proxy stopped: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	return proxy, "http://" + ln.Addr().String()
}

func proxyClient(t *testing.T, proxyURL string, roots *x509.CertPool) *http.Client {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func TestProxySanitizesHTTPRequests(t *testing.T) {
	var mu sync.Mutex
	var got struct {
		ua, artexHeader, sessionHeader, customHeader, accept, path, connection string
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got.ua = r.UserAgent()
		got.artexHeader = r.Header.Get("X-Artex-Trace")
		got.sessionHeader = r.Header.Get("X-Session-Id")
		got.customHeader = r.Header.Get("X-Custom")
		got.accept = r.Header.Get("Accept")
		got.path = r.URL.Path
		got.connection = r.Header.Get("Connection")
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()
	_, proxyURL := startTestProxy(t, ProxyConfig{InsecureUpstream: true})
	client := proxyClient(t, proxyURL, nil)
	req, err := http.NewRequest(http.MethodGet, target.URL+"/zzz-nonexistent-xyz123", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	req.Header.Set("X-Artex-Trace", "artex-task")
	req.Header.Set("X-Session-Id", "session-secret")
	req.Header.Set("X-Custom", "keep-me")
	req.Header.Set("Connection", "close")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body=%q", body)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(strings.ToLower(got.ua), "artex") || got.ua == "" {
		t.Fatalf("user-agent not normalized: %q", got.ua)
	}
	if got.artexHeader != "" || got.sessionHeader != "" {
		t.Fatalf("framework headers leaked: artex=%q session=%q", got.artexHeader, got.sessionHeader)
	}
	if got.customHeader != "keep-me" {
		t.Fatalf("custom header changed: %q", got.customHeader)
	}
	if got.accept == "" {
		t.Fatal("Accept header was not added")
	}
	if got.path == "/zzz-nonexistent-xyz123" || !strings.HasPrefix(got.path, "/") {
		t.Fatalf("probe path was not randomized: %q", got.path)
	}
	if got.connection == "close" {
		t.Fatalf("hop-by-hop connection header forwarded: %q", got.connection)
	}
}

func TestProxyMITMSanitizesHTTPSRequests(t *testing.T) {
	var mu sync.Mutex
	var gotUA, gotPath string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotUA = r.UserAgent()
		gotPath = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Length", "9")
		_, _ = io.WriteString(w, "secure-ok")
	}))
	defer target.Close()
	proxy, proxyURL := startTestProxy(t, ProxyConfig{InsecureUpstream: true})
	certPEM, err := os.ReadFile(proxy.CAFile())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to load proxy CA")
	}
	client := proxyClient(t, proxyURL, roots)
	req, err := http.NewRequest(http.MethodGet, target.URL+"/pentest-probe-i12", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "norma/0.4")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "secure-ok" {
		t.Fatalf("body=%q", body)
	}
	if resp.ContentLength != 9 || len(resp.TransferEncoding) != 0 {
		t.Fatalf("HTTPS content-length=%d transfer-encoding=%v", resp.ContentLength, resp.TransferEncoding)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(strings.ToLower(gotUA), "norma") || gotUA == "" {
		t.Fatalf("HTTPS user-agent not normalized: %q", gotUA)
	}
	if strings.Contains(strings.ToLower(gotPath), "pentest-probe") {
		t.Fatalf("HTTPS probe path not rewritten: %q", gotPath)
	}
}

func TestProxyRecordsFrameworkTraffic(t *testing.T) {
	var targetUA string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetUA = r.UserAgent()
		_, _ = io.WriteString(w, "recorded")
	}))
	defer target.Close()
	dir := t.TempDir()
	_, proxyURL := startTestProxy(t, ProxyConfig{CADir: t.TempDir(), TrafficDir: dir, MaxBodyBytes: 64})
	client := proxyClient(t, proxyURL, nil)
	req, err := http.NewRequest(http.MethodGet, target.URL+"/zzz-nonexistent-xyz123", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	req.Header.Set("Authorization", "Bearer target-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	files, err := frameworktraffic.ListFiles(dir, frameworktraffic.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Framework != "artex" {
		t.Fatalf("files=%+v", files)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0].Filename))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 24 || raw[0] != 0xd4 || raw[1] != 0xc3 || raw[2] != 0xb2 || raw[3] != 0xa1 {
		t.Fatalf("not a little-endian pcap: %x", raw[:min(4, len(raw))])
	}
	text := string(raw)
	for _, want := range []string{
		"GET /zzz-nonexistent-xyz123 HTTP/1.1", "User-Agent: artex-enrich/1.0",
		"Authorization: Bearer target-secret", "HTTP/1.1 200 OK", "recorded",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("pcap missing %q", want)
		}
	}
	if strings.Contains(text, "X-Orbitscale-Capture-Truncated: true") {
		t.Fatal("complete transaction was marked truncated")
	}
	if strings.Contains(strings.ToLower(targetUA), "artex") || targetUA == "" {
		t.Fatalf("target UA=%q", targetUA)
	}
}

func TestProxyPreservesContentLengthAndUsesEphemeralCA(t *testing.T) {
	const body = "hello-content-length"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "identity" {
			t.Errorf("proxy changed Accept-Encoding: %q", got)
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = io.WriteString(w, body)
	}))
	defer target.Close()
	caDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(caDir, "ca-key.pem"), []byte("stale-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, proxyURL := startTestProxy(t, ProxyConfig{CADir: caDir})
	if _, err := os.Stat(proxy.CAFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(caDir, "ca-key.pem")); !os.IsNotExist(err) {
		t.Fatalf("CA private key was persisted on disk: %v", err)
	}
	client := proxyClient(t, proxyURL, nil)
	req, err := http.NewRequest(http.MethodGet, target.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.ContentLength != int64(len(body)) || len(resp.TransferEncoding) != 0 {
		t.Fatalf("content-length=%d transfer-encoding=%v", resp.ContentLength, resp.TransferEncoding)
	}
}

func TestProxyEscapesCRLFInPCAPPath(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer target.Close()
	dir := t.TempDir()
	_, proxyURL := startTestProxy(t, ProxyConfig{CADir: t.TempDir(), TrafficDir: dir})
	client := proxyClient(t, proxyURL, nil)
	req, err := http.NewRequest(http.MethodGet, target.URL+"/foo%0d%0aX-Injected:%20yes", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	files, err := frameworktraffic.ListFiles(dir, frameworktraffic.Filter{})
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0].Filename))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\r\nX-Injected:") {
		t.Fatal("CRLF injected a header into the PCAP")
	}
}

func TestProxyEarlyResponseDoesNotRaceCapture(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = io.WriteString(w, "too large")
	}))
	defer target.Close()
	dir := t.TempDir()
	_, proxyURL := startTestProxy(t, ProxyConfig{CADir: t.TempDir(), TrafficDir: dir, MaxBodyBytes: 1024})
	client := proxyClient(t, proxyURL, nil)
	const bodySize = 512 * 1024
	req, err := http.NewRequest(http.MethodPost, target.URL+"/upload", &slowReader{remaining: bodySize})
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = bodySize
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	var raw []byte
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		files, err := frameworktraffic.ListFiles(dir, frameworktraffic.Filter{})
		if err == nil && len(files) == 1 {
			raw, err = os.ReadFile(filepath.Join(dir, files[0].Filename))
			if err == nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(raw) == 0 {
		t.Fatal("PCAP was not recorded")
	}
	text := string(raw)
	if !strings.Contains(text, "Content-Length: 524288") {
		t.Fatal("original request Content-Length was not preserved")
	}
	if !strings.Contains(text, "X-Orbitscale-Capture-Truncated: true") {
		t.Fatal("incomplete request body was not marked truncated")
	}
	if strings.Contains(text, "Content-Length: 1024") {
		t.Fatal("captured request length was presented as the full length")
	}
}

type slowReader struct {
	remaining int
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	time.Sleep(2 * time.Millisecond)
	n := min(len(p), r.remaining, 16*1024)
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	r.remaining -= n
	return n, nil
}

func (r *slowReader) Close() error { return nil }

func TestProxyDoesNotInjectAcceptEncoding(t *testing.T) {
	var got string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Accept-Encoding")
		_, _ = io.WriteString(w, "plain")
	}))
	defer target.Close()
	_, proxyURL := startTestProxy(t, ProxyConfig{CADir: t.TempDir()})
	client := proxyClient(t, proxyURL, nil)
	client.Transport.(*http.Transport).DisableCompression = true
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if got != "" {
		t.Fatalf("proxy injected Accept-Encoding %q", got)
	}
}

func TestProxyServeListenerStopsWhenConnectionCapFull(t *testing.T) {
	proxy, err := NewProxy(ProxyConfig{CADir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- proxy.ServeListener(ctx, ln) }()
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for range proxyMaxConnections {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("proxy stopped with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy shutdown hung while connection cap was full")
	}
}

func TestProxyMarksTruncatedResponseInPCAP(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "0123456789")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer target.Close()
	dir := t.TempDir()
	_, proxyURL := startTestProxy(t, ProxyConfig{CADir: t.TempDir(), TrafficDir: dir})
	client := proxyClient(t, proxyURL, nil)
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatal("expected truncated upstream response to surface an error")
	}
	var raw []byte
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		files, err := frameworktraffic.ListFiles(dir, frameworktraffic.Filter{})
		if err == nil && len(files) == 1 {
			raw, err = os.ReadFile(filepath.Join(dir, files[0].Filename))
			if err == nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(raw) == 0 {
		t.Fatal("PCAP was not recorded")
	}
	text := string(raw)
	if !strings.Contains(text, "Content-Length: 100") || !strings.Contains(text, "X-Orbitscale-Capture-Truncated: true") {
		t.Fatal("truncated response did not preserve declared length and marker")
	}
}
