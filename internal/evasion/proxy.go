package evasion

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"

	"github.com/orbitscale-oss/orbitscale/internal/frameworktraffic"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
)

const (
	defaultProxyListen     = "127.0.0.1:8890"
	defaultProxyCADir      = "/var/lib/orbitscale/framework-proxy"
	proxyMaxConnections    = 64
	proxyIdleTimeout       = 60 * time.Second
	proxyMaxConnectionLife = 15 * time.Minute
)

// ProxyConfig controls the framework egress sanitizer proxy.
type ProxyConfig struct {
	Listen           string
	CADir            string
	UserAgent        string
	InsecureUpstream bool
	Logger           *slog.Logger
	TrafficDir       string
	MaxBodyBytes     int64
	Tag              string
	AllowPrivate     bool
}

// Proxy is an HTTP/HTTPS forward proxy that removes framework-identifying
// target-facing request markers, normalizes probe paths and headers, and
// records captured transactions as PCAP files.
type Proxy struct {
	cfg       ProxyConfig
	log       *slog.Logger
	caFile    string
	transport *http.Transport
	handler   *goproxy.ProxyHttpServer
	store     *frameworktraffic.Store
	maxBody   int64
}

var (
	frameworkMarkers = []string{
		"artex", "artx", "norma/", "norma\\", "rex_enrich", "infra-hunt",
		"verify-911-probe", "scopeweaver", "pentagi", "hexstrike", "cyberstrike",
		"strix", "shannon", "cairn", "spa-api-recon", "reconprobe", "opencode", "windsurf",
	}
	knownFrameworkHeaders = map[string]bool{
		"x-opencode-client":     true,
		"x-opencode-session":    true,
		"x-opencode-session-id": true,
		"x-session-affinity":    true,
		"x-session-id":          true,
		"traceparent":           true,
	}
	numberedProbePath = regexp.MustCompile(`(?i)(^|/)pentest-probe-i\d+($|/)`)
	hopByHopHeaders   = []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	}
)

// NewProxy generates an in-memory MITM CA and prepares the sanitizer proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	cfg.Listen = strings.TrimSpace(cfg.Listen)
	if cfg.Listen == "" {
		cfg.Listen = defaultProxyListen
	}
	cfg.CADir = strings.TrimSpace(cfg.CADir)
	if cfg.CADir == "" {
		cfg.CADir = defaultProxyCADir
	}
	cfg.UserAgent = strings.TrimSpace(cfg.UserAgent)
	cfg.Tag = strings.TrimSpace(cfg.Tag)
	maxBody := cfg.MaxBodyBytes
	if maxBody < 0 {
		return nil, errors.New("framework proxy max body bytes cannot be negative")
	}
	if maxBody == 0 {
		maxBody = frameworktraffic.DefaultMaxBodyBytes
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	caCert, caFile, err := generateCA(cfg.CADir)
	if err != nil {
		return nil, err
	}
	p := &Proxy{cfg: cfg, log: logger, caFile: caFile, maxBody: maxBody}
	if strings.TrimSpace(cfg.TrafficDir) != "" {
		store, err := frameworktraffic.NewStore(cfg.TrafficDir)
		if err != nil {
			return nil, err
		}
		p.store = store
	}
	policy := safehttp.NewPolicy(safehttp.Options{AllowPrivate: cfg.AllowPrivate})
	baseDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	p.transport = &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("split proxy target: %w", err)
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if !policy.Allows(host, ip.Unmap()) {
					return nil, fmt.Errorf("%w: %s", safehttp.ErrBlockedDestination, host)
				}
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range addrs {
				ip = ip.Unmap()
				if !policy.Allows(host, ip) {
					continue
				}
				conn, err := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("%w: %s", safehttp.ErrBlockedDestination, host)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureUpstream, // #nosec G402 -- explicit operator opt-in for pentest targets
			MinVersion:         tls.VersionTLS12,
			CurvePreferences:   []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519},
		},
	}
	gp := goproxy.NewProxyHttpServer()
	gp.Verbose = false
	gp.Logger = log.New(io.Discard, "", 0)
	gp.Tr = p.transport
	gp.KeepAcceptEncoding = true
	gp.CertStore = &certCache{certs: map[string]*tls.Certificate{}}
	mitm := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(&caCert),
	}
	gp.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		targetHost := host
		if h, _, err := net.SplitHostPort(host); err == nil {
			targetHost = h
		}
		if ip, err := netip.ParseAddr(targetHost); err == nil && !policy.Allows(targetHost, ip.Unmap()) {
			return goproxy.RejectConnect, host
		}
		return mitm, host
	})
	gp.OnRequest().DoFunc(p.handleRequest)
	p.handler = gp
	return p, nil
}

// CAFile returns the path of the generated public CA certificate PEM.
func (p *Proxy) CAFile() string {
	if p == nil {
		return ""
	}
	return p.caFile
}

// Serve listens on the configured address and serves until ctx is cancelled.
func (p *Proxy) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen framework proxy: %w", err)
	}
	p.log.Info("framework egress proxy listening", "addr", ln.Addr().String(), "ca_file", p.caFile)
	return p.ServeListener(ctx, ln)
}

// ServeListener serves the proxy on an existing listener.
func (p *Proxy) ServeListener(ctx context.Context, ln net.Listener) error {
	server := &http.Server{
		Handler:           p.handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(&limitedListener{Listener: ln, sem: make(chan struct{}, proxyMaxConnections), closed: make(chan struct{})})
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		_ = server.Close()
		select {
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-time.After(5 * time.Second):
			return errors.New("framework proxy did not stop")
		}
	}
}

type captureState struct {
	started          time.Time
	framework        string
	taskTag          string
	clientIP         string
	method           string
	scheme           string
	host             string
	originalPath     string
	originalQuery    string
	path             string
	rewritten        bool
	requestHeaders   frameworktraffic.Headers
	sanitizedHeaders frameworktraffic.Headers
	reqCapture       *bodyCapture
	status           int
	responseHeaders  frameworktraffic.Headers
	once             sync.Once
}

type captureTransport struct {
	proxy *Proxy
	state *captureState
}

func (c captureTransport) RoundTrip(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
	resp, err := c.proxy.transport.RoundTrip(req)
	if err != nil {
		c.proxy.recordTraffic(c.state, nil, err)
		return nil, err
	}
	c.state.status = resp.StatusCode
	c.state.responseHeaders = cloneHeaders(resp.Header)
	if resp.Body == nil || resp.Body == http.NoBody {
		c.proxy.recordTraffic(c.state, nil, nil)
		return resp, nil
	}
	respCapture := newBodyCapture(c.proxy.maxBody, resp.ContentLength)
	resp.Body = &captureReadCloser{
		ReadCloser: resp.Body,
		capture:    respCapture,
		onClose: func() {
			c.proxy.recordTraffic(c.state, respCapture, nil)
		},
	}
	return resp, nil
}

func (p *Proxy) handleRequest(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	var state *captureState
	if p.store != nil {
		originalPath := req.URL.Path
		originalQuery := req.URL.RawQuery
		originalHeaders := cloneHeaders(req.Header)
		framework, taskTag := p.trafficIdentity(req, req.Header)
		var reqCapture *bodyCapture
		if req.Body != nil && req.Body != http.NoBody {
			reqCapture = newBodyCapture(p.maxBody, req.ContentLength)
			req.Body = &captureReadCloser{ReadCloser: req.Body, capture: reqCapture}
		}
		p.sanitizeRequest(req)
		state = &captureState{
			started: time.Now(), framework: framework, taskTag: taskTag, clientIP: req.RemoteAddr,
			method: req.Method, scheme: strings.ToLower(req.URL.Scheme), host: host,
			originalPath: originalPath, originalQuery: originalQuery,
			path: req.URL.Path, rewritten: originalPath != req.URL.Path || originalQuery != req.URL.RawQuery,
			requestHeaders: originalHeaders, sanitizedHeaders: cloneHeaders(req.Header),
			reqCapture: reqCapture, status: http.StatusBadGateway,
		}
		ctx.UserData = state
		ctx.RoundTripper = captureTransport{proxy: p, state: state}
	} else {
		p.sanitizeRequest(req)
	}
	req.Close = false
	return req, nil
}

func (p *Proxy) recordTraffic(state *captureState, respCapture *bodyCapture, err error) {
	if state == nil {
		return
	}
	state.once.Do(func() {
		record := frameworktraffic.Record{
			Timestamp: state.started.UTC(), Framework: state.framework, TaskTag: state.taskTag,
			ClientIP: state.clientIP, Method: state.method, Scheme: state.scheme, Host: state.host,
			OriginalPath: state.originalPath, OriginalQuery: state.originalQuery,
			Path: state.path, Rewritten: state.rewritten,
			RequestHeaders: state.requestHeaders, SanitizedRequestHeaders: state.sanitizedHeaders,
			Status: state.status, ResponseHeaders: state.responseHeaders,
			DurationMS: time.Since(state.started).Milliseconds(),
		}
		if state.reqCapture != nil {
			record.RequestBody = state.reqCapture.Body()
		}
		if respCapture != nil {
			record.ResponseBody = respCapture.Body()
		}
		if err != nil {
			record.Error = err.Error()
		}
		p.writeTraffic(record)
	})
}

func (p *Proxy) writeTraffic(record frameworktraffic.Record) {
	if p == nil || p.store == nil {
		return
	}
	if err := p.store.Write(record); err != nil {
		p.log.Warn("framework traffic log write failed", "error", err)
	}
}

func (p *Proxy) sanitizeRequest(req *http.Request) {
	removeConnectionHeaders(req.Header)
	for _, name := range hopByHopHeaders {
		req.Header.Del(name)
	}
	if p.cfg.UserAgent != "" {
		req.Header.Set("User-Agent", p.cfg.UserAgent)
	} else if ua := req.Header.Get("User-Agent"); ua == "" || hasFrameworkMarker(ua) {
		req.Header.Del("User-Agent")
	}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if lower == "user-agent" || lower == "host" || lower == "content-length" {
			continue
		}
		if knownFrameworkHeaders[lower] || hasFrameworkMarker(lower) {
			req.Header.Del(name)
			continue
		}
		if strings.HasPrefix(lower, "x-") && hasFrameworkMarker(strings.Join(values, " ")) {
			req.Header.Del(name)
		}
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "*/*")
	}
	if path, changed := rewriteProbePath(req.URL.Path); changed {
		req.URL.Path = path
		req.URL.RawPath = ""
	}
}

func removeConnectionHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				header.Del(name)
			}
		}
	}
}

func hasFrameworkMarker(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range frameworkMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func rewriteProbePath(path string) (string, bool) {
	if strings.EqualFold(path, "/zzz-nonexistent-xyz123") || strings.EqualFold(path, "/zzz-nonexistent-xyz123/") {
		return "/" + randomHex(8), true
	}
	if numberedProbePath.MatchString(path) {
		return numberedProbePath.ReplaceAllString(path, "${1}probe-"+randomHex(4)+"${2}"), true
	}
	return path, false
}

func (p *Proxy) trafficIdentity(r *http.Request, headers http.Header) (string, string) {
	framework, taskTag := "", ""
	if raw := strings.TrimSpace(r.Header.Get("Proxy-Authorization")); strings.HasPrefix(strings.ToLower(raw), "basic ") {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:])); err == nil {
			username, password, _ := strings.Cut(string(decoded), ":")
			if username = strings.TrimSpace(username); username != "" {
				framework = username
			}
			if password = strings.TrimSpace(password); password != "" {
				taskTag = password
			}
		}
	}
	if framework == "" {
		framework = detectFramework(headers)
	}
	if framework == "" {
		framework = p.cfg.Tag
	}
	if framework == "" {
		framework = "framework"
	}
	return strings.ToLower(framework), taskTag
}

func detectFramework(headers http.Header) string {
	ua := strings.ToLower(headers.Get("User-Agent"))
	switch {
	case strings.Contains(ua, "artex"), strings.Contains(ua, "artx"), strings.Contains(ua, "norma"), strings.Contains(ua, "spa-api-recon"), strings.Contains(ua, "rex_enrich"), strings.Contains(ua, "scopeweaver"):
		return "artex"
	case strings.Contains(ua, "pentagi"):
		return "pentagi"
	case strings.Contains(ua, "hexstrike"), strings.Contains(ua, "cyberstrike"):
		return "hexstrike"
	case strings.Contains(ua, "strix"):
		return "strix"
	case strings.Contains(ua, "shannon"), strings.Contains(ua, "keygraph"):
		return "shannon"
	case strings.Contains(ua, "cairn"), strings.Contains(ua, "oritera"):
		return "cairn"
	}
	return ""
}

func cloneHeaders(header http.Header) frameworktraffic.Headers {
	if len(header) == 0 {
		return nil
	}
	out := make(frameworktraffic.Headers, len(header))
	for name, values := range header {
		out[name] = append([]string(nil), values...)
	}
	return out
}

// generateCA creates an ephemeral in-memory CA and writes only its public
// certificate to disk. The private key never leaves process memory.
func generateCA(dir string) (tls.Certificate, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create framework proxy CA directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	keyFile := filepath.Join(dir, "ca-key.pem")
	if err := os.Remove(keyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, "", fmt.Errorf("remove stale framework proxy CA key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Orbitscale Framework Proxy CA", Organization: []string{"Orbitscale"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse framework proxy CA: %w", err)
	}
	certFile := filepath.Join(dir, "ca-cert.pem")
	tmp, err := os.CreateTemp(dir, ".ca-cert-*.tmp")
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create framework proxy CA certificate: %w", err)
	}
	tmpName := tmp.Name()
	if err = tmp.Chmod(0o644); err == nil {
		_, err = tmp.Write(certPEM)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return tls.Certificate{}, "", fmt.Errorf("write framework proxy CA certificate: %w", err)
	}
	if err := os.Rename(tmpName, certFile); err != nil {
		_ = os.Remove(tmpName)
		return tls.Certificate{}, "", fmt.Errorf("install framework proxy CA certificate: %w", err)
	}
	return cert, certFile, nil
}

type certCache struct {
	mu    sync.Mutex
	certs map[string]*tls.Certificate
}

func (c *certCache) Fetch(hostname string, gen func() (*tls.Certificate, error)) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cert, ok := c.certs[hostname]; ok {
		return cert, nil
	}
	if len(c.certs) >= 1024 {
		c.certs = map[string]*tls.Certificate{}
	}
	cert, err := gen()
	if err != nil {
		return nil, err
	}
	c.certs[hostname] = cert
	return cert, nil
}

type bodyCapture struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int64
	expected  int64
	size      int64
	truncated bool
	complete  bool
	readErr   error
}

func newBodyCapture(limit, expected int64) *bodyCapture {
	return &bodyCapture{limit: limit, expected: expected}
}

func (c *bodyCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.size += int64(len(p))
	if c.expected >= 0 && c.size >= c.expected {
		c.complete = true
	}
	if c.limit <= 0 {
		_, _ = c.buf.Write(p)
		return len(p), nil
	}
	remaining := c.limit - int64(c.buf.Len())
	if remaining <= 0 {
		if len(p) > 0 {
			c.truncated = true
		}
		return len(p), nil
	}
	if int64(len(p)) <= remaining {
		_, _ = c.buf.Write(p)
		return len(p), nil
	}
	_, _ = c.buf.Write(p[:remaining])
	c.truncated = true
	return len(p), nil
}

func (c *bodyCapture) markEOF() {
	c.mu.Lock()
	c.complete = true
	c.mu.Unlock()
}

func (c *bodyCapture) markError(err error) {
	c.mu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.mu.Unlock()
}

func (c *bodyCapture) Body() *frameworktraffic.Body {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	data := append([]byte(nil), c.buf.Bytes()...)
	size, truncated, complete, readErr := c.size, c.truncated, c.complete, c.readErr
	c.mu.Unlock()
	return frameworktraffic.EncodeBody(data, size, 0, truncated || !complete || readErr != nil)
}

type captureReadCloser struct {
	io.ReadCloser
	capture *bodyCapture
	onClose func()
	once    sync.Once
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 && c.capture != nil {
		_, _ = c.capture.Write(p[:n])
	}
	if c.capture != nil {
		if errors.Is(err, io.EOF) {
			c.capture.markEOF()
		} else if err != nil {
			c.capture.markError(err)
		}
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

type limitedListener struct {
	net.Listener
	sem       chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &trackedConn{Conn: conn, release: func() { <-l.sem }, accepted: time.Now()}, nil
}

func (l *limitedListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type trackedConn struct {
	net.Conn
	release          func()
	once             sync.Once
	mu               sync.Mutex
	accepted         time.Time
	readDeadlineSet  bool
	writeDeadlineSet bool
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *trackedConn) capDeadline(now time.Time) time.Time {
	deadline := now.Add(proxyIdleTimeout)
	if maxDeadline := c.accepted.Add(proxyMaxConnectionLife); maxDeadline.Before(deadline) {
		return maxDeadline
	}
	return deadline
}

func (c *trackedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlineSet = !t.IsZero()
	if !t.IsZero() {
		if maxDeadline := c.accepted.Add(proxyMaxConnectionLife); maxDeadline.Before(t) {
			t = maxDeadline
		}
	}
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *trackedConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadlineSet = !t.IsZero()
	if !t.IsZero() {
		if maxDeadline := c.accepted.Add(proxyMaxConnectionLife); maxDeadline.Before(t) {
			t = maxDeadline
		}
	}
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *trackedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlineSet = !t.IsZero()
	c.writeDeadlineSet = !t.IsZero()
	if !t.IsZero() {
		if maxDeadline := c.accepted.Add(proxyMaxConnectionLife); maxDeadline.Before(t) {
			t = maxDeadline
		}
	}
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *trackedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	managed := c.readDeadlineSet
	c.mu.Unlock()
	if !managed {
		_ = c.Conn.SetReadDeadline(c.capDeadline(time.Now()))
	}
	return c.Conn.Read(p)
}

func (c *trackedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	managed := c.writeDeadlineSet
	c.mu.Unlock()
	if !managed {
		_ = c.Conn.SetWriteDeadline(c.capDeadline(time.Now()))
	}
	return c.Conn.Write(p)
}

func randomHex(bytesCount int) string {
	buf := make([]byte, bytesCount)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(buf)*2)
	for i, b := range buf {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0xf]
	}
	return string(out)
}
