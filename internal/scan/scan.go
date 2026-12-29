// Package scan contains Orbitscale's dependency-free active probes. It deliberately
// does only read-only reconnaissance: TCP connect, banner, TLS and HTTP.
package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/time/rate"

	"github.com/orbitscale-oss/orbitscale/internal/egress"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/scope"
)

// Config configures a Scanner.
type Config struct {
	Concurrency   int
	Timeout       time.Duration
	RatePerSecond int
	MaxBody       int
	UserAgent     string
	AllowPublic   bool
	Dialer        egress.Dialer
}

// Scanner is safe for concurrent use.
type Scanner struct {
	cfg     Config
	limiter *rate.Limiter
}

// New returns a scanner with sane defaults.
func New(cfg Config) *Scanner {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 32
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 128 * 1024
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "Orbitscale/0.1 (agent-native recon; +https://github.com/orbitscale-oss/orbitscale)"
	}
	if cfg.Dialer == nil {
		cfg.Dialer = egress.Direct{}
	}
	var limiter *rate.Limiter
	if cfg.RatePerSecond > 0 {
		limiter = rate.NewLimiter(rate.Limit(cfg.RatePerSecond), max(1, cfg.RatePerSecond))
	}
	return &Scanner{cfg: cfg, limiter: limiter}
}

var defaultModules = []string{"tcp", "banner", "tls", "http", "favicon", "dns"}

// ScanHost probes one IP and returns a consolidated host observation.
func (s *Scanner) ScanHost(ctx context.Context, ip string, ports []int, modules []string, timeout time.Duration) (model.Host, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return model.Host{}, fmt.Errorf("invalid IP %q", ip)
	}
	addr = addr.Unmap()
	if scope.IsPublic(addr) && !s.cfg.AllowPublic {
		return model.Host{}, errors.New("public scanning is disabled on this agent")
	}
	if timeout <= 0 {
		timeout = s.cfg.Timeout
	}
	mods := moduleSet(modules)
	if len(mods) == 0 {
		mods = moduleSet(defaultModules)
	}
	now := time.Now().UTC()
	host := model.Host{IP: addr.String(), FirstSeen: now, LastSeen: now, Services: []model.Service{}}
	if _, ok := mods["dns"]; ok {
		host.Hostnames = reverseDNS(ctx, addr.String())
	}
	jobs := make(chan int)
	out := make(chan model.Service, len(ports))
	var wg sync.WaitGroup
	var firstEgressErr error
	var egressMu sync.Mutex
	var egressErrs atomic.Int32
	workers := min(s.cfg.Concurrency, max(1, len(ports)))
	for range workers {
		wg.Go(func() {
			for port := range jobs {
				svc, err := s.probePort(ctx, addr.String(), port, mods, timeout)
				if err != nil {
					egressErrs.Add(1)
					egressMu.Lock()
					if firstEgressErr == nil {
						firstEgressErr = err
					}
					egressMu.Unlock()
					continue
				}
				if svc != nil {
					out <- *svc
				}
			}
		})
	}
	go func() {
		for _, p := range ports {
			select {
			case jobs <- p:
			case <-ctx.Done():
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	go func() { wg.Wait(); close(out) }()
	for svc := range out {
		host.Services = append(host.Services, svc)
	}
	slices.SortFunc(host.Services, func(a, b model.Service) int {
		if a.Port != b.Port {
			return cmp.Compare(a.Port, b.Port)
		}
		return cmp.Compare(a.Transport, b.Transport)
	})
	if host.Hostnames == nil {
		host.Hostnames = []string{}
	}
	egressMu.Lock()
	defer egressMu.Unlock()
	if len(host.Services) == 0 && egressErrs.Load() > 0 && firstEgressErr != nil {
		return host, fmt.Errorf("egress/network failure while scanning %s: %w", host.IP, firstEgressErr)
	}
	return host, nil
}

func moduleSet(modules []string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, s := range modules {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}

func reverseDNS(ctx context.Context, ip string) []string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSuffix(strings.TrimSpace(n), ".")
		if n != "" {
			out = append(out, strings.ToLower(n))
		}
	}
	return out
}

func (s *Scanner) probePort(ctx context.Context, ip string, port int, mods map[string]struct{}, timeout time.Duration) (*model.Service, error) {
	if !portAllowed(port) {
		return nil, nil
	}
	if s.limiter != nil {
		if err := s.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	kind := portKind(port)
	jarmFP := ""
	if kind == "tls" && has(mods, "jarm") {
		if fp, err := s.jarmFingerprint(ctx, ip, port, timeout); err == nil {
			jarmFP = fp
		}
	}
	conn, err := s.dial(ctx, ip, port, timeout)
	if err != nil {
		if isEgressFailure(err) {
			return nil, err
		}
		return nil, nil
	}
	defer conn.Close()
	now := time.Now().UTC()
	svc := &model.Service{
		Port: port, Transport: "tcp", State: "open", Source: "probe",
		FirstSeen: now, LastSeen: now, Confidence: 40,
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if jarmFP != "" {
		svc.JARM = jarmFP
	}
	if port == 22 && has(mods, "banner") {
		if s.probeSSH(conn, svc, timeout) {
			return svc, nil
		}
	}
	if port == 3389 && has(mods, "rdp") {
		if s.probeRDP(conn, svc, timeout) {
			return svc, nil
		}
	}
	if port == 1883 && has(mods, "mqtt") {
		if s.probeMQTT(conn, svc, timeout) {
			return svc, nil
		}
	}
	// Protocol-specific active prompts that are safe and read-only.
	if port == 6379 && has(mods, "banner") {
		_, _ = conn.Write([]byte("PING\r\n"))
	}
	if port == 11211 && has(mods, "banner") {
		_, _ = conn.Write([]byte("version\r\n"))
	}

	if kind == "tls" && has(mods, "tls") {
		if tlsConn, ok := s.probeTLS(ctx, conn, svc, timeout); ok {
			if port == 8883 && has(mods, "mqtt") {
				if s.probeMQTT(tlsConn, svc, timeout) {
					return svc, nil
				}
			}
			if isWebTLS(port) && has(mods, "http") {
				if err := s.probeHTTP(tlsConn, svc, ip, port, "https", mods); err == nil {
					svc.Protocol = "https"
					if has(mods, "favicon") {
						svc.FaviconHash = s.faviconHash(ctx, ip, port, "https", timeout)
						if svc.FaviconHash != nil && svc.HTTP != nil {
							svc.HTTP.FaviconHash = svc.FaviconHash
						}
					}
				}
			}
			return svc, nil
		}
		// Record the TLS failure and fall through to plain probing. Some
		// services on 443 are plain HTTP or speak another protocol.
		addProbeError(svc, "tls_error")
		_ = conn.SetDeadline(time.Now().Add(timeout))
		kind = "generic"
	}

	if kind == "http" && has(mods, "http") {
		if err := s.probeHTTP(conn, svc, ip, port, "http", mods); err == nil {
			if has(mods, "favicon") {
				svc.FaviconHash = s.faviconHash(ctx, ip, port, "http", timeout)
				if svc.FaviconHash != nil && svc.HTTP != nil {
					svc.HTTP.FaviconHash = svc.FaviconHash
				}
			}
			return svc, nil
		}
		// Fall back to reading whatever the server sent before closing.
		if has(mods, "banner") {
			if raw, _ := readBanner(conn, timeout); len(raw) > 0 {
				setBanner(svc, raw)
				applyBannerFingerprint(svc, raw)
			}
		}
		guessByPort(svc)
		return svc, nil
	}

	// Generic port: read first, then only speak HTTP if the service did not
	// identify itself. This avoids sending HTTP requests to SSH et al.
	var raw []byte
	if has(mods, "banner") {
		readTO := min(timeout, 750*time.Millisecond)
		if bannerFirstPort(port) {
			readTO = min(timeout, 2*time.Second)
		}
		raw, _ = readBanner(conn, readTO)
		if len(raw) > 0 {
			setBanner(svc, raw)
			applyBannerFingerprint(svc, raw)
			if strings.HasPrefix(string(raw), "HTTP/") && has(mods, "http") {
				_ = parseHTTPRaw(raw, svc, ip, port, "http", s.cfg.MaxBody)
			}
		}
	}
	if len(raw) == 0 && svc.Protocol == "" {
		// A service that sends nothing is either HTTP, TLS, or something
		// request-driven. Try TLS first on non-standard ports so a TLS server
		// cannot be misclassified as plain HTTP by its "400 Bad Request"
		// response to a plaintext request.
		if has(mods, "tls") {
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if tlsConn, ok := s.probeTLS(ctx, conn, svc, timeout); ok {
				if has(mods, "http") {
					if err := s.probeHTTP(tlsConn, svc, ip, port, "https", mods); err == nil {
						svc.Protocol = "https"
						if has(mods, "favicon") {
							svc.FaviconHash = s.faviconHash(ctx, ip, port, "https", timeout)
							if svc.FaviconHash != nil && svc.HTTP != nil {
								svc.HTTP.FaviconHash = svc.FaviconHash
							}
						}
					}
				}
				return svc, nil
			}
		}
		if has(mods, "http") {
			// TLS failed or was not requested. The current connection may have
			// consumed a failed handshake, so use a fresh one.
			if s.limiter != nil {
				_ = s.limiter.Wait(ctx)
			}
			conn2, err := s.dial(ctx, ip, port, timeout)
			if err == nil {
				defer conn2.Close()
				_ = conn2.SetDeadline(time.Now().Add(timeout))
				if err := s.probeHTTP(conn2, svc, ip, port, "http", mods); err == nil {
					if has(mods, "favicon") {
						svc.FaviconHash = s.faviconHash(ctx, ip, port, "http", timeout)
						if svc.FaviconHash != nil && svc.HTTP != nil {
							svc.HTTP.FaviconHash = svc.FaviconHash
						}
					}
					return svc, nil
				}
			}
		}
	}
	guessByPort(svc)
	return svc, nil
}

func isEgressFailure(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*egress.Error](err); ok {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "connection refused") || strings.Contains(s, "i/o timeout") || strings.Contains(s, "timeout") {
		return false
	}
	return true
}

func (s *Scanner) dial(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, error) {
	return egress.DialTimeout(ctx, s.cfg.Dialer, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
}

func (s *Scanner) probeTLS(ctx context.Context, conn net.Conn, svc *model.Service, timeout time.Duration) (net.Conn, bool) {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- scanning TLS endpoints, not validating certificates
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"http/1.1"},
	}
	tlsConn := tls.Client(conn, cfg)
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		return nil, false
	}
	state := tlsConn.ConnectionState()
	info := &model.TLS{
		Version: tlsVersionName(state.Version),
		Cipher:  tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.Subject = cert.Subject.String()
		info.SubjectCN = cert.Subject.CommonName
		info.Issuer = cert.Issuer.String()
		info.IssuerCN = cert.Issuer.CommonName
		info.NotBefore = cert.NotBefore.UTC()
		info.NotAfter = cert.NotAfter.UTC()
		info.Serial = cert.SerialNumber.Text(16)
		sum := sha256.Sum256(cert.Raw)
		info.SHA256 = hex.EncodeToString(sum[:])
		info.SANs = append(info.SANs, cert.DNSNames...)
		for _, ip := range cert.IPAddresses {
			info.SANs = append(info.SANs, ip.String())
		}
		for _, u := range cert.URIs {
			info.SANs = append(info.SANs, u.String())
		}
		info.Expired = time.Now().After(cert.NotAfter)
		info.SelfSigned = cert.Subject.String() == cert.Issuer.String() && cert.CheckSignatureFrom(cert) == nil
		info.KeyBits = publicKeyBits(cert)
		info.KeyType = publicKeyType(cert)
	}
	svc.TLS = info
	svc.Confidence = max(svc.Confidence, 85)
	if svc.Protocol == "" {
		svc.Protocol = "tls"
	}
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	return tlsConn, true
}

func publicKeyBits(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen()
	case *ecdsa.PublicKey:
		return pub.Curve.Params().BitSize
	}
	return 0
}

func publicKeyType(cert *x509.Certificate) string {
	switch cert.PublicKeyAlgorithm {
	case x509.RSA:
		return "RSA"
	case x509.ECDSA:
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	case x509.DSA:
		return "DSA"
	}
	return ""
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func (s *Scanner) probeHTTP(conn net.Conn, svc *model.Service, ip string, port int, scheme string, mods map[string]struct{}) error {
	host := net.JoinHostPort(ip, strconv.Itoa(port))
	if port == 80 || port == 443 {
		host = ip
		if strings.Contains(ip, ":") {
			host = "[" + ip + "]"
		}
	}
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + s.cfg.UserAgent +
		"\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	_ = conn.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, int64(s.cfg.MaxBody)+128*1024))
	if err != nil && len(raw) == 0 {
		return err
	}
	if len(raw) == 0 {
		return errors.New("empty response")
	}
	return parseHTTPRaw(raw, svc, ip, port, scheme, s.cfg.MaxBody)
}

func parseHTTPRaw(raw []byte, svc *model.Service, ip string, port int, scheme string, maxBody int) error {
	req := &http.Request{Method: "GET"}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)))
	if err != nil && len(body) == 0 {
		return err
	}
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			if dec, err := io.ReadAll(io.LimitReader(zr, int64(maxBody))); err == nil {
				body = dec
			}
			_ = zr.Close()
		}
	}
	headers := map[string][]string{}
	count := 0
	for k, vals := range resp.Header {
		if count >= 48 {
			break
		}
		kept := make([]string, 0, min(4, len(vals)))
		for i, v := range vals {
			if i >= 4 {
				break
			}
			if len(v) > 512 {
				v = v[:512]
			}
			kept = append(kept, v)
		}
		headers[k] = kept
		count++
	}
	title, text := htmlTitleAndText(body)
	if title == "" {
		title = strings.TrimSpace(resp.Header.Get("Title"))
	}
	finalURL := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/"
	info := &model.HTTP{
		URL:         finalURL,
		FinalURL:    finalURL,
		Status:      resp.StatusCode,
		StatusLine:  resp.Proto + " " + resp.Status,
		Title:       title,
		Server:      resp.Header.Get("Server"),
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     headers,
		BodyHash:    bannerHash(body),
		BodyPreview: text,
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		info.Redirects = []string{loc}
	}
	svc.HTTP = info
	svc.Protocol = scheme
	svc.Confidence = max(svc.Confidence, 80)
	applyHTTPProduct(svc, resp.Header.Get("Server"), resp.Header.Get("X-Powered-By"))
	return nil
}

func htmlTitleAndText(body []byte) (string, string) {
	z := html.NewTokenizer(bytes.NewReader(body))
	var title, text strings.Builder
	inTitle, inSkip := false, 0
	for range 20000 {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken:
			name, _ := z.TagName()
			switch strings.ToLower(string(name)) {
			case "title":
				inTitle = true
			case "script", "style", "noscript":
				inSkip++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch strings.ToLower(string(name)) {
			case "title":
				inTitle = false
			case "script", "style", "noscript":
				if inSkip > 0 {
					inSkip--
				}
			}
		case html.TextToken:
			if inSkip > 0 {
				continue
			}
			t := strings.TrimSpace(string(z.Text()))
			if t == "" {
				continue
			}
			if inTitle && title.Len() < 512 {
				title.WriteString(t)
				title.WriteByte(' ')
			}
			if text.Len() < 4096 {
				text.WriteString(t)
				text.WriteByte(' ')
			}
		}
	}
	titleStr := strings.TrimSpace(title.String())
	if len(titleStr) > 256 {
		titleStr = titleStr[:256]
	}
	textStr := sanitizeText([]byte(text.String()), 512)
	if textStr == "" {
		textStr = sanitizeText(body, 512)
	}
	return titleStr, textStr
}

func (s *Scanner) faviconHash(ctx context.Context, ip string, port int, scheme string, timeout time.Duration) *int64 {
	u := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/favicon.ico"
	parsed, err := url.Parse(u)
	if err != nil {
		return nil
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return egress.DialTimeout(ctx, s.cfg.Dialer, network, address, timeout)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- favicon fetch from scanned targets may use self-signed certificates
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			// Never let an untrusted target redirect the agent to another host
			// or port (SSRF into metadata services, localhost, etc.).
			origin := via[0].URL
			if req.URL.Hostname() != origin.Hostname() || req.URL.Port() != origin.Port() {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", parsed.String(), nil)
	req.Header.Set("User-Agent", s.cfg.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil || len(data) == 0 {
		return nil
	}
	h := int64(shodanFaviconHash(data))
	return &h
}

func readBanner(conn net.Conn, timeout time.Duration) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(min(timeout, 2*time.Second)))
	var buf bytes.Buffer
	tmp := make([]byte, 2048)
	for buf.Len() < 8192 {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			break
		}
		if n < len(tmp) {
			break
		}
	}
	if buf.Len() == 0 {
		return nil, io.EOF
	}
	return buf.Bytes(), nil
}

func isWebTLS(port int) bool {
	switch port {
	case 443, 8443, 9443, 10443, 2053, 2083, 2087, 2096, 8843, 6443, 10250:
		return true
	}
	return false
}

func bannerFirstPort(port int) bool {
	switch port {
	case 21, 22, 23, 25, 110, 143, 587, 3306, 6379, 11211, 5900, 5901:
		return true
	}
	return false
}

func portKind(port int) string {
	switch port {
	case 443, 8443, 9443, 10443, 2053, 2083, 2087, 2096, 8843, 6443, 10250, 993, 995, 990, 636, 465, 5061, 853:
		return "tls"
	}
	if protocolForPort(port) == "http" {
		return "http"
	}
	return "generic"
}

func guessByPort(svc *model.Service) {
	if svc.Product != "" || svc.Protocol != "" {
		return
	}
	switch svc.Port {
	case 21:
		svc.Protocol, svc.Product = "ftp", "FTP"
	case 22:
		svc.Protocol, svc.Product = "ssh", "SSH"
	case 23:
		svc.Protocol = "telnet"
	case 25, 587:
		svc.Protocol, svc.Product = "smtp", "SMTP"
	case 110:
		svc.Protocol = "pop3"
	case 143:
		svc.Protocol = "imap"
	case 389, 636:
		svc.Protocol = "ldap"
	case 445:
		svc.Protocol = "smb"
	case 1433:
		svc.Protocol, svc.Product = "mssql", "Microsoft SQL Server"
	case 1521:
		svc.Protocol, svc.Product = "oracle", "Oracle"
	case 3306:
		svc.Protocol, svc.Product = "mysql", "MySQL"
	case 3389:
		svc.Protocol = "rdp"
	case 5432:
		svc.Protocol, svc.Product = "postgres", "PostgreSQL"
	case 5900, 5901:
		svc.Protocol, svc.Product = "vnc", "VNC"
	case 6379:
		svc.Protocol, svc.Product = "redis", "Redis"
	case 9200, 9300:
		svc.Protocol, svc.Product = "elasticsearch", "Elasticsearch"
	case 11211:
		svc.Protocol, svc.Product = "memcached", "memcached"
	case 27017:
		svc.Protocol, svc.Product = "mongodb", "MongoDB"
	}
	if svc.Protocol != "" {
		svc.Confidence = max(svc.Confidence, 30)
	}
}

func addProbeError(svc *model.Service, key string) {
	if svc.Extra == nil {
		svc.Extra = map[string]any{}
	}
	svc.Extra[key] = true
}

func has(m map[string]struct{}, k string) bool { _, ok := m[k]; return ok }

func portAllowed(p int) bool { return p > 0 && p <= 65535 }
