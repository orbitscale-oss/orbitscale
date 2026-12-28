// Package proof verifies control of a domain with DNS TXT or a well-known HTTP
// file. It never scans beyond the single challenge record and never follows a
// redirect off the verified domain.
package proof

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

const (
	// DNSRecordPrefix is the label used for the TXT challenge.
	DNSRecordPrefix = "_orbitscale-challenge"
	// HTTPPath is the well-known path used for the HTTP challenge.
	HTTPPath = "/.well-known/orbitscale-verification.txt"
	// ValuePrefix is the preferred value prefix for both challenge forms.
	ValuePrefix = "orbitscale-verification="

	maxBodyBytes = 8 << 10
)

// Method values accepted by Verify.
const (
	MethodAuto = "auto"
	MethodDNS  = "dns"
	MethodHTTP = "http"
)

// Resolver is the subset of net.Resolver used by the verifier.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Options configures a Verifier.
type Options struct {
	Resolver    Resolver
	HTTPClient  *http.Client
	LookupLimit time.Duration
}

// Result describes one verification attempt. Success is true only when the
// challenge value was observed exactly.
type Result struct {
	Success   bool           `json:"success"`
	Method    string         `json:"method"`
	Domain    string         `json:"domain"`
	Challenge string         `json:"challenge"`
	Observed  string         `json:"observed,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// Verifier checks domain control.
type Verifier struct {
	resolver Resolver
	client   *http.Client
	timeout  time.Duration
}

// New builds a verifier. Lookups time out after 8 seconds by default.
func New(opts Options) *Verifier {
	v := &Verifier{
		resolver: opts.Resolver,
		client:   opts.HTTPClient,
		timeout:  opts.LookupLimit,
	}
	if v.resolver == nil {
		v.resolver = net.DefaultResolver
	}
	if v.timeout <= 0 {
		v.timeout = 8 * time.Second
	}
	if v.client == nil {
		v.client = &http.Client{Timeout: 10 * time.Second}
	}
	return v
}

// Challenge returns a new 128-bit hex challenge.
func Challenge() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// NormalizeDomain validates and canonicalizes a user-supplied domain. It
// accepts Unicode names, strips a trailing dot, and rejects URLs, IP literals,
// wildcards, ports, and paths.
func NormalizeDomain(raw string) (string, error) {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", errors.New("domain is required")
	}
	if strings.ContainsAny(d, "/:@ \t\r\n*?#") {
		return "", fmt.Errorf("invalid domain %q: use a bare hostname such as acme.com", raw)
	}
	if net.ParseIP(d) != nil {
		return "", fmt.Errorf("invalid domain %q: use a CIDR scope for IP addresses", raw)
	}
	ascii, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", raw, err)
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if len(ascii) > 253 {
		return "", errors.New("domain is too long")
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("invalid domain %q: an apex or subdomain with at least two labels is required", raw)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q: bad label", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q: labels cannot start or end with '-'", raw)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("invalid domain %q: invalid character", raw)
			}
		}
	}
	return ascii, nil
}

// DNSName returns the TXT record name for a domain.
func DNSName(domain string) string { return DNSRecordPrefix + "." + domain }

// DNSValue returns the preferred TXT record value.
func DNSValue(challenge string) string { return ValuePrefix + challenge }

// HTTPURL returns the preferred verification URL.
func HTTPURL(domain string) string { return "https://" + domain + HTTPPath }

// Verify checks the challenge with the requested method. MethodAuto tries DNS
// first and then HTTP. A returned error means the challenge was not observed.
func (v *Verifier) Verify(ctx context.Context, domain, challenge, method string) (Result, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return Result{Domain: domain, Challenge: challenge}, err
	}
	if strings.TrimSpace(challenge) == "" {
		return Result{Domain: d}, errors.New("challenge is required")
	}
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "", MethodAuto:
		return v.verifyAuto(ctx, d, challenge)
	case MethodDNS:
		return v.verifyDNS(ctx, d, challenge)
	case MethodHTTP:
		return v.verifyHTTP(ctx, d, challenge)
	default:
		return Result{Domain: d, Challenge: challenge}, fmt.Errorf("unsupported proof method %q: use auto, dns, or http", method)
	}
}

func (v *Verifier) verifyAuto(ctx context.Context, domain, challenge string) (Result, error) {
	dnsRes, dnsErr := v.verifyDNS(ctx, domain, challenge)
	if dnsErr == nil {
		return dnsRes, nil
	}
	httpRes, httpErr := v.verifyHTTP(ctx, domain, challenge)
	if httpErr == nil {
		return httpRes, nil
	}
	details := map[string]any{
		"dns":  map[string]any{"error": dnsErr.Error()},
		"http": map[string]any{"error": httpErr.Error()},
	}
	return Result{
		Domain: domain, Challenge: challenge, Method: MethodAuto,
		Details: details,
	}, fmt.Errorf("domain challenge not found: dns: %w; http: %w", dnsErr, httpErr)
}

func (v *Verifier) verifyDNS(ctx context.Context, domain, challenge string) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	name := DNSName(domain)
	records, err := v.resolver.LookupTXT(ctx, name)
	res := Result{Method: MethodDNS, Domain: domain, Challenge: challenge}
	if err != nil {
		res.Details = map[string]any{"record_name": name, "expected": DNSValue(challenge)}
		return res, fmt.Errorf("lookup TXT %s: %w", name, err)
	}
	res.Details = map[string]any{"record_name": name, "records": records, "expected": DNSValue(challenge)}
	for _, record := range records {
		clean := strings.TrimSpace(strings.ReplaceAll(record, "\n", ""))
		if matchesChallenge(clean, challenge) {
			res.Success = true
			res.Observed = clean
			return res, nil
		}
	}
	if len(records) > 0 {
		res.Observed = strings.Join(records, " | ")
	}
	return res, fmt.Errorf("TXT %s does not contain the challenge value", name)
}

func (v *Verifier) verifyHTTP(ctx context.Context, domain, challenge string) (Result, error) {
	res := Result{Method: MethodHTTP, Domain: domain, Challenge: challenge, Details: map[string]any{}}
	var lastErr error
	for _, scheme := range []string{"https", "http"} {
		u := scheme + "://" + domain + HTTPPath
		body, finalURL, status, err := v.fetch(ctx, u, domain)
		if err != nil {
			res.Details[scheme] = map[string]any{"url": u, "error": err.Error()}
			lastErr = err
			continue
		}
		observed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
		res.Details[scheme] = map[string]any{"url": finalURL, "status": status, "body": truncate(observed, 256)}
		res.Observed = observed
		if status != http.StatusOK {
			lastErr = fmt.Errorf("%s returned HTTP %d", finalURL, status)
			continue
		}
		if matchesChallenge(observed, challenge) {
			res.Success = true
			res.Observed = observed
			return res, nil
		}
		lastErr = fmt.Errorf("%s does not contain the challenge value", finalURL)
	}
	if lastErr == nil {
		lastErr = errors.New("challenge not found")
	}
	return res, lastErr
}

func (v *Verifier) fetch(ctx context.Context, rawURL, domain string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", rawURL, 0, err
	}
	req.Header.Set("User-Agent", "OrbitscaleDomainVerifier/1.0")
	req.Header.Set("Accept", "text/plain")
	client := *v.client
	baseRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		host := req.URL.Hostname()
		if !strings.EqualFold(host, domain) {
			return fmt.Errorf("redirect left the verified domain (%s)", host)
		}
		if baseRedirect != nil {
			return baseRedirect(req, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", rawURL, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return "", resp.Request.URL.String(), resp.StatusCode, err
	}
	return string(body), resp.Request.URL.String(), resp.StatusCode, nil
}

func matchesChallenge(observed, challenge string) bool {
	if observed == challenge {
		return true
	}
	for _, prefix := range []string{ValuePrefix, "orbitscale=", "orbitscale-verify="} {
		if observed == prefix+challenge {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Instructions is the human-facing proof recipe for a domain.
type Instructions struct {
	Domain     string `json:"domain"`
	Challenge  string `json:"challenge"`
	DNSName    string `json:"dns_name"`
	DNSType    string `json:"dns_type"`
	DNSValue   string `json:"dns_value"`
	HTTPURL    string `json:"http_url"`
	HTTPMethod string `json:"http_method"`
	HTTPBody   string `json:"http_body"`
}

// InstructionsFor builds the DNS and HTTP instructions for a challenge.
func InstructionsFor(domain, challenge string) Instructions {
	d, err := NormalizeDomain(domain)
	if err != nil {
		d = strings.ToLower(strings.TrimSpace(domain))
	}
	return Instructions{
		Domain:     d,
		Challenge:  challenge,
		DNSName:    DNSName(d),
		DNSType:    "TXT",
		DNSValue:   DNSValue(challenge),
		HTTPURL:    HTTPURL(d),
		HTTPMethod: http.MethodGet,
		HTTPBody:   DNSValue(challenge),
	}
}

// SafeRedirect validates a post-login redirect path. Only same-origin absolute
// paths are allowed; anything else falls back to "/ui/".
func SafeRedirect(raw string) string {
	if raw == "" {
		return "/ui/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/ui/"
	}
	return u.RequestURI()
}
