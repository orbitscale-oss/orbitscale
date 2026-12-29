// Package safehttp builds HTTP clients for outbound requests to URLs supplied
// by tenants or administrators. It blocks loopback, private, link-local, and
// other non-public destinations by default, re-checks every redirect, and
// pins the connection to the resolved address so DNS rebinding cannot change
// the destination between validation and dialing.
package safehttp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Options controls the outbound policy.
type Options struct {
	// Timeout bounds the whole request. Zero means 15 seconds.
	Timeout time.Duration
	// AllowPrivate disables destination filtering. Use only for deployments
	// that intentionally deliver to an internal network.
	AllowPrivate bool
	// AllowHosts is an explicit allow-list of hostnames or CIDR prefixes that
	// may resolve to private addresses even when AllowPrivate is false.
	AllowHosts []string
	// MaxRedirects bounds redirect chains. Zero means 5.
	MaxRedirects int
}

// ErrBlockedDestination is returned when a URL or resolved address is not
// allowed by policy. It never includes credentials from the original URL.
var ErrBlockedDestination = errors.New("destination is not allowed")

// Policy is a parsed destination policy.
type Policy struct {
	AllowPrivate bool
	allowNames   map[string]struct{}
	allowPrefix  []netip.Prefix
}

// New validates options and builds a client. A nil client has no global
// timeout, so callers should always use this constructor.
func New(opts Options) *http.Client {
	policy := NewPolicy(opts)
	timeout := cmp.Or(opts.Timeout, 15*time.Second)
	if timeout < 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		// Do not honor ambient proxy variables: a proxy would resolve the
		// destination itself and bypass the dial-time address check.
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("split destination: %w", err)
			}
			ips, err := resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			allowed := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				if policy.Allows(host, ip) {
					allowed = append(allowed, ip)
				}
			}
			if len(allowed) == 0 {
				return nil, fmt.Errorf("%w: %s", ErrBlockedDestination, host)
			}
			var lastErr error
			for _, ip := range allowed {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = ErrBlockedDestination
			}
			return nil, lastErr
		},
	}
	maxRedirects := cmp.Or(opts.MaxRedirects, 5)
	if maxRedirects < 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if err := policy.ValidateURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

// NewPolicy parses an Options value into a reusable policy.
func NewPolicy(opts Options) *Policy {
	p := &Policy{AllowPrivate: opts.AllowPrivate, allowNames: map[string]struct{}{}}
	for _, raw := range opts.AllowHosts {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			p.allowPrefix = append(p.allowPrefix, prefix.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			p.allowPrefix = append(p.allowPrefix, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			continue
		}
		p.allowNames[strings.ToLower(strings.TrimSuffix(raw, "."))] = struct{}{}
	}
	return p
}

// ValidateURL checks scheme, credentials, and host syntax. Resolution checks
// happen again at dial time so a hostname cannot be rebound after this call.
func ValidateURL(raw string) error {
	return NewPolicy(Options{}).ValidateURL(raw)
}

// ValidateURL checks one URL against the policy.
func (p *Policy) ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: only http and https are supported", ErrBlockedDestination)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in URLs are not supported", ErrBlockedDestination)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrBlockedDestination)
	}
	if ip, err := netip.ParseAddr(host); err == nil && !p.Allows(host, ip.Unmap()) {
		return fmt.Errorf("%w: %s", ErrBlockedDestination, host)
	}
	return nil
}

// Allows reports whether a host resolving to ip may be dialed.
func (p *Policy) Allows(host string, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if p.AllowPrivate || p.explicitlyAllowed(host, ip) {
		return true
	}
	return isPublic(ip)
}

func (p *Policy) explicitlyAllowed(host string, ip netip.Addr) bool {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if _, ok := p.allowNames[name]; ok {
		return true
	}
	for _, prefix := range p.allowPrefix {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func isPublic(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8",       // "this" network
	"100.64.0.0/10",   // carrier-grade NAT
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved
	"255.255.255.255/32",
	"2001:db8::/32",  // documentation
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use prefix
	"::/96",          // deprecated IPv4-compatible IPv6
	"100::/64",       // discard-only
	"2001::/23",      // IETF protocol assignments / Teredo / benchmarking
	"2002::/16",      // 6to4
	"fc00::/7",       // unique local (IsPrivate covers, kept explicit)
	"fe80::/10",      // link local
	"ff00::/8",       // multicast
)

func mustPrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, value := range raw {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			panic("safehttp: bad prefix " + value + ": " + err.Error())
		}
		out = append(out, p)
	}
	return out
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve destination: %w", err)
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.Unmap())
	}
	return out, nil
}
