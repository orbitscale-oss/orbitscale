package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/orbitscale-oss/orbitscale/internal/egress"
)

type frameworkEgressCache struct {
	mu        sync.Mutex
	ip        string
	iface     string
	source    string
	fetchedAt time.Time
	group     singleflight.Group
}

const (
	frameworkEgressFreshTTL = 60 * time.Second
	frameworkEgressStaleTTL = 10 * time.Minute
)

var frameworkEgressIPCache frameworkEgressCache

var frameworkEgressProbeURL = "https://api.ipify.org"

func normalizeFrameworkEgressInterface(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "direct") || strings.EqualFold(value, "none") {
		return ""
	}
	return value
}

// frameworkPublicEgressIPForInterface returns the current public egress IP by
// binding the probe socket to the configured local interface. This is the IP
// target-side allowlists need, and it rotates when the tunnel rotates. Results
// are cached briefly so opening many task pages does not generate extra
// external probes. An empty/direct interface disables probing.
func cachedFrameworkEgressIP(source string) (ip, iface string, fresh, stale bool) {
	frameworkEgressIPCache.mu.Lock()
	defer frameworkEgressIPCache.mu.Unlock()
	if frameworkEgressIPCache.ip == "" || frameworkEgressIPCache.source != source {
		return "", "", false, false
	}
	age := time.Since(frameworkEgressIPCache.fetchedAt)
	if age < frameworkEgressFreshTTL {
		return frameworkEgressIPCache.ip, frameworkEgressIPCache.iface, true, false
	}
	if age < frameworkEgressStaleTTL {
		return frameworkEgressIPCache.ip, frameworkEgressIPCache.iface, false, true
	}
	return "", "", false, false
}

func resolveFrameworkEgressCached(ctx context.Context, source string, fetch func(context.Context) (string, string)) (string, string) {
	ip, iface, fresh, stale := cachedFrameworkEgressIP(source)
	if fresh {
		return ip, iface
	}
	run := func(rctx context.Context) (string, string) {
		type res struct {
			ip    string
			iface string
		}
		v, _, _ := frameworkEgressIPCache.group.Do(source, func() (any, error) {
			if cip, cif, cfresh, _ := cachedFrameworkEgressIP(source); cfresh {
				return res{ip: cip, iface: cif}, nil
			}
			fip, fif := fetch(rctx)
			if fip != "" {
				storeFrameworkEgressIP(source, fip, fif)
			}
			return res{ip: fip, iface: fif}, nil
		})
		r := v.(res)
		return r.ip, r.iface
	}
	if stale {
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			_, _ = run(rctx)
		}()
		return ip, iface
	}
	return run(context.WithoutCancel(ctx))
}

func storeFrameworkEgressIP(source, ip, iface string) {
	frameworkEgressIPCache.mu.Lock()
	frameworkEgressIPCache.ip = ip
	frameworkEgressIPCache.iface = iface
	frameworkEgressIPCache.source = source
	frameworkEgressIPCache.fetchedAt = time.Now()
	frameworkEgressIPCache.mu.Unlock()
}

func frameworkPublicEgressIPForInterface(ctx context.Context, iface string) (ip, resolvedIface string) {
	iface = normalizeFrameworkEgressInterface(iface)
	if iface == "" {
		return "", ""
	}
	source := "iface:" + iface
	return resolveFrameworkEgressCached(ctx, source, func(rctx context.Context) (string, string) {
		if _, err := net.InterfaceByName(iface); err != nil {
			return "", ""
		}
		dialer := &net.Dialer{
			Timeout: 3 * time.Second,
			Control: func(_, _ string, c syscall.RawConn) error {
				var sockErr error
				if err := c.Control(func(fd uintptr) {
					sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
				}); err != nil {
					return err
				}
				return sockErr
			},
		}
		transport := &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 3 * time.Second,
		}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		ip, ok := probeFrameworkEgressIP(rctx, client)
		if !ok {
			return "", ""
		}
		return ip, iface
	})
}

func probeFrameworkEgressIP(ctx context.Context, client *http.Client) (string, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, frameworkEgressProbeURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "Orbitscale egress check")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", false
	}
	parsed := net.ParseIP(strings.TrimSpace(string(body)))
	if parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsUnspecified() {
		return "", false
	}
	return parsed.String(), true
}

func frameworkEgressProxies(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "direct") || strings.EqualFold(raw, "none") {
		return nil
	}
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == '|' || r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		part = strings.TrimSpace(part)
		if part == "" || strings.EqualFold(part, "direct") || strings.EqualFold(part, "none") {
			continue
		}
		if strings.EqualFold(part, "vpn") {
			out = append(out, "vpn")
			continue
		}
		u, err := url.Parse(part)
		if err != nil || u.Host == "" {
			continue
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5", "socks5h":
			out = append(out, u.String())
		}
	}
	return out
}

func frameworkEgressTransport(proxy string) (*http.Transport, error) {
	if strings.EqualFold(proxy, "vpn") {
		d, err := egress.FromURL("vpn")
		if err != nil {
			return nil, err
		}
		return &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second}, nil
	}
	u, err := url.Parse(proxy)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(u.Scheme, "socks5") || strings.EqualFold(u.Scheme, "socks5h") {
		d, err := egress.FromURL(proxy)
		if err != nil {
			return nil, err
		}
		return &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second}, nil
	}
	return &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second}, nil
}

func frameworkPublicEgressIPForProxies(ctx context.Context, proxies []string) (string, string) {
	if len(proxies) == 0 {
		return "", ""
	}
	source := "proxy:" + strings.Join(proxies, "|")
	return resolveFrameworkEgressCached(ctx, source, func(rctx context.Context) (string, string) {
		for _, proxy := range proxies {
			transport, err := frameworkEgressTransport(proxy)
			if err != nil {
				continue
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			if ip, ok := probeFrameworkEgressIP(rctx, client); ok {
				return ip, ""
			}
		}
		return "", ""
	})
}

func (s *Server) handleFrameworkEgress(w http.ResponseWriter, r *http.Request) {
	configuredIface := ""
	agentEgress := ""
	id := ""
	if s != nil {
		configuredIface = normalizeFrameworkEgressInterface(s.cfg.FrameworkEgressInterface)
		agentEgress = s.cfg.AgentEgress
		id = strings.TrimSpace(s.cfg.AgentEgressID)
	}
	if configuredIface == "" {
		configuredIface = normalizeFrameworkEgressInterface(os.Getenv("ORBITSCALE_FRAMEWORK_EGRESS_INTERFACE"))
	}
	if agentEgress == "" {
		agentEgress = os.Getenv("ORBITSCALE_AGENT_EGRESS")
	}
	proxies := frameworkEgressProxies(agentEgress)
	ip, iface := "", ""
	if configuredIface != "" {
		ip, iface = frameworkPublicEgressIPForInterface(r.Context(), configuredIface)
	} else if len(proxies) > 0 {
		ip, iface = frameworkPublicEgressIPForProxies(r.Context(), proxies)
	}
	enabled := configuredIface != "" || len(proxies) > 0
	status := "disabled"
	if enabled {
		status = "unavailable"
		if ip != "" {
			status = "active"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"ip":                   ip,
			"interface":            iface,
			"configured_interface": configuredIface,
			"enabled":              enabled,
			"status":               status,
			"id":                   id,
		},
	})
}
