// Package scope expands scan targets and enforces safe scanning boundaries.
package scope

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Config controls target expansion.
type Config struct {
	AllowPublic bool
	MaxHosts    int
	Exclusions  []netip.Prefix
}

// Expand resolves IPs, CIDRs, and hostnames into a deduplicated, sorted list of
// addresses. Public ranges require AllowPublic; loopback and private ranges are
// always allowed for local testing.
func Expand(ctx context.Context, targets []string, cfg Config) ([]string, error) {
	if cfg.MaxHosts <= 0 {
		cfg.MaxHosts = 65536
	}
	seen := map[netip.Addr]struct{}{}
	var out []string
	add := func(a netip.Addr) error {
		if !a.IsValid() {
			return nil
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return nil
		}
		for _, ex := range cfg.Exclusions {
			if ex.Contains(a) {
				return nil
			}
		}
		if isPublic(a) && !cfg.AllowPublic {
			return fmt.Errorf("target %s is public; set allow_public=true and enable it on the server", a)
		}
		if _, ok := seen[a]; ok {
			return nil
		}
		if len(out) >= cfg.MaxHosts {
			return fmt.Errorf("target expansion exceeds %d hosts; split the scan", cfg.MaxHosts)
		}
		seen[a] = struct{}{}
		out = append(out, a.String())
		return nil
	}
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			p = p.Masked()
			if p.Addr().Is4() && p.Bits() < 0 {
				return nil, fmt.Errorf("invalid prefix %s", raw)
			}
			// Refuse accidentally enormous expansions before iterating.
			count := uint64(1)
			if p.Addr().Is4() {
				count = uint64(1) << (32 - p.Bits())
			} else if p.Bits() < 128 {
				if 128-p.Bits() >= 63 {
					count = uint64(cfg.MaxHosts) + 1
				} else {
					count = uint64(1) << (128 - p.Bits())
				}
			}
			if count > uint64(cfg.MaxHosts) {
				return nil, fmt.Errorf("prefix %s expands to more than %d hosts; split the scan", raw, cfg.MaxHosts)
			}
			for a := p.Addr(); p.Contains(a); a = a.Next() {
				if err := add(a); err != nil {
					return nil, err
				}
				if !a.Next().IsValid() {
					break
				}
			}
			continue
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			if err := add(a); err != nil {
				return nil, err
			}
			continue
		}
		// Hostname: resolve A and AAAA.
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", raw)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", raw, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %s: no addresses", raw)
		}
		for _, a := range ips {
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func isPublic(a netip.Addr) bool {
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return false
	}
	return a.IsGlobalUnicast()
}

// IsPublic reports whether a single address is globally routable.
func IsPublic(a netip.Addr) bool { return isPublic(a.Unmap()) }

var presets = map[string][]int{
	"web": {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9000, 9443},
	"common": {
		21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 587, 636,
		993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5601, 5672, 5900, 5984,
		6379, 6443, 7001, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 27017,
	},
	"db":                 {1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 9300, 11211, 27017},
	"mail":               {25, 110, 143, 465, 587, 993, 995},
	"remote":             {22, 23, 3389, 5900, 5901, 5985, 5986},
	"tls":                tlsPorts,
	"uncommon":           uncommonPorts,
	"web_admin":          webAdminPorts,
	"web_min":            webMinPorts,
	"tls_ports":          tlsPorts,
	"uncommon_ports_web": uncommonPorts,
	"uncommon-web":       uncommonPorts,
	"top_web_admin":      webAdminPorts,
	"top-web-admin":      webAdminPorts,
	"web-admin":          webAdminPorts,
	"web-min":            webMinPorts,
}

// top100 is a pragmatic, recognizable port set for first runs.
var top100 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
	139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
	554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
	1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
	4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
	6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000,
	32768, 49152, 49153, 49154, 49155, 49156, 49157,
}

// ParsePorts expands a port specification such as "top100", "web,3389",
// "1-1024", or "80,443". Results are sorted and deduplicated.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" {
		spec = "top100"
	}
	seen := map[int]struct{}{}
	add := func(p int) error {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d out of range", p)
		}
		seen[p] = struct{}{}
		return nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if list, ok := presets[part]; ok {
			for _, p := range list {
				_ = add(p)
			}
			continue
		}
		switch part {
		case "top100", "top", "default":
			for _, p := range top100 {
				_ = add(p)
			}
			continue
		case "all":
			for p := 1; p <= 65535; p++ {
				seen[p] = struct{}{}
			}
			continue
		}
		if strings.Contains(part, "-") {
			lo, hi, ok := strings.Cut(part, "-")
			if !ok {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			a, err1 := strconv.Atoi(strings.TrimSpace(lo))
			b, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || a > b {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			if b-a > 65535 {
				return nil, fmt.Errorf("port range %q is too large", part)
			}
			for p := a; p <= b; p++ {
				if err := add(p); err != nil {
					return nil, err
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("unknown port or preset %q", part)
		}
		if err := add(p); err != nil {
			return nil, err
		}
	}
	out := slices.Sorted(maps.Keys(seen))
	if len(out) == 0 {
		return nil, fmt.Errorf("no ports selected")
	}
	return out, nil
}
