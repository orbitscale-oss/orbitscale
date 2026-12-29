package discovery

import (
	"fmt"
	"net/netip"
	"strings"
)

// PTRTargets expands the IPv4 /24 networks containing seed IPs into a bounded,
// deterministic set of reverse-DNS candidates. It is the bridge between DNS
// discovery and the stateful scan stage: an address observed for an in-scope
// name identifies one /24 worth of potential named hosts, but Orbitscale never
// expands an unbounded CIDR.
//
// The seed addresses themselves are always included first. Network and
// broadcast addresses are skipped. maxPrefixes and maxHosts are clamped to
// safe ceilings and default to 1 and 254.
func PTRTargets(ips []string, maxPrefixes, maxHosts int) []string {
	if maxPrefixes <= 0 {
		maxPrefixes = 1
	}
	if maxPrefixes > 8 {
		maxPrefixes = 8
	}
	if maxHosts <= 0 {
		maxHosts = 254
	}
	if maxHosts > 1024 {
		maxHosts = 1024
	}
	seenPrefix := map[string]struct{}{}
	prefixes := make([]string, 0, maxPrefixes)
	seenIP := map[string]struct{}{}
	out := make([]string, 0, min(maxHosts, 256))
	add := func(ip string) {
		if len(out) >= maxHosts {
			return
		}
		if _, ok := seenIP[ip]; ok {
			return
		}
		seenIP[ip] = struct{}{}
		out = append(out, ip)
	}
	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.Is4() {
			continue
		}
		bytes := addr.Unmap().As4()
		add(addr.Unmap().String())
		if len(prefixes) >= maxPrefixes {
			continue
		}
		prefix := fmt.Sprintf("%d.%d.%d.0/24", bytes[0], bytes[1], bytes[2])
		if _, ok := seenPrefix[prefix]; ok {
			continue
		}
		seenPrefix[prefix] = struct{}{}
		prefixes = append(prefixes, prefix)
	}
	for _, prefix := range prefixes {
		for host := 1; host <= 254; host++ {
			base := strings.TrimSuffix(prefix, "0/24")
			add(fmt.Sprintf("%s%d", base, host))
			if len(out) >= maxHosts {
				return out
			}
		}
	}
	return out
}
