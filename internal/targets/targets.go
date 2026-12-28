// Package targets turns scopes (CIDRs, ASNs, countries) into prefixes.
package targets

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Prefix is one routable CIDR.
type Prefix struct {
	CIDR    string `json:"cidr"`
	Country string `json:"country,omitempty"`
	ASN     int64  `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`
}

// Fetcher resolves ASN/country scopes through RIPEstat.
type Fetcher struct {
	HTTP    *http.Client
	BaseURL string
}

func NewFetcher() *Fetcher {
	return &Fetcher{HTTP: &http.Client{Timeout: 60 * time.Second}, BaseURL: "https://stat.ripe.net"}
}

func (f *Fetcher) get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	u := strings.TrimRight(f.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Orbitscale/0.1 (target sources)")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RIPEstat %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// ASN accepts "AS13335" or "13335".
func ASNNumber(v string) (int64, error) {
	v = strings.TrimPrefix(strings.TrimSpace(strings.ToUpper(strings.TrimSpace(v))), "AS")
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid ASN %q", v)
	}
	return n, nil
}

// FetchASN returns announced prefixes for an ASN.
func (f *Fetcher) FetchASN(ctx context.Context, asn int64) ([]Prefix, error) {
	body, err := f.get(ctx, "/data/announced-prefixes/data.json", url.Values{"resource": {fmt.Sprintf("AS%d", asn)}})
	if err != nil {
		return nil, err
	}
	return ParseASN(body, asn)
}

// ParseASN parses the announced-prefixes response.
func ParseASN(body []byte, asn int64) ([]Prefix, error) {
	var env struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse ASN prefixes: %w", err)
	}
	out := make([]Prefix, 0, len(env.Data.Prefixes))
	for _, p := range env.Data.Prefixes {
		if p.Prefix != "" {
			out = append(out, Prefix{CIDR: p.Prefix, ASN: asn})
		}
	}
	return out, nil
}

// FetchCountry returns the current country resource list (IPv4 prefixes).
func (f *Fetcher) FetchCountry(ctx context.Context, cc string) ([]Prefix, error) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		return nil, fmt.Errorf("invalid country code %q", cc)
	}
	body, err := f.get(ctx, "/data/country-resource-list/data.json", url.Values{
		"resource":  {cc},
		"v4_format": {"prefix"},
	})
	if err != nil {
		return nil, err
	}
	return ParseCountry(body, cc)
}

// ParseCountry parses the country resource list response.
func ParseCountry(body []byte, cc string) ([]Prefix, error) {
	var env struct {
		Data struct {
			Resources struct {
				IPv4 []string `json:"ipv4"`
			} `json:"resources"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse country prefixes: %w", err)
	}
	out := make([]Prefix, 0, len(env.Data.Resources.IPv4))
	for _, p := range env.Data.Resources.IPv4 {
		if p != "" {
			out = append(out, Prefix{CIDR: p, Country: strings.ToUpper(cc)})
		}
	}
	return out, nil
}

// ParseCIDRList parses a comma/space/newline separated CIDR list.
func ParseCIDRList(raw, country string, asn int64, org string) []Prefix {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' })
	out := make([]Prefix, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		out = append(out, Prefix{CIDR: f, Country: country, ASN: asn, Org: org})
	}
	return out
}

// SplitForCrawl splits IPv4 prefixes into chunks small enough to schedule
// without expanding millions of hosts at once. IPv6 prefixes are left intact.
func SplitForCrawl(prefixes []Prefix, maxBits int) []Prefix {
	if maxBits < 0 || maxBits > 32 {
		maxBits = 24
	}
	out := make([]Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		pref, err := netip.ParsePrefix(p.CIDR)
		if err != nil || !pref.Addr().Is4() || pref.Bits() >= maxBits {
			out = append(out, p)
			continue
		}
		splitRecursive(pref, maxBits, p, &out)
	}
	return out
}

func splitPrefix(p netip.Prefix, bits int) (netip.Prefix, netip.Prefix) {
	left := netip.PrefixFrom(p.Addr(), bits).Masked()
	rightAddr := left.Addr()
	// Flip the lowest bit of the new network portion.
	b := rightAddr.As4()
	idx := (bits - 1) / 8
	b[idx] |= 1 << (7 - uint((bits-1)%8))
	rightAddr = netip.AddrFrom4(b)
	return left, netip.PrefixFrom(rightAddr, bits).Masked()
}

func splitRecursive(p netip.Prefix, maxBits int, base Prefix, out *[]Prefix) {
	if p.Bits() >= maxBits {
		*out = append(*out, Prefix{CIDR: p.String(), Country: base.Country, ASN: base.ASN, Org: base.Org})
		return
	}
	left, right := splitPrefix(p, p.Bits()+1)
	splitRecursive(left, maxBits, base, out)
	splitRecursive(right, maxBits, base, out)
}

// IPv4Only filters prefixes for the current scheduler, which budgets in /24
// chunks. IPv6 discovery is a separate scale-up step.
func IPv4Only(prefixes []Prefix) []Prefix {
	out := make([]Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if pref, err := netip.ParsePrefix(p.CIDR); err == nil && pref.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// Resolve turns a target source kind/value into crawl /24 chunks.
func Resolve(ctx context.Context, kind, value, name string) ([]Prefix, error) {
	fetcher := NewFetcher()
	var prefixes []Prefix
	var err error
	switch kind {
	case "cidr", "cidrs":
		prefixes = ParseCIDRList(value, "", 0, name)
	case "asn":
		asn, e := ASNNumber(value)
		if e != nil {
			return nil, e
		}
		prefixes, err = fetcher.FetchASN(ctx, asn)
	case "country":
		prefixes, err = fetcher.FetchCountry(ctx, value)
	default:
		return nil, fmt.Errorf("unsupported source kind %q", kind)
	}
	if err != nil {
		return nil, err
	}
	return SplitForCrawl(IPv4Only(prefixes), 24), nil
}
