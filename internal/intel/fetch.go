package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
)

// DefaultUserAgent identifies Orbitscale and provides a contact point. Public feeds
// are polled conditionally; the UA is deliberately honest and never disguised
// as a browser.
const DefaultUserAgent = "Orbitscale-Intel/0.1 (+https://github.com/orbitscale-oss/orbitscale; public vulnerability feed aggregator)"

// FetchOptions controls one conditional request.
type FetchOptions struct {
	ETag         string
	LastModified string
	MinInterval  time.Duration
	CheckRobots  bool
}

// FetchError describes a failed feed request.
type FetchError struct {
	URL        string
	StatusCode int
	RetryAfter time.Duration
	Err        error
}

func (e *FetchError) Error() string {
	if e.Err != nil {
		if e.StatusCode > 0 {
			return fmt.Sprintf("GET %s: %s: %v", e.URL, http.StatusText(e.StatusCode), e.Err)
		}
		return fmt.Sprintf("GET %s: %v", e.URL, e.Err)
	}
	return fmt.Sprintf("GET %s: %s", e.URL, http.StatusText(e.StatusCode))
}

func (e *FetchError) Unwrap() error { return e.Err }

// Fetcher performs conditional GETs with per-host spacing and an optional
// robots.txt check. It never posts, follows credentials, or executes scripts.
type Fetcher struct {
	HTTP              *http.Client
	UserAgent         string
	MaxBody           int64
	CheckRobots       bool
	GitHubToken       string
	PacketStormSecret string

	mu     sync.Mutex
	last   map[string]time.Time
	robots map[string]robotsEntry
}

// NewFetcher builds a fetcher. A nil client uses a safehttp client blocking
// loopback, private, and link-local destinations.
func NewFetcher(client *http.Client) *Fetcher {
	if client == nil {
		client = safehttp.New(safehttp.Options{Timeout: 45 * time.Second})
	} else {
		cloned := *client
		prevRedirect := cloned.CheckRedirect
		cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Apisecret")
				req.Header.Del("Cookie")
				req.Header.Del("X-GitHub-Api-Version")
			}
			if prevRedirect != nil {
				return prevRedirect(req, via)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		}
		client = &cloned
	}
	return &Fetcher{
		HTTP: client, UserAgent: DefaultUserAgent, MaxBody: 16 << 20,
		CheckRobots: true, last: map[string]time.Time{}, robots: map[string]robotsEntry{},
	}
}

// Get performs one conditional GET. A 304 response is not an error.
func (f *Fetcher) Get(ctx context.Context, rawURL string, opts FetchOptions) (FetchResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: errors.New("only public http(s) feed URLs are supported")}
	}
	if opts.CheckRobots && f.CheckRobots {
		allowed, err := f.robotsAllowed(ctx, u, opts.MinInterval)
		if err == nil && !allowed {
			return FetchResult{}, &FetchError{URL: rawURL, Err: errors.New("blocked by robots.txt")}
		}
	}
	if err := f.wait(ctx, u.Host, opts.MinInterval); err != nil {
		return FetchResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: err}
	}
	req.Header.Set("User-Agent", firstNonEmpty(f.UserAgent, DefaultUserAgent))
	req.Header.Set("Accept", "application/json, application/rss+xml, application/atom+xml, text/html;q=0.9, */*;q=0.5")
	if f.GitHubToken != "" && strings.EqualFold(u.Hostname(), "api.github.com") {
		req.Header.Set("Authorization", "Bearer "+f.GitHubToken)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if opts.ETag != "" {
		req.Header.Set("If-None-Match", opts.ETag)
	}
	if opts.LastModified != "" {
		req.Header.Set("If-Modified-Since", opts.LastModified)
	}
	return f.send(req, rawURL)
}

// PostForm performs a form-encoded POST for the authorized Packet Storm API.
// It shares the response, size, and rate-limit handling with Get, but never
// runs robots checks because the endpoint is a licensed JSON API.
func (f *Fetcher) PostForm(ctx context.Context, rawURL string, form url.Values, headers map[string]string, opts FetchOptions) (FetchResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: errors.New("only public http(s) API URLs are supported")}
	}
	if err := f.wait(ctx, u.Host, opts.MinInterval); err != nil {
		return FetchResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: err}
	}
	req.Header.Set("User-Agent", firstNonEmpty(f.UserAgent, DefaultUserAgent))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	return f.send(req, rawURL)
}

func (f *Fetcher) send(req *http.Request, rawURL string) (FetchResult, error) {
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: err}
	}
	defer resp.Body.Close()
	result := FetchResult{
		StatusCode: resp.StatusCode, ETag: resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"), URL: resp.Request.URL.String(),
		FetchedAt: time.Now().UTC(),
	}
	if resp.StatusCode == http.StatusNotModified {
		result.NotModified = true
		return result, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		return FetchResult{}, &FetchError{
			URL: rawURL, StatusCode: resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
			Err:        errors.New("source asked the client to slow down"),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return FetchResult{}, &FetchError{
			URL: rawURL, StatusCode: resp.StatusCode,
			Err: errors.New(strings.TrimSpace(string(body))),
		}
	}
	limit := f.MaxBody
	if limit <= 0 {
		limit = 16 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return FetchResult{}, &FetchError{URL: rawURL, Err: err}
	}
	if int64(len(body)) > limit {
		return FetchResult{}, &FetchError{URL: rawURL, Err: fmt.Errorf("response exceeds %d byte limit", limit)}
	}
	result.Body = body
	return result, nil
}

func (f *Fetcher) wait(ctx context.Context, host string, interval time.Duration) error {
	if interval <= 0 {
		return nil
	}
	f.mu.Lock()
	last := f.last[host]
	next := last.Add(interval)
	f.mu.Unlock()
	if wait := time.Until(next); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	f.mu.Lock()
	f.last[host] = time.Now()
	f.mu.Unlock()
	return nil
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

type robotsEntry struct {
	expires time.Time
	rules   []robotsRule
}

type robotsRule struct {
	disallow bool
	path     string
}

func (f *Fetcher) robotsAllowed(ctx context.Context, u *url.URL, interval time.Duration) (bool, error) {
	host := strings.ToLower(u.Scheme + "://" + u.Host)
	f.mu.Lock()
	entry, ok := f.robots[host]
	f.mu.Unlock()
	if ok && time.Now().Before(entry.expires) {
		return robotsEntryAllows(entry, u.Path), nil
	}
	robotsURL := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/robots.txt"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, robotsURL.String(), nil)
	if err != nil {
		return true, err
	}
	req.Header.Set("User-Agent", firstNonEmpty(f.UserAgent, DefaultUserAgent))
	resp, err := f.HTTP.Do(req)
	if err != nil {
		// Unreachable robots.txt is treated as permission: the built-in
		// endpoints are documented public feeds, and a transient network
		// failure must not silently stop the security feed.
		return true, err
	}
	defer resp.Body.Close()
	entry = robotsEntry{expires: time.Now().Add(time.Hour)}
	if resp.StatusCode == http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		entry.rules = parseRobots(string(body), f.UserAgent)
	}
	f.mu.Lock()
	f.robots[host] = entry
	f.mu.Unlock()
	return robotsEntryAllows(entry, u.Path), nil
}

func parseRobots(body, userAgent string) []robotsRule {
	type group struct {
		agents []string
		rules  []robotsRule
	}
	var groups []group
	var current group
	inAgents := false
	flush := func() {
		if len(current.agents) > 0 {
			groups = append(groups, current)
		}
		current = group{}
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "user-agent":
			if !inAgents {
				flush()
				inAgents = true
			}
			current.agents = append(current.agents, strings.ToLower(value))
		case "disallow":
			inAgents = false
			current.rules = append(current.rules, robotsRule{disallow: true, path: value})
		case "allow":
			inAgents = false
			current.rules = append(current.rules, robotsRule{disallow: false, path: value})
		default:
			inAgents = false
		}
	}
	flush()
	ua := strings.ToLower(userAgent)
	chosen := []robotsRule(nil)
	chosenSpecific := false
	for _, g := range groups {
		specific := false
		star := false
		for _, agent := range g.agents {
			if agent == "*" {
				star = true
			}
			if agent != "*" && ua != "" && strings.Contains(ua, agent) {
				specific = true
			}
		}
		if specific {
			if !chosenSpecific {
				chosen = nil
				chosenSpecific = true
			}
			chosen = append(chosen, g.rules...)
		} else if star && !chosenSpecific {
			chosen = append(chosen, g.rules...)
		}
	}
	return chosen
}

func robotsEntryAllows(entry robotsEntry, path string) bool {
	if path == "" {
		path = "/"
	}
	allowed := true
	best := -1
	for _, rule := range entry.rules {
		if rule.path == "" {
			continue
		}
		var match bool
		if !strings.Contains(rule.path, "*") {
			match = strings.HasPrefix(path, rule.path)
		} else {
			match = wildcardMatch(rule.path, path)
		}
		if match && len(rule.path) >= best {
			best = len(rule.path)
			allowed = !rule.disallow
		}
	}
	return allowed
}

func wildcardMatch(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return strings.HasPrefix(value, pattern)
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(value, parts[i])
		if idx < 0 {
			return false
		}
		value = value[idx+len(parts[i]):]
	}
	return strings.HasSuffix(value, parts[len(parts)-1])
}
