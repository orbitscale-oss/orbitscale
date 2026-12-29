package cve

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultNVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Fetcher downloads public vulnerability feeds.
type Fetcher struct {
	HTTP        *http.Client
	APIKey      string
	NVDURL      string
	KEVURL      string
	EPSSURL     string
	MinInterval time.Duration
}

// NewFetcher returns a fetcher honoring NVD's keyed/unkeyed rate limits.
func NewFetcher(apiKey string) *Fetcher {
	interval := 6 * time.Second
	if apiKey != "" {
		interval = 700 * time.Millisecond
	}
	return &Fetcher{
		HTTP:        &http.Client{Timeout: 120 * time.Second},
		APIKey:      apiKey,
		NVDURL:      DefaultNVDURL,
		KEVURL:      DefaultKEVURL,
		EPSSURL:     DefaultEPSSURL,
		MinInterval: interval,
	}
}

func (f *Fetcher) get(ctx context.Context, rawurl string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", rawurl, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Orbitscale/0.1 (CVE sync)")
	if f.APIKey != "" && strings.Contains(rawurl, "nvd.nist.gov") {
		req.Header.Set("apiKey", f.APIKey)
	}
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("GET %s: %s: %s", rawurl, resp.Status, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

// NVDRange is one half-open NVD date window.
type NVDRange struct {
	Start time.Time
	End   time.Time
}

// PlanNVDChunks splits [start, end) into windows no longer than NVD's 120-day
// maximum. A zero or oversized chunkDays falls back to 120.
func PlanNVDChunks(start, end time.Time, chunkDays int) []NVDRange {
	start, end = start.UTC(), end.UTC()
	if !end.After(start) {
		return nil
	}
	if chunkDays <= 0 || chunkDays > DefaultBackfillChunkDays {
		chunkDays = DefaultBackfillChunkDays
	}
	var out []NVDRange
	for s := start; s.Before(end); {
		e := s.AddDate(0, 0, chunkDays)
		if e.After(end) {
			e = end
		}
		out = append(out, NVDRange{Start: s, End: e})
		s = e
	}
	return out
}

// FetchNVD downloads a publication-date window. A zero start/end means no
// date filter (full corpus, many pages). NVD rejects windows over 120 days, so
// longer windows are split automatically.
func (f *Fetcher) FetchNVD(ctx context.Context, start, end time.Time, fn func([]Record) error) (int, error) {
	return f.fetchNVDWindows(ctx, start, end, "pubStartDate", "pubEndDate", fn)
}

// FetchNVDModified downloads CVEs whose NVD lastModified timestamp falls in the
// window. Continuous sync uses this so edits to older CVEs are not missed.
func (f *Fetcher) FetchNVDModified(ctx context.Context, start, end time.Time, fn func([]Record) error) (int, error) {
	return f.fetchNVDWindows(ctx, start, end, "lastModStartDate", "lastModEndDate", fn)
}

func (f *Fetcher) fetchNVDWindows(ctx context.Context, start, end time.Time, startParam, endParam string, fn func([]Record) error) (int, error) {
	if start.IsZero() || end.IsZero() {
		return f.fetchNVDRange(ctx, start, end, startParam, endParam, fn)
	}
	chunks := PlanNVDChunks(start, end, DefaultBackfillChunkDays)
	total := 0
	for i, ch := range chunks {
		n, err := f.fetchNVDRange(ctx, ch.Start, ch.End, startParam, endParam, fn)
		total += n
		if err != nil {
			return total, err
		}
		if i < len(chunks)-1 && f.MinInterval > 0 {
			if err := sleepContext(ctx, f.MinInterval); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (f *Fetcher) fetchNVDRange(ctx context.Context, start, end time.Time, startParam, endParam string, fn func([]Record) error) (int, error) {
	const pageSize = 2000
	total := 0
	index := 0
	first := true
	for {
		if !first && f.MinInterval > 0 {
			if err := sleepContext(ctx, f.MinInterval); err != nil {
				return total, err
			}
		}
		first = false
		u, _ := url.Parse(f.NVDURL)
		q := u.Query()
		q.Set("resultsPerPage", fmt.Sprint(pageSize))
		q.Set("startIndex", fmt.Sprint(index))
		if !start.IsZero() && !end.IsZero() {
			q.Set(startParam, start.UTC().Format("2006-01-02T15:04:05.000"))
			q.Set(endParam, end.UTC().Format("2006-01-02T15:04:05.000"))
		}
		u.RawQuery = q.Encode()
		body, err := f.get(ctx, u.String())
		if err != nil {
			return total, err
		}
		var env nvdEnvelope
		err = json.NewDecoder(io.LimitReader(body, 256<<20)).Decode(&env)
		body.Close()
		if err != nil {
			return total, fmt.Errorf("decode NVD page: %w", err)
		}
		records := make([]Record, 0, len(env.Vulnerabilities))
		for _, v := range env.Vulnerabilities {
			records = append(records, convertNVD(v.CVE))
		}
		if len(records) > 0 {
			if err := fn(records); err != nil {
				return total, err
			}
			total += len(records)
		}
		index += env.ResultsPerPage
		if len(env.Vulnerabilities) == 0 || env.ResultsPerPage <= 0 || index >= env.TotalResults {
			break
		}
	}
	return total, nil
}

// FetchKEV downloads the CISA KEV catalog.
func (f *Fetcher) FetchKEV(ctx context.Context) ([]KEV, error) {
	body, err := f.get(ctx, f.KEVURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	return ParseKEV(io.LimitReader(body, 256<<20))
}

// FetchEPSS downloads the FIRST EPSS current scores.
func (f *Fetcher) FetchEPSS(ctx context.Context) ([]EPSS, error) {
	body, err := f.get(ctx, f.EPSSURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	zr, err := gzip.NewReader(body)
	if err != nil {
		return nil, fmt.Errorf("gzip EPSS: %w", err)
	}
	defer zr.Close()
	return ParseEPSS(io.LimitReader(zr, 256<<20))
}

// FetchEPSSBatches downloads and streams the FIRST EPSS scores in bounded batches.
func (f *Fetcher) FetchEPSSBatches(ctx context.Context, batchSize int, fn func([]EPSS) error) (int, error) {
	body, err := f.get(ctx, f.EPSSURL)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	zr, err := gzip.NewReader(body)
	if err != nil {
		return 0, fmt.Errorf("gzip EPSS: %w", err)
	}
	defer zr.Close()
	return ParseEPSSBatches(io.LimitReader(zr, 256<<20), batchSize, fn)
}
