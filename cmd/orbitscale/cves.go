package main

import (
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func cmdCVEs(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: orbitscale cves sync|backfill|coverage|import|rematch|list|get|stats")
	}
	switch args[0] {
	case "sync":
		return cmdCVESync(ctx, args[1:])
	case "backfill":
		return cmdCVEBackfill(ctx, args[1:])
	case "coverage", "verify":
		return cmdCVECoverage(ctx, args[1:])
	case "import":
		return cmdCVEImport(ctx, args[1:])
	case "rematch":
		return cmdCVERematch(ctx, args[1:])
	case "list":
		return cmdCVEList(ctx, args[1:])
	case "get":
		return cmdCVEGet(ctx, args[1:])
	case "stats":
		return cmdCVEStats(ctx, args[1:])
	}
	return fmt.Errorf("unknown cves command %q", args[0])
}

func openCVEStore(ctx context.Context, url string) (*store.Store, error) {
	st, err := store.Open(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := st.Migrate(ctx); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

func cmdCVESync(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves sync", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	doNVD := fs.Bool("nvd", true, "sync NVD CVEs")
	doKEV := fs.Bool("kev", true, "sync CISA KEV")
	doEPSS := fs.Bool("epss", true, "sync FIRST EPSS")
	days := fs.Int("days", 30, "NVD publication window in days (0 = full corpus)")
	full := fs.Bool("full", false, "full NVD corpus (same as --days 0)")
	modified := fs.Bool("modified", true, "use NVD lastModified window (catches edits to older CVEs)")
	feed := fs.String("feed", "", "local NVD JSON instead of downloading")
	rematch := fs.Bool("rematch", true, "rematch existing services after import")
	rematchLimit := fs.Int("rematch-limit", 0, "max services to rematch (0 = all)")
	apiKey := fs.String("nvd-api-key", os.Getenv("NVD_API_KEY"), "NVD API key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	fetcher := cve.NewFetcher(*apiKey)
	total := 0
	if *feed != "" {
		records, err := parseNVDFile(*feed)
		if err != nil {
			return err
		}
		n, err := st.UpsertCVEs(ctx, records)
		if err != nil {
			return err
		}
		total += n
		fmt.Fprintf(os.Stderr, "nvd feed: %d CVEs\n", n)
	} else if *doNVD {
		end := time.Now().UTC()
		start := end.Add(-time.Duration(*days) * 24 * time.Hour)
		if *full || *days == 0 {
			start = time.Time{}
		}
		fetch := fetcher.FetchNVD
		if *modified && !start.IsZero() {
			fetch = fetcher.FetchNVDModified
		}
		n, err := fetch(ctx, start, end, func(page []cve.Record) error {
			imported, err := st.UpsertCVEs(ctx, page)
			if err != nil {
				return err
			}
			total += imported
			fmt.Fprintf(os.Stderr, "nvd: imported %d CVEs (running total %d)\n", imported, total)
			return nil
		})
		if err != nil {
			_ = st.RecordCVESyncResult(ctx, "nvd-api", total, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
			return err
		}
		_ = n
		_ = st.RecordCVESyncResult(ctx, "nvd-api", total, nil, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	}
	if *doKEV {
		entries, err := fetcher.FetchKEV(ctx)
		if err != nil {
			_ = st.RecordCVESyncResult(ctx, "cisa-kev", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
			return err
		}
		n, err := st.ApplyKEV(ctx, entries)
		if err != nil {
			_ = st.RecordCVESyncResult(ctx, "cisa-kev", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
			return err
		}
		fmt.Fprintf(os.Stderr, "kev: %d entries\n", n)
		_ = st.RecordCVESyncResult(ctx, "cisa-kev", n, nil, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	}
	if *doEPSS {
		entries, err := fetcher.FetchEPSS(ctx)
		if err != nil {
			_ = st.RecordCVESyncResult(ctx, "first-epss", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
			return err
		}
		n, err := st.ApplyEPSS(ctx, entries)
		if err != nil {
			_ = st.RecordCVESyncResult(ctx, "first-epss", 0, err, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
			return err
		}
		fmt.Fprintf(os.Stderr, "epss: %d scores updated\n", n)
		_ = st.RecordCVESyncResult(ctx, "first-epss", n, nil, cfg.CVESyncBackoff, cfg.CVESyncMaxBackoff)
	}
	if *doKEV {
		if _, err := st.RefreshServiceCVEStats(ctx); err != nil {
			return err
		}
	}
	rematched := 0
	if *rematch {
		n, err := st.RematchServices(ctx, *rematchLimit)
		if err != nil {
			return err
		}
		rematched = n
		fmt.Fprintf(os.Stderr, "rematch: %d services\n", n)
	}
	printJSON(map[string]any{"status": "ok", "imported": total, "rematched": rematched})
	return nil
}

func cmdCVEBackfill(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves backfill", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	fromFlag := fs.String("from", "", "publication start date (YYYY-MM-DD); default 2025-01-01")
	toFlag := fs.String("to", "now", "publication end date (YYYY-MM-DD), now, or today")
	days := fs.Int("days", 0, "publication window ending at --to (overrides --from)")
	chunkDays := fs.Int("chunk-days", cfg.CVEBackfillChunkDays, "days per NVD request (max 120)")
	checkpoint := fs.String("checkpoint", "nvd-published", "resumable checkpoint name")
	resume := fs.Bool("resume", true, "resume an interrupted checkpoint for the same range")
	reset := fs.Bool("reset", false, "discard the checkpoint and start from --from")
	retries := fs.Int("retries", 3, "retries per failed chunk")
	rematch := fs.Bool("rematch", true, "rematch inventory after the backfill completes")
	rematchLimit := fs.Int("rematch-limit", 0, "max services to rematch (0 = all)")
	apiKey := fs.String("nvd-api-key", os.Getenv("NVD_API_KEY"), "NVD API key")
	requireYears := fs.String("require-years", "", "comma-separated years that must have CVEs (default: every year in range)")
	allowGaps := fs.Bool("allow-gaps", false, "exit 0 even when a required year has no CVEs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	to, err := parseCVEDate(*toFlag, true)
	if err != nil {
		return fmt.Errorf("--to: %w", err)
	}
	from, err := parseCVEDate(*fromFlag, false)
	if err != nil {
		return fmt.Errorf("--from: %w", err)
	}
	if *days > 0 {
		from = to.Add(-time.Duration(*days) * 24 * time.Hour)
	}
	if from.IsZero() {
		from = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if !to.After(from) {
		return fmt.Errorf("empty range: --from %s must be before --to %s", from.Format(time.RFC3339), to.Format(time.RFC3339))
	}
	if *chunkDays <= 0 || *chunkDays > cve.DefaultBackfillChunkDays {
		*chunkDays = cve.DefaultBackfillChunkDays
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	fetcher := cve.NewFetcher(*apiKey)
	opts := cve.BackfillOptions{
		Name: *checkpoint, From: from, To: to, ChunkDays: *chunkDays,
		Resume: *resume, Reset: *reset, Fetcher: fetcher,
		Retries: *retries, RetryBackoff: 2 * time.Second, ChunkDelay: fetcher.MinInterval,
		Import: func(ctx context.Context, page []cve.Record) (int, error) {
			return st.UpsertCVEs(ctx, page)
		},
		Progress: func(p cve.BackfillProgress) {
			fmt.Fprintf(os.Stderr, "backfill: chunk %d/%d %s..%s imported %d (total %d)\n",
				p.Chunk, p.Chunks, p.Start.Format("2006-01-02"), p.End.Format("2006-01-02"),
				p.Imported, p.Total)
		},
	}
	cp, runErr := cve.RunBackfill(ctx, st, opts)
	if runErr != nil {
		if cp != nil {
			fmt.Fprintf(os.Stderr, "backfill checkpoint %s: %s at %s (%d/%d chunks)\n",
				cp.Name, cp.Status, cp.Cursor.Format(time.RFC3339), cp.ChunksDone, cp.ChunksTotal)
		}
		return runErr
	}
	rematched := 0
	if *rematch {
		n, err := st.RematchServices(ctx, *rematchLimit)
		if err != nil {
			return err
		}
		rematched = n
		fmt.Fprintf(os.Stderr, "rematch: %d services\n", n)
	}
	inclusiveTo := to.Add(-time.Nanosecond)
	cov, err := st.CVECoverage(ctx, from, inclusiveTo)
	if err != nil {
		return err
	}
	required, err := parseCVEYears(*requireYears)
	if err != nil {
		return err
	}
	if len(required) == 0 {
		for y := from.Year(); y <= inclusiveTo.Year(); y++ {
			required = append(required, y)
		}
	}
	have := map[int]int64{}
	for _, y := range cov.Years {
		have[y.Year] = y.Count
	}
	var missing []int
	for _, y := range required {
		if have[y] == 0 {
			missing = append(missing, y)
		}
	}
	result := map[string]any{
		"status": "ok", "checkpoint": cp, "coverage": cov,
		"rematched": rematched, "required_years": required, "missing_years": missing,
	}
	if len(missing) > 0 {
		result["status"] = "coverage_gap"
	}
	printJSON(result)
	if len(missing) > 0 && !*allowGaps {
		return fmt.Errorf("CVE coverage gap for years %v; check NVD feed/rate limit or pass --allow-gaps", missing)
	}
	return nil
}

func cmdCVECoverage(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves coverage", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	fromFlag := fs.String("from", "2025-01-01", "published start date (YYYY-MM-DD)")
	toFlag := fs.String("to", "now", "published end date (YYYY-MM-DD), now, or today")
	if err := fs.Parse(args); err != nil {
		return err
	}
	from, err := parseCVEDate(*fromFlag, false)
	if err != nil {
		return fmt.Errorf("--from: %w", err)
	}
	to, err := parseCVEDate(*toFlag, true)
	if err != nil {
		return fmt.Errorf("--to: %w", err)
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	cov, err := st.CVECoverage(ctx, from, to.Add(-time.Nanosecond))
	if err != nil {
		return err
	}
	printJSON(cov)
	return nil
}

// parseCVEDate accepts YYYY-MM-DD, RFC3339, "now", and "today". endOfDay makes
// a date-only boundary exclusive of the next midnight so the named day is
// included.
func parseCVEDate(s string, endOfDay bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	now := time.Now().UTC()
	switch strings.ToLower(s) {
	case "now":
		return now, nil
	case "today":
		t := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		if endOfDay {
			t = t.AddDate(0, 0, 1)
		}
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		t = t.UTC()
		if endOfDay {
			t = t.AddDate(0, 0, 1)
		}
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("expected YYYY-MM-DD, RFC3339, now, or today; got %q", s)
}

func parseCVEYears(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		y, err := strconv.Atoi(part)
		if err != nil || y < 1999 || y > 2100 {
			return nil, fmt.Errorf("invalid year %q", part)
		}
		out = append(out, y)
	}
	return out, nil
}

func cmdCVEImport(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves import", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	typ := fs.String("type", "auto", "auto|nvd|kev|epss")
	rematch := fs.Bool("rematch", false, "rematch after import")
	if err := fs.Parse(args); err != nil {
		return err
	}
	r := io.Reader(os.Stdin)
	if fs.NArg() > 0 {
		f, err := openMaybeGzip(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	data, err := io.ReadAll(io.LimitReader(r, 1<<30))
	if err != nil {
		return err
	}
	if *typ == "auto" {
		*typ = detectFeedType(data)
	}
	r = strings.NewReader(string(data))
	result := map[string]any{"type": *typ}
	switch *typ {
	case "nvd":
		records, err := cve.ParseNVD(r)
		if err != nil {
			return err
		}
		n, err := st.UpsertCVEs(ctx, records)
		if err != nil {
			return err
		}
		result["imported"] = n
		st.RecordCVESync(ctx, "nvd-feed", n, nil)
	case "kev":
		entries, err := cve.ParseKEV(r)
		if err != nil {
			return err
		}
		n, err := st.ApplyKEV(ctx, entries)
		if err != nil {
			return err
		}
		result["imported"] = n
		st.RecordCVESync(ctx, "cisa-kev", n, nil)
	case "epss":
		entries, err := cve.ParseEPSS(r)
		if err != nil {
			return err
		}
		n, err := st.ApplyEPSS(ctx, entries)
		if err != nil {
			return err
		}
		result["updated"] = n
		st.RecordCVESync(ctx, "first-epss", n, nil)
	default:
		return fmt.Errorf("unknown type %q", *typ)
	}
	if *rematch {
		n, err := st.RematchServices(ctx, 0)
		if err != nil {
			return err
		}
		result["rematched"] = n
	}
	printJSON(result)
	return nil
}

func cmdCVERematch(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves rematch", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	limit := fs.Int("limit", 0, "maximum services to rematch (0 = all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.RematchServices(ctx, *limit)
	if err != nil {
		return err
	}
	printJSON(map[string]any{"rematched": n})
	return nil
}

func cmdCVEList(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves list", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	query := fs.String("q", "", "free text")
	severity := fs.String("severity", "", "critical|high|medium|low")
	year := fs.Int("year", 0, "published year")
	years := fs.String("years", "", "comma-separated published years")
	kev := fs.Bool("kev", false, "only KEV")
	minCVSS := fs.Float64("min-cvss", 0, "minimum CVSS")
	limit := fs.Int("limit", 50, "page size")
	offset := fs.Int("offset", 0, "offset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	yearList, err := parseCVEYears(*years)
	if err != nil {
		return err
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	items, total, err := st.ListCVEs(ctx, store.CVEOptions{Query: *query, Severity: *severity, Year: *year, Years: yearList, KEV: *kev, MinCVSS: *minCVSS, Limit: *limit, Offset: *offset})
	if err != nil {
		return err
	}
	printJSON(map[string]any{"data": items, "total": total})
	return nil
}

func cmdCVEGet(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves get", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: orbitscale cves get CVE-YYYY-NNNN")
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	item, err := st.GetCVE(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printJSON(item)
	return nil
}

func cmdCVEStats(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("cves stats", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	item, err := st.VulnStats(ctx)
	if err != nil {
		return err
	}
	printJSON(item)
	return nil
}

func parseNVDFile(path string) ([]cve.Record, error) {
	f, err := openMaybeGzip(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return cve.ParseNVD(f)
}

func openMaybeGzip(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 2)
	n, _ := io.ReadFull(f, buf)
	if n == 2 && buf[0] == 0x1f && buf[1] == 0x8b {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return &readCloser{Reader: zr, closers: []io.Closer{zr, f}}, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type readCloser struct {
	io.Reader
	closers []io.Closer
}

func (r *readCloser) Close() error {
	var first error
	for _, c := range r.closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func detectFeedType(buf []byte) string {
	if len(buf) > 4096 {
		buf = buf[:4096]
	}
	head := strings.ToLower(string(buf))
	switch {
	case strings.Contains(head, `"cveid"`) || strings.Contains(head, `"knownransomwarecampaignuse"`):
		return "kev"
	case strings.HasPrefix(strings.TrimSpace(head), "cve,epss") || strings.Contains(head, "#model_version"):
		return "epss"
	default:
		return "nvd"
	}
}
