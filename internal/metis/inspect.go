package metis

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Inspect reads the complete workspace state: history, findings, assets,
// usage, reports, exports, artifacts, traces, and console metadata.
func (c *Client) Inspect(workspace, taskID string) (*WorkspaceDetails, error) {
	details := &WorkspaceDetails{
		Runs:      []CommandRecord{},
		Findings:  []Finding{},
		Assets:    []Asset{},
		Events:    []Event{},
		Artifacts: []Artifact{},
		Reports:   []Artifact{},
		Exports:   []Artifact{},
		Console:   []ConsoleLog{},
		Traces:    []Artifact{},
		Usage:     Usage{Models: map[string]any{}},
	}
	if strings.TrimSpace(workspace) == "" {
		return details, errors.New("workspace is required")
	}
	if info, statErr := os.Stat(workspace); statErr != nil || !info.IsDir() {
		return details, errors.New("metis workspace is unavailable")
	}
	meta, metaErr := LoadMeta(workspace)
	if metaErr == nil && meta != nil {
		details.TaskMeta = meta
		details.Runs = append(details.Runs, meta.Runs...)
	}
	findingsByID := map[string]int{}
	assetsByID := map[string]int{}
	artifactsByPath := map[string]bool{}
	usageFiles := map[string]bool{}
	usageSeen := false
	traceUsage := Usage{Models: map[string]any{}}
	traceUsageSeen := false
	eventSeq := 0
	addEvent := func(workspace, session string, event Event) {
		eventSeq++
		if event.ID == "" {
			sessionPart := sanitizeFileName(firstNonEmpty(session, "task"))
			event.ID = sessionPart + "-evt-" + strconv.Itoa(eventSeq)
		}
		if event.Session == "" {
			event.Session = session
		}
		event.Message = strings.TrimSpace(c.redactWorkspace(workspace, event.Message))
		event.Label = strings.TrimSpace(c.redactWorkspace(workspace, event.Label))
		event.Tool = strings.TrimSpace(c.redactWorkspace(workspace, event.Tool))
		if event.Data != nil {
			event.Data = redactAny(c, workspace, event.Data).(map[string]any)
		}
		details.Events = append(details.Events, event)
	}
	addFinding := func(workspace string, finding Finding) {
		if finding.ID == "" {
			sum := sha256.Sum256([]byte(finding.FilePath + "\x00" + strconv.Itoa(firstLine(finding.LineNumbers)) + "\x00" + finding.Title))
			finding.ID = hex.EncodeToString(sum[:8])
		}
		if finding.ExternalID == "" {
			finding.ExternalID = finding.ID
		}
		if finding.Name == "" {
			finding.Name = finding.Title
		}
		if finding.VulnClass == "" {
			finding.VulnClass = finding.CWE
		}
		if finding.CWE == "" {
			finding.CWE = finding.VulnClass
		}
		if finding.Status == "" {
			finding.Status = "reported"
		}
		finding.Evidence = c.redactWorkspace(workspace, finding.Evidence)
		finding.Summary = c.redactWorkspace(workspace, finding.Summary)
		finding.Recommendation = c.redactWorkspace(workspace, finding.Recommendation)
		if finding.Data != nil {
			finding.Data = redactAny(c, workspace, finding.Data).(map[string]any)
		}
		if idx, ok := findingsByID[finding.ID]; ok {
			existing := &details.Findings[idx]
			if finding.Status != "" && finding.Status != "reported" {
				existing.Status = finding.Status
			}
			if finding.Verification != "" {
				existing.Verification = finding.Verification
			}
			if finding.Summary != "" {
				existing.Summary = finding.Summary
			}
			if finding.Recommendation != "" {
				existing.Recommendation = finding.Recommendation
			}
			if finding.Evidence != "" {
				existing.Evidence = finding.Evidence
			}
			if finding.Confidence != "" {
				existing.Confidence = finding.Confidence
			}
			if len(finding.LineNumbers) > 0 {
				existing.LineNumbers = finding.LineNumbers
			}
			if finding.Data != nil {
				if existing.Data == nil {
					existing.Data = map[string]any{}
				}
				for k, v := range finding.Data {
					existing.Data[k] = v
				}
			}
			return
		}
		findingsByID[finding.ID] = len(details.Findings)
		details.Findings = append(details.Findings, finding)
	}
	addAsset := func(workspace, extID, typ, value, path string, data map[string]any) {
		if strings.TrimSpace(extID) == "" {
			return
		}
		if idx, ok := assetsByID[extID]; ok {
			if path != "" && details.Assets[idx].Path == "" {
				details.Assets[idx].Path = path
			}
			return
		}
		if data != nil {
			data = redactAny(c, workspace, data).(map[string]any)
		}
		assetsByID[extID] = len(details.Assets)
		details.Assets = append(details.Assets, Asset{
			ID: extID, ExternalID: extID, Type: typ, Value: value, Path: path, Data: data,
		})
	}
	addArtifact := func(workspace, rel, kind string, info fs.FileInfo) {
		rel = filepath.ToSlash(rel)
		if artifactsByPath[rel] {
			return
		}
		artifactsByPath[rel] = true
		ext := strings.ToLower(filepath.Ext(rel))
		contentType := contentTypeFor(rel)
		artifact := Artifact{
			Name: filepath.Base(rel), Path: rel, Kind: kind,
			ContentType: contentType, Size: info.Size(),
			ModifiedAt: info.ModTime().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
		}
		details.Artifacts = append(details.Artifacts, artifact)
		lowerRel := strings.ToLower(rel)
		if strings.HasPrefix(lowerRel, "exports/") || strings.Contains(strings.ToLower(filepath.Base(rel)), "export") {
			details.Exports = append(details.Exports, artifact)
		} else if ext == ".json" || ext == ".sarif" || ext == ".html" || ext == ".csv" || ext == ".md" {
			details.Reports = append(details.Reports, artifact)
		}
	}
	// Usage files can live inside the repo copy under .metis/results.
	scanUsage := func(path string) {
		abs, err := filepath.Abs(path)
		if err != nil || usageFiles[abs] {
			return
		}
		usageFiles[abs] = true
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var payload map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&payload) != nil {
			return
		}
		usageSeen = true
		payload = redactAny(c, workspace, payload).(map[string]any)
		totals := mapVal(payload["totals"])
		if totals == nil {
			totals = payload
		}
		details.Usage.InputTokens += int64Val(totals["input_tokens"])
		details.Usage.OutputTokens += int64Val(totals["output_tokens"])
		details.Usage.CacheReadTokens += int64Val(totals["cache_read_tokens"])
		details.Usage.CacheWriteTokens += int64Val(totals["cache_write_tokens"])
		details.Usage.TotalTokens += int64Val(totals["total_tokens"])
		details.Usage.Requests += int64Val(totals["requests"])
		details.Usage.Turns += int64Val(totals["turns"])
		details.Usage.CostUSD += floatVal(totals["cost_usd"])
		if byModel := mapVal(totals["by_model"]); byModel != nil {
			for model, value := range byModel {
				details.Usage.Models[model] = value
			}
		}
	}
	parseJSONFile := func(workspace, rel, abs string) {
		raw, err := os.ReadFile(abs)
		if err != nil {
			return
		}
		lower := strings.ToLower(rel)
		if strings.Contains(filepath.ToSlash(lower), ".metis/results/metis_usage_") || strings.HasPrefix(strings.ToLower(filepath.Base(rel)), "metis_usage_") {
			scanUsage(abs)
			return
		}
		var payload map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&payload) != nil {
			return
		}
		if reviews, ok := payload["reviews"].([]any); ok {
			for _, groupRaw := range reviews {
				group := mapVal(groupRaw)
				if group == nil {
					continue
				}
				file := firstNonEmpty(strVal(group, "file"), strVal(group, "file_path"))
				if file != "" {
					addAsset(workspace, "file:"+file, "source_file", file, file, map[string]any{"report": rel})
				}
				items, _ := group["reviews"].([]any)
				for _, issueRaw := range items {
					issue := mapVal(issueRaw)
					if issue == nil {
						continue
					}
					title := firstNonEmpty(strVal(issue, "issue"), strVal(issue, "title"), "Unidentified issue")
					line := intVal(issue["line_number"])
					if line == 0 {
						line = intVal(issue["reportedLineNumber"])
					}
					if line == 0 {
						line = intVal(issue["start_line"])
					}
					lines := intSlice(issue["line_numbers"])
					if len(lines) == 0 && line > 0 {
						lines = []int{line}
					}
					id := firstNonEmpty(strVal(issue, "id"), strVal(issue, "finding_id"))
					if id == "" {
						sum := sha256.Sum256([]byte(file + "\x00" + strconv.Itoa(firstLine(lines)) + "\x00" + title))
						id = hex.EncodeToString(sum[:8])
					}
					severity := normalizeSeverity(firstNonEmpty(strVal(issue, "severity"), strVal(issue, "level")))
					triageStatus := firstNonEmpty(strVal(issue, "metisTriageStatus"), strVal(issue, "triage_status"))
					status := triageStatus
					if status == "" {
						status = firstNonEmpty(strVal(issue, "status"), "reported")
					}
					evidenceParts := []string{}
					if file != "" {
						loc := file
						if len(lines) > 0 {
							loc += ":" + joinInts(lines)
						}
						evidenceParts = append(evidenceParts, loc)
					}
					if snippet := strVal(issue, "code_snippet"); snippet != "" {
						evidenceParts = append(evidenceParts, snippet)
					}
					if cwe := strVal(issue, "cwe"); cwe != "" {
						evidenceParts = append(evidenceParts, "cwe: "+cwe)
					}
					addFinding(workspace, Finding{
						ID: id, ExternalID: id, Title: title, Name: title,
						VulnClass: firstNonEmpty(strVal(issue, "cwe"), strVal(issue, "vuln_class")),
						CWE:       strVal(issue, "cwe"), Severity: severity, Status: status,
						Confidence: strVal(issue, "confidence"), Summary: strVal(issue, "reasoning"),
						Evidence: strings.Join(evidenceParts, "\n"), Recommendation: strVal(issue, "mitigation"),
						FilePath: file, LineNumbers: lines, Verification: triageStatus,
						Data: map[string]any{"issue": issue, "file_path": file, "report": rel},
					})
				}
			}
		}
		if runs, ok := payload["runs"].([]any); ok {
			parseSARIFRuns(workspace, rel, runs, addFinding, addAsset)
		}
	}
	parseSARIFFile := func(workspace, rel, abs string) {
		raw, err := os.ReadFile(abs)
		if err != nil {
			return
		}
		var payload map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&payload) != nil {
			return
		}
		if runs, ok := payload["runs"].([]any); ok {
			parseSARIFRuns(workspace, rel, runs, addFinding, addAsset)
		}
	}
	// Walk workspace excluding the source repo copy and internal dirs.
	skipDirs := map[string]bool{
		"repo": true, "chromadb": true, "chrome": true, ".git": true,
		"node_modules": true, "logs": true, "traces": true,
		"patches": true, "prompts": true, "config": true,
	}
	_ = filepath.WalkDir(workspace, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == workspace {
			return nil
		}
		rel, err := filepath.Rel(workspace, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if skipDirs[entry.Name()] || strings.HasPrefix(entry.Name(), ".metis") || strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".metis" {
				if skipDirs[entry.Name()] || entry.Name() != ".metis" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		if strings.HasPrefix(entry.Name(), ".") {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".json" && ext != ".sarif" && ext != ".html" && ext != ".csv" && ext != ".md" &&
			!strings.HasPrefix(rel, "artifacts/") && !strings.HasPrefix(rel, "exports/") {
			return nil
		}
		kind := "artifact"
		if strings.HasPrefix(rel, "exports/") || strings.Contains(strings.ToLower(entry.Name()), "export") {
			kind = "export"
		} else if ext == ".json" || ext == ".sarif" || ext == ".html" || ext == ".csv" || ext == ".md" {
			kind = "report"
		}
		addArtifact(workspace, rel, kind, info)
		if ext == ".json" {
			parseJSONFile(workspace, rel, path)
		} else if ext == ".sarif" {
			parseSARIFFile(workspace, rel, path)
		}
		return nil
	})
	// Inspect generated Metis results under the repo copy.
	resultsRoot := filepath.Join(workspace, "repo", ".metis", "results")
	if info, err := os.Stat(resultsRoot); err == nil && info.IsDir() {
		_ = filepath.WalkDir(resultsRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil || entry == nil || entry.IsDir() {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(workspace, path)
			if err != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			info, infoErr := entry.Info()
			if infoErr != nil {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if strings.HasPrefix(entry.Name(), "metis_usage_") {
				addArtifact(workspace, rel, "usage", info)
				scanUsage(path)
				return nil
			}
			if ext == ".json" {
				addArtifact(workspace, rel, "report", info)
				parseJSONFile(workspace, rel, path)
			} else if ext == ".sarif" {
				addArtifact(workspace, rel, "report", info)
				parseSARIFFile(workspace, rel, path)
			} else if ext == ".html" || ext == ".csv" || ext == ".md" {
				addArtifact(workspace, rel, "report", info)
			}
			return nil
		})
	}
	// Parse workflow traces and logs (including nested trace directories).
	tracesRoot := filepath.Join(workspace, "traces")
	traceByRun := map[string]bool{}
	_ = filepath.WalkDir(tracesRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry == nil {
			return nil
		}
		if entry.IsDir() {
			if entry.Type()&os.ModeSymlink != 0 {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".ndjson") && !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
			return nil
		}
		rel, relErr := filepath.Rel(workspace, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info, statErr := entry.Info(); statErr == nil {
			addArtifact(workspace, rel, "trace", info)
			details.Traces = append(details.Traces, Artifact{
				Name: name, Path: rel, Kind: "trace", ContentType: "application/x-ndjson",
				Size: info.Size(), ModifiedAt: info.ModTime().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
			})
		}
		session := strings.TrimSuffix(name, filepath.Ext(name))
		traceByRun[session] = true
		file, openErr := os.Open(path)
		if openErr != nil {
			return nil
		}
		defer file.Close()
		parser := newTraceParser(workspace, session, addEvent, &traceUsage, &traceUsageSeen, filepath.Dir(path))
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var record map[string]any
			dec := json.NewDecoder(strings.NewReader(line))
			dec.UseNumber()
			if dec.Decode(&record) != nil {
				continue
			}
			parser.parseRecord(record)
		}
		return nil
	})
	// Console logs: metadata here; full redacted content is returned by Logs.
	logsRoot := filepath.Join(workspace, "logs")
	if entries, err := os.ReadDir(logsRoot); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".log") {
				continue
			}
			info, statErr := entry.Info()
			if statErr != nil {
				continue
			}
			rel := filepath.ToSlash(filepath.Join("logs", entry.Name()))
			addArtifact(workspace, rel, "console", info)
			details.Console = append(details.Console, ConsoleLog{
				Name: entry.Name(), Path: rel, Size: info.Size(),
				ModifiedAt: info.ModTime().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
			})
		}
	}
	// Add command history summary events that are not covered by trace files.
	for _, record := range details.Runs {
		runID := firstNonEmpty(record.RunID, record.Command)
		if record.StartedAt != "" {
			addEvent(workspace, runID, Event{
				ID: record.RunID + "-start", At: record.StartedAt, Kind: "command", Label: "Command",
				Message: "Started " + record.Command + " " + record.Target,
			})
		}
		if record.CompletedAt != "" {
			kind := "result"
			isError := false
			if record.Status == "failed" || record.Status == "timed_out" {
				kind = "error"
				isError = true
			}
			message := "Completed " + record.Command + " (" + record.Status + ")"
			if record.Error != "" {
				message += ": " + record.Error
			}
			addEvent(workspace, runID, Event{
				ID: record.RunID + "-end", At: record.CompletedAt, Kind: kind, Label: "Result",
				Message: message, IsError: isError,
			})
		}
	}
	if !usageSeen && traceUsageSeen {
		details.Usage = traceUsage
	}
	if details.Usage.TotalTokens == 0 {
		details.Usage.TotalTokens = details.Usage.InputTokens + details.Usage.OutputTokens + details.Usage.CacheReadTokens + details.Usage.CacheWriteTokens
	}
	if meta != nil && strings.TrimSpace(meta.Repository) != "" {
		addAsset(workspace, "repo:"+meta.Repository, "repository", meta.Repository, "", map[string]any{"repository": meta.Repository})
	}
	details.Usage.FilesAnalyzed = 0
	for _, asset := range details.Assets {
		if asset.Type == "source_file" {
			details.Usage.FilesAnalyzed++
		}
	}
	details.Usage.Candidates = len(details.Findings)
	sortFindings(details.Findings)
	slices.SortStableFunc(details.Assets, func(a, b Asset) int {
		if a.Type == b.Type {
			return cmp.Compare(a.Value, b.Value)
		}
		return cmp.Compare(a.Type, b.Type)
	})
	slices.SortStableFunc(details.Reports, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortStableFunc(details.Exports, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortStableFunc(details.Artifacts, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortStableFunc(details.Console, func(a, b ConsoleLog) int { return cmp.Compare(a.Name, b.Name) })
	return details, nil
}

func decodeSARIFURI(uri string) (string, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return "", nil
	}
	if strings.Contains(uri, "%") || strings.HasPrefix(strings.ToLower(uri), "file:") {
		parsed, err := url.Parse(uri)
		if err != nil {
			return "", err
		}
		if parsed.Scheme == "file" {
			if parsed.Host != "" && parsed.Host != "localhost" {
				return "", errors.New("unsupported SARIF file host")
			}
			return url.PathUnescape(parsed.Path)
		}
		if parsed.Scheme == "" && parsed.Host == "" {
			return url.PathUnescape(uri)
		}
	}
	return uri, nil
}

func parseSARIFRuns(workspace, rel string, runs []any, addFinding func(string, Finding), addAsset func(string, string, string, string, string, map[string]any)) {
	for _, runRaw := range runs {
		run := mapVal(runRaw)
		if run == nil {
			continue
		}
		results, _ := run["results"].([]any)
		for _, resultRaw := range results {
			result := mapVal(resultRaw)
			if result == nil {
				continue
			}
			properties := mapVal(result["properties"])
			message := ""
			switch value := result["message"].(type) {
			case string:
				message = value
			case map[string]any:
				message = firstNonEmpty(strVal(value, "text"), strVal(value, "markdown"))
			default:
				if mapped := mapVal(result["message"]); mapped != nil {
					message = firstNonEmpty(strVal(mapped, "text"), strVal(mapped, "markdown"))
				}
			}
			title := firstNonEmpty(message, strVal(result, "ruleId"), "SARIF finding")
			file := ""
			line := 0
			snippet := ""
			if locations, ok := result["locations"].([]any); ok && len(locations) > 0 {
				physical := mapVal(mapVal(locations[0])["physicalLocation"])
				if physical != nil {
					artifact := mapVal(physical["artifactLocation"])
					file = firstNonEmpty(strVal(artifact, "uri"), strVal(artifact, "uriBaseId"))
					if decoded, decodeErr := decodeSARIFURI(file); decodeErr == nil && decoded != "" {
						file = decoded
					}
					region := mapVal(physical["region"])
					line = intVal(region["startLine"])
					if snippetObj := mapVal(region["snippet"]); snippetObj != nil {
						snippet = strVal(snippetObj, "text")
					}
				}
			}
			properties = mapVal(properties)
			id := firstNonEmpty(strVal(properties, "metisFindingId"), strVal(result, "id"))
			if id == "" {
				sum := sha256.Sum256([]byte(file + "\x00" + strconv.Itoa(line) + "\x00" + title))
				id = hex.EncodeToString(sum[:8])
			}
			severity := normalizeSeverity(firstNonEmpty(strVal(properties, "severity"), strVal(result, "level")))
			triageStatus := firstNonEmpty(strVal(properties, "metisTriageStatus"), strVal(properties, "triage_status"))
			status := triageStatus
			if status == "" {
				if truthy(properties["metisTriaged"]) {
					status = "triaged"
				} else {
					status = "reported"
				}
			}
			cwe := firstNonEmpty(strVal(properties, "cwe"), strVal(result, "ruleId"))
			lines := []int{}
			if line > 0 {
				lines = append(lines, line)
			}
			if file != "" {
				addAsset(workspace, "file:"+file, "source_file", file, file, map[string]any{"report": rel})
			}
			evidence := file
			if line > 0 {
				evidence += ":" + strconv.Itoa(line)
			}
			if snippet != "" {
				evidence += "\n" + snippet
			}
			addFinding(workspace, Finding{
				ID: id, ExternalID: id, Title: title, Name: title, VulnClass: cwe, CWE: cwe,
				Severity: severity, Status: status, Confidence: strVal(properties, "confidence"),
				Summary:  firstNonEmpty(strVal(properties, "reasoning"), strVal(properties, "summary"), message),
				Evidence: evidence, Recommendation: firstNonEmpty(strVal(properties, "mitigation"), strVal(properties, "remediation")),
				FilePath: file, LineNumbers: lines, Verification: triageStatus,
				Data: map[string]any{"result": result, "file_path": file, "report": rel},
			})
		}
	}
}

type traceSpanStart struct {
	kind        string
	name        string
	explanation string
	ts          string
	recordID    string
	attributes  map[string]any
}

type traceParser struct {
	workspace string
	session   string
	addEvent  func(string, string, Event)
	usage     *Usage
	usageSeen *bool
	spans     map[string]*traceSpanStart
	traceDir  string
}

func newTraceParser(workspace, session string, addEvent func(string, string, Event), usage *Usage, usageSeen *bool, traceDir string) *traceParser {
	return &traceParser{
		workspace: workspace,
		session:   session,
		addEvent:  addEvent,
		usage:     usage,
		usageSeen: usageSeen,
		spans:     map[string]*traceSpanStart{},
		traceDir:  traceDir,
	}
}

func traceEventID(session, recordID, suffix string) string {
	if strings.TrimSpace(recordID) == "" {
		return ""
	}
	id := sanitizeFileName(session) + "-" + recordID
	if suffix != "" {
		id += "-" + suffix
	}
	return id
}

func isTraceErrorStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "error", "failed", "failure", "timeout", "timed_out", "cancelled", "canceled":
		return true
	default:
		return false
	}
}

func traceAttr(attributes map[string]any, keys ...string) any {
	if attributes == nil {
		return nil
	}
	for _, key := range keys {
		if value, ok := attributes[key]; ok && value != nil {
			return value
		}
	}
	return nil
}

func traceValueText(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	case json.Number:
		return typed.String()
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	default:
		raw, err := json.Marshal(value)
		if err == nil {
			return string(raw)
		}
		return stringValAny(value)
	}
}

func traceErrorText(value any) string {
	if value == nil {
		return ""
	}
	if mapped := mapVal(value); mapped != nil {
		return firstNonEmpty(strVal(mapped, "message"), strVal(mapped, "type"), traceValueText(mapped))
	}
	return traceValueText(value)
}

func resolveTraceRef(baseDir string, value any) any {
	mapped := mapVal(value)
	if mapped == nil || baseDir == "" {
		return value
	}
	ref := strings.TrimSpace(strVal(mapped, "$ref"))
	if ref == "" {
		return value
	}
	clean := filepath.Clean(filepath.FromSlash(ref))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return value
	}
	raw, err := os.ReadFile(filepath.Join(baseDir, clean))
	if err != nil {
		return value
	}
	var decoded any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&decoded) != nil {
		return value
	}
	return decoded
}

func collectTraceGenerations(value any) []map[string]any {
	out := []map[string]any{}
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			if mapped := mapVal(item); mapped != nil {
				if _, ok := mapped["message"]; ok {
					out = append(out, mapped)
					continue
				}
				if nested, ok := mapped["generations"]; ok {
					out = append(out, collectTraceGenerations(nested)...)
				}
				continue
			}
			out = append(out, collectTraceGenerations(item)...)
		}
	case map[string]any:
		if _, ok := typed["message"]; ok {
			out = append(out, typed)
		} else if nested, ok := typed["generations"]; ok {
			out = append(out, collectTraceGenerations(nested)...)
		}
	}
	return out
}

func traceReasoningTexts(block map[string]any) []string {
	out := []string{}
	appendText := func(value any) {
		text, ok := value.(string)
		if ok && strings.TrimSpace(text) != "" {
			out = append(out, text)
		}
	}
	switch summary := block["summary"].(type) {
	case []any:
		for _, item := range summary {
			if mapped := mapVal(item); mapped != nil {
				appendText(mapped["text"])
			} else {
				appendText(item)
			}
		}
	case map[string]any:
		appendText(summary["text"])
	default:
		appendText(summary)
	}
	if len(out) == 0 {
		appendText(block["text"])
		appendText(block["content"])
	}
	return out
}

func (p *traceParser) emitLLMResponse(recordID, ts, name string, attributes, response map[string]any) {
	if response == nil {
		return
	}
	reasoningIndex := 0
	textIndex := 0
	model := strVal(attributes, "model")
	for _, generation := range collectTraceGenerations(response["generations"]) {
		message := mapVal(generation["message"])
		if message == nil {
			continue
		}
		content := resolveTraceRef(p.traceDir, message["content"])
		blocks := []any{}
		switch typed := content.(type) {
		case []any:
			for _, block := range typed {
				blocks = append(blocks, resolveTraceRef(p.traceDir, block))
			}
		case map[string]any, string:
			blocks = append(blocks, typed)
		}
		for _, blockRaw := range blocks {
			if text, ok := blockRaw.(string); ok {
				if strings.TrimSpace(text) != "" {
					p.addEvent(p.workspace, p.session, Event{
						ID: traceEventID(p.session, recordID, "text-"+strconv.Itoa(textIndex)), At: ts, Session: p.session,
						Kind: "text", Label: "Assistant", Message: text,
						Data: map[string]any{"model": model, "name": name},
					})
					textIndex++
				}
				continue
			}
			block := mapVal(blockRaw)
			if block == nil {
				continue
			}
			switch strings.ToLower(strVal(block, "type")) {
			case "reasoning", "reasoning_summary", "thinking":
				texts := traceReasoningTexts(block)
				if len(texts) == 0 {
					continue
				}
				p.addEvent(p.workspace, p.session, Event{
					ID: traceEventID(p.session, recordID, "thinking-"+strconv.Itoa(reasoningIndex)), At: ts, Session: p.session,
					Kind: "thinking", Label: "Thinking", Message: strings.Join(texts, "\n\n"),
					Data: map[string]any{"model": model, "name": name, "type": "reasoning"},
				})
				reasoningIndex++
			case "text", "output_text":
				text := firstNonEmpty(strVal(block, "text"), strVal(block, "content"))
				if strings.TrimSpace(text) == "" {
					continue
				}
				p.addEvent(p.workspace, p.session, Event{
					ID: traceEventID(p.session, recordID, "text-"+strconv.Itoa(textIndex)), At: ts, Session: p.session,
					Kind: "text", Label: "Assistant", Message: text,
					Data: map[string]any{"model": model, "name": name, "type": "text"},
				})
				textIndex++
			}
		}
	}
}

func (p *traceParser) parseRecord(record map[string]any) {
	recordType := strVal(record, "record")
	attributes := mapVal(record["attributes"])
	kind := firstNonEmpty(strVal(record, "kind"), strVal(attributes, "kind"))
	name := firstNonEmpty(strVal(record, "name"), strVal(attributes, "name"))
	ts := strVal(record, "ts")
	explanation := strVal(record, "explanation")
	recordID := strVal(record, "record_id")
	spanID := strVal(record, "span_id")
	status := strVal(record, "status")
	duration := record["duration_ms"]
	if duration == nil && attributes != nil {
		duration = attributes["duration_ms"]
	}
	// Usage events contribute to the aggregate only; do not emit one event per request.
	if recordType == "event" && name == "usage" {
		if attributes != nil && p.usage != nil {
			*p.usageSeen = true
			p.usage.InputTokens += int64Val(attributes["input_tokens"])
			p.usage.OutputTokens += int64Val(attributes["output_tokens"])
			p.usage.CacheReadTokens += int64Val(attributes["cache_read_tokens"])
			p.usage.CacheWriteTokens += int64Val(attributes["cache_write_tokens"])
			total := int64Val(attributes["total_tokens"])
			if total == 0 {
				total = int64Val(attributes["input_tokens"]) + int64Val(attributes["output_tokens"])
			}
			p.usage.TotalTokens += total
			p.usage.Requests++
			if model := strVal(attributes, "model"); model != "" {
				p.usage.Models[model] = attributes
			}
		}
		return
	}
	switch recordType {
	case "span.start":
		start := &traceSpanStart{
			kind: kind, name: name, explanation: explanation, ts: ts,
			recordID: recordID, attributes: attributes,
		}
		if spanID != "" {
			p.spans[spanID] = start
		}
		if strings.EqualFold(kind, "tool") {
			toolName := firstNonEmpty(name, strVal(attributes, "name"))
			argsRaw := traceAttr(attributes, "arguments", "args", "input")
			argsText := traceValueText(argsRaw)
			if strings.TrimSpace(argsText) == "" {
				argsText = "{}"
			}
			data := map[string]any{"kind": "tool", "name": toolName}
			if argsRaw != nil {
				data["arguments"] = argsRaw
			}
			if value := traceAttr(attributes, "tool_call_id"); value != nil {
				data["tool_call_id"] = value
			}
			if value := traceAttr(attributes, "round"); value != nil {
				data["round"] = value
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "tool_use", Label: "Tool call", Tool: toolName, Message: argsText, Data: data,
			})
			return
		}
		switch strings.ToLower(kind) {
		case "run", "command", "execution", "stage":
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "phase", Label: humanLabel(kind, name),
				Message: firstNonEmpty(explanation, name, kind),
				Data:    map[string]any{"kind": kind, "name": name},
			})
		}
	case "span.end":
		var start *traceSpanStart
		if spanID != "" {
			start = p.spans[spanID]
			delete(p.spans, spanID)
		}
		if start != nil {
			if kind == "" {
				kind = start.kind
			}
			if name == "" {
				name = start.name
			}
			if explanation == "" {
				explanation = start.explanation
			}
		}
		if strings.EqualFold(kind, "llm.call") || strings.EqualFold(name, "ChatOpenAI") {
			response := mapVal(attributes["response"])
			if response == nil && start != nil {
				response = mapVal(start.attributes["response"])
			}
			p.emitLLMResponse(recordID, ts, name, attributes, response)
			if isTraceErrorStatus(status) {
				errText := firstNonEmpty(traceErrorText(record["error"]), traceErrorText(attributes["error"]))
				message := firstNonEmpty(name, "llm.call") + " finished with status " + status
				if errText != "" {
					message += ": " + errText
				}
				data := map[string]any{"status": status, "duration_ms": duration}
				if model := strVal(attributes, "model"); model != "" {
					data["model"] = model
				}
				if errText != "" {
					data["error"] = errText
				}
				p.addEvent(p.workspace, p.session, Event{
					ID: traceEventID(p.session, recordID, "error"), At: ts, Session: p.session,
					Kind: "error", Label: "LLM error", Message: message, IsError: true, Data: data,
				})
			}
			return
		}
		if strings.EqualFold(kind, "tool") {
			toolName := firstNonEmpty(name, strVal(attributes, "name"))
			if toolName == "" && start != nil {
				toolName = firstNonEmpty(start.name, strVal(start.attributes, "name"))
			}
			argsRaw := traceAttr(attributes, "arguments", "args", "input")
			if argsRaw == nil && start != nil {
				argsRaw = traceAttr(start.attributes, "arguments", "args", "input")
			}
			outputRaw := traceAttr(attributes, "output", "result", "message")
			outputText := traceValueText(outputRaw)
			errText := firstNonEmpty(traceErrorText(attributes["error"]), traceErrorText(record["error"]))
			if strings.TrimSpace(outputText) == "" && errText != "" {
				outputText = errText
			}
			if strings.TrimSpace(outputText) == "" && isTraceErrorStatus(status) {
				outputText = "Tool failed with status " + status
			}
			if strings.TrimSpace(outputText) == "" {
				outputText = "(no output)"
			}
			data := map[string]any{"kind": "tool", "name": toolName, "status": status, "duration_ms": duration}
			if argsRaw != nil {
				data["arguments"] = argsRaw
			}
			if outputRaw != nil {
				data["output"] = outputRaw
			}
			if errText != "" {
				data["error"] = errText
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "tool_result", Label: "Tool result", Tool: toolName, Message: outputText,
				IsError: isTraceErrorStatus(status), Data: data,
			})
			return
		}
		if isTraceErrorStatus(status) {
			errText := firstNonEmpty(traceErrorText(record["error"]), traceErrorText(attributes["error"]))
			message := firstNonEmpty(name, explanation) + " finished with status " + status
			if errText != "" {
				message += ": " + errText
			}
			data := map[string]any{"status": status, "duration_ms": duration}
			if errText != "" {
				data["error"] = errText
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, "error"), At: ts, Session: p.session,
				Kind: "error", Label: "Span " + status, Message: message, IsError: true, Data: data,
			})
			return
		}
		if strings.EqualFold(kind, "run") || strings.EqualFold(kind, "command") || strings.EqualFold(kind, "execution") {
			if attributes != nil {
				resultVal := traceAttr(attributes, "result", "output", "outputs", "response")
				if resultVal != nil {
					text := traceValueText(resultVal)
					if strings.TrimSpace(text) != "" {
						p.addEvent(p.workspace, p.session, Event{
							ID: traceEventID(p.session, recordID, "result"), At: ts, Session: p.session,
							Kind: "result", Label: "Result", Message: text,
							Data: map[string]any{"status": status, "duration_ms": duration},
						})
					}
				}
			}
		}
	case "event":
		switch name {
		case "model.round", "execution.topology", "debug":
			return
		case "progress":
			progressEvent := strVal(attributes, "event")
			switch progressEvent {
			case "execution_stage_start", "execution_stage_end", "execution_node_start", "execution_node_end",
				"review_files_start", "review_files_end", "workflow_start", "workflow_end":
			default:
				return
			}
			message := humanName(progressEvent)
			stage := strVal(attributes, "stage")
			node := strVal(attributes, "node")
			if stage != "" || node != "" {
				detail := stage
				if node != "" {
					if detail != "" {
						detail += "/" + node
					} else {
						detail = node
					}
				}
				message += " (" + detail + ")"
			}
			if status != "" {
				message += " status=" + status
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "phase", Label: humanName(progressEvent), Message: message,
				Data: map[string]any{"attributes": attributes, "event": progressEvent},
			})
		case "retry":
			message := "Retry"
			if operation := strVal(attributes, "operation"); operation != "" {
				message += " " + operation
			}
			if label := strVal(attributes, "label"); label != "" {
				message += " for " + label
			}
			attempt := intVal(attributes["attempt"])
			maxAttempts := intVal(attributes["max_attempts"])
			if attempt > 0 {
				if maxAttempts > 0 {
					message += " (" + strconv.Itoa(attempt) + "/" + strconv.Itoa(maxAttempts) + ")"
				} else {
					message += " (" + strconv.Itoa(attempt) + ")"
				}
			}
			if reason := strVal(attributes, "reason"); reason != "" {
				message += ": " + reason
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "phase", Label: "Retry", Message: message,
				Data: map[string]any{"attributes": attributes, "name": name},
			})
		case "diagnostic":
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "error", Label: "Diagnostic", Message: firstNonEmpty(strVal(attributes, "message"), explanation, name),
				IsError: true, Data: map[string]any{"attributes": attributes, "name": name},
			})
		case "artifact.written":
			path := stringValAny(attributes["path"])
			message := "Wrote " + firstNonEmpty(path, strVal(attributes, "kind"), "artifact") + " (" + firstNonEmpty(strVal(attributes, "format"), "file") + ")"
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "artifact", Label: humanName(name), Message: message,
				Data: map[string]any{"attributes": attributes, "name": name},
			})
		case "artifact":
			message := explanation
			if artifactKind := strVal(attributes, "kind"); artifactKind != "" {
				message = "Artifact " + artifactKind
				if filePath := strVal(attributes, "file_path"); filePath != "" {
					message += ": " + filePath
				}
			}
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "artifact", Label: humanName(name), Message: firstNonEmpty(message, name),
				Data: map[string]any{"attributes": attributes, "name": name},
			})
		case "decision", "result", "final", "final_result":
			message := firstNonEmpty(explanation, strVal(attributes, "message"), traceValueText(attributes["result"]), name)
			p.addEvent(p.workspace, p.session, Event{
				ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
				Kind: "result", Label: "Result", Message: message,
				Data: map[string]any{"attributes": attributes, "name": name},
			})
		default:
			lowerName := strings.ToLower(name)
			if strings.Contains(lowerName, "error") || strings.Contains(lowerName, "failed") {
				p.addEvent(p.workspace, p.session, Event{
					ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
					Kind: "error", Label: humanName(name), Message: firstNonEmpty(strVal(attributes, "message"), explanation, name),
					IsError: true, Data: map[string]any{"attributes": attributes, "name": name},
				})
				return
			}
			if strings.Contains(lowerName, "result") || strings.Contains(lowerName, "complete") || strings.Contains(lowerName, "final") {
				p.addEvent(p.workspace, p.session, Event{
					ID: traceEventID(p.session, recordID, ""), At: ts, Session: p.session,
					Kind: "result", Label: humanName(name), Message: firstNonEmpty(explanation, strVal(attributes, "message"), name),
					Data: map[string]any{"attributes": attributes, "name": name},
				})
			}
		}
	}
}

func titleCase(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var b strings.Builder
	upperNext := true
	for _, r := range value {
		if upperNext && unicode.IsLetter(r) {
			b.WriteRune(unicode.ToUpper(r))
			upperNext = false
			continue
		}
		b.WriteRune(r)
		upperNext = unicode.IsSpace(r) || r == '_' || r == '-' || r == '.'
	}
	return b.String()
}

func humanLabel(kind, name string) string {
	if name != "" && kind != "" {
		return titleCase(kind) + ": " + name
	}
	if name != "" {
		return name
	}
	if kind != "" {
		return titleCase(kind)
	}
	return "Activity"
}

func humanName(name string) string {
	if name == "" {
		return "event"
	}
	name = strings.ReplaceAll(name, "_", " ")
	name = strings.ReplaceAll(name, ".", " ")
	return titleCase(name)
}

// Logs returns all full raw CLI logs in a workspace, redacted but never
// truncated.
func (c *Client) Logs(workspace string) []ConsoleLog {
	logs := []ConsoleLog{}
	root := filepath.Join(workspace, "logs")
	entries, err := os.ReadDir(root)
	if err != nil {
		return logs
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(strings.ToLower(entry.Name()), ".log") {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(root, entry.Name()))
		if readErr != nil {
			continue
		}
		logs = append(logs, ConsoleLog{
			Name: entry.Name(), Path: filepath.ToSlash(filepath.Join("logs", entry.Name())),
			Size: info.Size(), ModifiedAt: info.ModTime().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
			Content: c.redactWorkspace(workspace, stripANSI(string(raw))),
		})
	}
	slices.SortStableFunc(logs, func(a, b ConsoleLog) int { return cmp.Compare(a.Name, b.Name) })
	return logs
}

// ReadArtifact reads a workspace-confined artifact without any size cap.
func (c *Client) ReadArtifact(workspace, rel string) ([]byte, string, error) {
	if strings.TrimSpace(workspace) == "" {
		return nil, "", errors.New("workspace is required")
	}
	rel = strings.TrimSpace(filepath.ToSlash(rel))
	if rel == "" || filepath.IsAbs(rel) {
		return nil, "", errors.New("artifact path must be workspace relative")
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, "", errors.New("artifact path escapes the workspace")
	}
	target := filepath.Join(workspace, clean)
	rootReal, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return nil, "", err
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, "", err
	}
	if !isWithin(rootReal, realTarget) {
		return nil, "", errors.New("artifact path escapes the workspace")
	}
	info, err := os.Stat(realTarget)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "", errors.New("artifact is not a regular file")
	}
	raw, err := os.ReadFile(realTarget)
	if err != nil {
		return nil, "", err
	}
	return raw, contentTypeFor(rel), nil
}

func contentTypeFor(rel string) string {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".json":
		return "application/json; charset=utf-8"
	case ".sarif":
		return "application/sarif+json; charset=utf-8"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".csv":
		return "text/csv; charset=utf-8"
	case ".md":
		return "text/markdown; charset=utf-8"
	case ".yaml", ".yml":
		return "application/yaml; charset=utf-8"
	case ".log", ".txt", ".diff", ".patch", ".ndjson", ".jsonl":
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

func redactAny(c *Client, workspace string, value any) any {
	switch typed := value.(type) {
	case string:
		return c.redactWorkspace(workspace, typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactAny(c, workspace, item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = redactAny(c, workspace, item)
		}
		return out
	default:
		return value
	}
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	return stringValAny(m[key])
}

func stringValAny(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func mapVal(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

func intVal(value any) int {
	n := int64Val(value)
	if n > math.MaxInt {
		return math.MaxInt
	}
	if n < math.MinInt {
		return math.MinInt
	}
	return int(n)
}

func int64Val(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case float32:
		return int64(typed)
	case int:
		return int64(typed)
	case int64:
		return typed
	case json.Number:
		if n, err := typed.Int64(); err == nil {
			return n
		}
		if f, err := typed.Float64(); err == nil {
			return int64(f)
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(typed), 64); err == nil {
			return int64(f)
		}
	}
	return 0
}

func floatVal(value any) float64 {
	switch typed := value.(type) {
	case float64:
		return typed
	case float32:
		return float64(typed)
	case int:
		return float64(typed)
	case int64:
		return float64(typed)
	case json.Number:
		if f, err := typed.Float64(); err == nil {
			return f
		}
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(typed), 64); err == nil {
			return f
		}
	}
	return 0
}

func intSlice(value any) []int {
	rows, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(rows))
	for _, row := range rows {
		if n := intVal(row); n > 0 {
			out = append(out, n)
		}
	}
	return out
}

func firstLine(values []int) int {
	if len(values) > 0 {
		return values[0]
	}
	return 0
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.Itoa(value)
	}
	return strings.Join(parts, ",")
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high", "high_bug", "error":
		return "high"
	case "medium", "bug", "warning", "moderate":
		return "medium"
	case "low", "note":
		return "low"
	default:
		return "info"
	}
}

func truthy(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(strings.TrimSpace(typed), "true")
	default:
		return false
	}
}

func sortFindings(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 {
			return c
		}
		if c := cmp.Compare(firstLine(a.LineNumbers), firstLine(b.LineNumbers)); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
}
