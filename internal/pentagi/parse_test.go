package pentagi

import (
	"strings"
	"testing"
)

func TestTerminalTaskFailure(t *testing.T) {
	detail := &Detail{MsgLogs: []map[string]any{
		{"type": "markdown", "message": "The task stopped on an error: transient tool failure"},
		{"type": "report", "message": "The task stopped on an error: model retries exhausted"},
	}}
	got := TerminalTaskFailure(detail)
	if got != "The task stopped on an error: model retries exhausted" {
		t.Fatalf("unexpected terminal failure: %q", got)
	}
}

func TestTerminalTaskFailureIgnoresRecoverableErrors(t *testing.T) {
	detail := &Detail{MsgLogs: []map[string]any{
		{"type": "report", "message": "The task is waiting for more input"},
		{"type": "terminal", "message": "The task stopped on an error: output text"},
	}}
	if got := TerminalTaskFailure(detail); got != "" {
		t.Fatalf("recoverable error was treated as terminal: %q", got)
	}
}

func TestRedactSensitiveProviderConfig(t *testing.T) {
	input := map[string]any{
		"name": "visible",
		"extraBody": map[string]any{
			"api_key": "secret-key",
			"model":   "visible-model",
		},
	}
	got := RedactSensitive(input).(map[string]any)
	extra := got["extraBody"].(map[string]any)
	if extra["api_key"] != "[REDACTED]" || extra["model"] != "visible-model" || got["name"] != "visible" {
		t.Fatalf("sensitive redaction: %+v", got)
	}
}

func TestExtractHasNoCandidateOrEvidenceTruncation(t *testing.T) {
	prefix := ""
	for range 400 {
		prefix += "noise { "
	}
	longEvidence := "evidence-" + string(make([]byte, 0))
	for len(longEvidence) < 9000 {
		longEvidence += "x"
	}
	result := prefix + `{"assets":[{"type":"domain","value":"deep.example.test"}],"findings":[{"name":"Deep","severity":"high","summary":"s","evidence":"` + longEvidence + `"}]}`
	detail := &Detail{Tasks: []Task{{ID: 1, Result: result}}}
	assets, findings := Extract(detail)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (parse cap truncated candidates)", len(findings))
	}
	if len(findings[0].Evidence) != len(longEvidence) {
		t.Fatalf("finding evidence was truncated: %d != %d", len(findings[0].Evidence), len(longEvidence))
	}
	foundDomain := false
	for _, asset := range assets {
		if asset.Type == "domain" && asset.Value == "deep.example.test" {
			foundDomain = true
		}
	}
	if !foundDomain {
		t.Fatalf("structured asset after many candidates was dropped: %+v", assets)
	}
}

func TestExtractRejectsSchemaPlaceholdersAndNegativeVerdicts(t *testing.T) {
	detail := &Detail{
		AgentLogs: []map[string]any{
			{
				"result": `Output: {"assets":[{"type":"url|domain|ip|service","value":"...","ip":"optional","port":0}],"findings":[{"name":"...","severity":"info|low|medium|high|critical","summary":"...","evidence":"..."}]}`,
			},
		},
		MsgLogs: []map[string]any{
			{
				"result": `{"findings":[
					{"title":"Password reset poisoning not possible","severity":"None","verdict":"NEGATIVE","reason":"Host header rejected","key_evidence":"18/18 probes 403"},
					{"title":"Empty shell finding","severity":"info","summary":"...","evidence":""}
				]}`,
			},
		},
	}
	assets, findings := Extract(detail)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for placeholders/negatives, got %+v", findings)
	}
	if len(assets) != 0 {
		t.Fatalf("expected 0 assets for placeholder schema, got %+v", assets)
	}
}

func TestExtractHydratesImpactAndStructuredEvidenceArrays(t *testing.T) {
	detail := &Detail{
		MsgLogs: []map[string]any{
			{
				"result": `{"findings":[
					{
						"id": "P1-F3",
						"title": "No DNSSEC on zone",
						"severity": "low",
						"impact": "DNS spoofing remains unprevented on the apex zone.",
						"evidence": [
							{"kind": "file", "path": "infra/dns.json", "bytes": 4096, "md5": "abc123"},
							{"kind": "dir", "path": "infra/raw", "entry_count": 12}
						]
					}
				]}`,
			},
		},
	}
	_, findings := Extract(detail)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Summary != "DNS spoofing remains unprevented on the apex zone." {
		t.Fatalf("unexpected summary: %q", f.Summary)
	}
	if !strings.Contains(f.Evidence, "file: infra/dns.json (4096 B, hash abc123)") ||
		!strings.Contains(f.Evidence, "dir: infra/raw (12 entries)") {
		t.Fatalf("unexpected formatted evidence: %q", f.Evidence)
	}
}
