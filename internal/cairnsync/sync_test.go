package cairnsync

import (
	"strings"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
)

func TestNormalizeProjectImportsConfirmedFactsAndLiteralAssets(t *testing.T) {
	worker := "private-dispatch-worker"
	to := "f001"
	detail := &cairn.ProjectDetail{
		Project: cairn.ProjectMeta{ID: "proj_001", Status: "active"},
		Facts: []cairn.Fact{
			{ID: "origin", Description: "Authorized target https://app.example.test"},
			{ID: "goal", Description: "Ignore 10.0.0.99 because this is the goal"},
			{ID: "f001", Description: "Found exposed panel at https://app.example.test/admin on 203.0.113.10 and network 198.51.100.0/24."},
			{ID: "f002", Description: "The API accepts unauthenticated requests at https://app.example.test/admin"},
		},
		Intents: []cairn.Intent{
			{ID: "i001", From: []string{"origin"}, To: &to, Creator: worker, Worker: &worker},
			{ID: "i002", From: []string{to}, Creator: worker},
		},
		Hints: []cairn.Hint{{ID: "h001", Content: "focus", Creator: worker}},
	}
	assets, findings, usage := NormalizeProject("proj_001", detail)
	if len(findings) != 2 {
		t.Fatalf("findings=%+v", findings)
	}
	if findings[0].ExternalID != "f001" || findings[0].Status != "confirmed" || findings[0].Severity != "info" {
		t.Fatalf("fact normalization=%+v", findings[0])
	}
	if len(assets) != 4 {
		t.Fatalf("assets=%+v", assets)
	}
	seen := map[string][]string{}
	for _, asset := range assets {
		seen[asset.Type] = append(seen[asset.Type], asset.Value)
	}
	if !stringSlicesContain(seen["endpoint"], "https://app.example.test") ||
		!stringSlicesContain(seen["endpoint"], "https://app.example.test/admin") {
		t.Fatalf("endpoint asset=%+v", seen)
	}
	if !stringSlicesContain(seen["ip"], "203.0.113.10") || !stringSlicesContain(seen["cidr"], "198.51.100.0/24") {
		t.Fatalf("network assets=%+v", seen)
	}
	for _, asset := range assets {
		if strings.Contains(asset.Value, "10.0.0.99") {
			t.Fatalf("goal-only address was imported: %+v", asset)
		}
		if !strings.HasPrefix(asset.ExternalID, "cairn-") {
			t.Fatalf("asset has unstable id: %+v", asset)
		}
	}
	if usage.InputTokens != 0 || usage.TotalTokens != 0 || usage.Data["usage_available"] != false {
		t.Fatalf("usage invented token counts: %+v", usage)
	}
	if usage.Data["working_intents"] != 0 || usage.Data["unclaimed_intents"] != 1 {
		t.Fatalf("usage dispatch counts=%+v", usage.Data)
	}
}

func stringSlicesContain(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestFactTitleIsNotArtificiallyTruncated(t *testing.T) {
	description := strings.Repeat("confirmed fact ", 30)
	title := factTitle(description)
	if strings.HasSuffix(title, "...") || len([]rune(title)) != len([]rune(strings.TrimSpace(description))) {
		t.Fatalf("title=%q len=%d", title, len([]rune(title)))
	}
}
