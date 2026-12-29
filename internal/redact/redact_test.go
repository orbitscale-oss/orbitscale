package redact

import (
	"strings"
	"testing"
)

func TestURLCarriesNoSecret(t *testing.T) {
	raw := "https://hooks.slack.example/services/T000/B000/SECRET?token=abc#frag"
	got := URL(raw)
	if strings.Contains(got, "SECRET") || strings.Contains(got, "token") || strings.Contains(got, "frag") {
		t.Fatalf("secret leaked: %s", got)
	}
	if !strings.HasPrefix(got, "https://hooks.slack.example/") {
		t.Fatalf("lost host: %s", got)
	}
}

func TestEmailMask(t *testing.T) {
	if got := Email("alice@example.com"); got != "a***@example.com" {
		t.Fatalf("email=%q", got)
	}
	if got := Email(""); got != "" {
		t.Fatalf("empty email=%q", got)
	}
}

func TestMapRedactsSensitiveKeys(t *testing.T) {
	in := map[string]any{
		"api_key":     "orbitscale_abc_def",
		"webhook_url": "https://hooks.example/services/T/B/SECRET",
		"email":       "alice@example.com",
		"count":       3.0,
	}
	out := Map(in)
	if out["api_key"] != mask {
		t.Fatalf("api_key=%v", out["api_key"])
	}
	if strings.Contains(out["webhook_url"].(string), "SECRET") {
		t.Fatalf("webhook leaked: %v", out["webhook_url"])
	}
	if out["email"] != "a***@example.com" {
		t.Fatalf("email=%v", out["email"])
	}
	if out["count"] != 3.0 {
		t.Fatalf("count=%v", out["count"])
	}
	if in["api_key"] == mask {
		t.Fatal("Map mutated input")
	}
}
