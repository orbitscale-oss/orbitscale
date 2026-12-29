package artex

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestPublicErrorRedactsFrameworkOriginAndSecrets(t *testing.T) {
	client := New(Config{BaseURL: "http://10.20.30.40:8787", Token: "bridge-token"})
	err := errors.New(`Get "http://10.20.30.40:8787/api/tasks": dial tcp 10.20.30.40:8787; Authorization: Bearer bridge-token; {"password":"operator-secret"}`)
	got := client.PublicError(err)
	for _, leaked := range []string{"10.20.30.40", "8787", "bridge-token", "operator-secret"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("public error leaked %q: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "ARTEX") || !strings.Contains(got, redacted) {
		t.Fatalf("public error lost useful context: %s", got)
	}
}

func TestPublicValueRedactsCredentialsButKeepsTargetEvidence(t *testing.T) {
	client := New(Config{BaseURL: "https://private-artex.example:8443/api"})
	value := map[string]any{
		"console_url": "https://private-artex.example:8443/api/tasks/3",
		"password":    "do-not-return",
		"nested": map[string]any{
			"access_token": "bearer-secret",
			"note":         "operator visible",
		},
		"tokens":     map[string]any{"input_tokens": float64(12)},
		"target_url": "https://target.example/admin",
	}
	got := client.PublicValue(value).(map[string]any)
	encoded := jsonForTest(t, got)
	for _, leaked := range []string{"private-artex.example", "8443", "do-not-return", "bearer-secret"} {
		if strings.Contains(encoded, leaked) {
			t.Fatalf("public value leaked %q: %s", leaked, encoded)
		}
	}
	if !strings.Contains(encoded, "https://target.example/admin") {
		t.Fatalf("target evidence was removed: %s", encoded)
	}
	if got["tokens"].(map[string]any)["input_tokens"] != float64(12) {
		t.Fatalf("token counters were changed: %+v", got)
	}
}

func TestSanitizeErrorTextWorksWithoutLiveConfig(t *testing.T) {
	got := SanitizeErrorText(`GET http://private.example:8787/api failed; password="secret"`)
	if strings.Contains(got, "private.example") || strings.Contains(got, "8787") || strings.Contains(got, "secret") {
		t.Fatalf("fallback leaked framework details: %s", got)
	}
}

func TestPublicValueMasksURLCredentialsAndKeepsNonSensitiveURLs(t *testing.T) {
	client := New(Config{BaseURL: "http://artex.internal:8787"})
	value := client.PublicValue(map[string]any{
		"proxy":        "http://operator:proxy-secret@proxy.internal:8080",
		"target":       "https://example.com/evidence?x=1",
		"private_url":  "http://artex.internal:8787/ui/tasks/1",
		"access_token": "token-value",
	})
	m := value.(map[string]any)
	if got := m["proxy"]; got != "http://[REDACTED]@proxy.internal:8080" {
		t.Fatalf("proxy=%v", got)
	}
	if got := m["target"]; got != "https://example.com/evidence?x=1" {
		t.Fatalf("target URL was altered: %v", got)
	}
	if got := m["access_token"]; got != redacted {
		t.Fatalf("access token=%v", got)
	}
}

func TestPublicContentTextPreservesTargetURLsAndRedactsCredentials(t *testing.T) {
	client := New(Config{BaseURL: "http://artex.internal:8787"})
	raw := "Target https://example.com/login failed. Admin http://artex.internal:8787/ui. Proxy http://user:pass@proxy.test. token=abc"
	got := client.PublicContentText(raw)
	for _, want := range []string{
		"https://example.com/login",
		"Admin ARTEX/ui",
		"http://[REDACTED]@proxy.test",
		"token=[REDACTED]",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("PublicContentText missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "user:pass") || strings.Contains(got, "artex.internal") {
		t.Fatalf("PublicContentText leaked private data: %s", got)
	}
}

func jsonForTest(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
