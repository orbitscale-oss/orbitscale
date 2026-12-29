package api

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

func TestNormalizeStrixTargetsEnforcesAuthorizedScope(t *testing.T) {
	got, err := normalizeStrixTargets("ext4.xyz", []string{
		"https://ext4.xyz", "api.ext4.xyz", "https://ext4.xyz:8443/admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("targets=%v", got)
	}
	if _, err := normalizeStrixTargets("ext4.xyz", []string{"https://example.com"}); err == nil {
		t.Fatal("out-of-scope target was accepted")
	}
	if _, err := normalizeStrixTargets("ext4.xyz", []string{"/etc/passwd"}); err == nil {
		t.Fatal("local path was accepted as a network target")
	}
	if got, err := normalizeStrixTargets("ext4.xyz", nil); err != nil || len(got) != 1 || got[0] != "ext4.xyz" {
		t.Fatalf("default target=%v err=%v", got, err)
	}
}

func TestRedactStrixErrorNeverLeaksBridgeURL(t *testing.T) {
	server := &Server{strix: strix.New(strix.Config{
		BaseURL: "http://bridge.internal:8790", Token: "private-test-token",
	})}
	got := server.redactStrixError(errors.New(`Get "http://bridge.internal:8790/v1/tasks": dial tcp 10.20.30.40:8790: private-test-token`))
	for _, forbidden := range []string{"bridge.internal:8790", "10.20.30.40:8790", "private-test-token"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("bridge detail leaked %q: %s", forbidden, got)
		}
	}
}

func TestRedactStrixPublicValueNeverLeaksBridgeDetails(t *testing.T) {
	server := &Server{strix: strix.New(strix.Config{
		BaseURL: "http://bridge.internal:8790", Token: "private-test-token",
	})}
	value := server.redactStrixPublicValue(map[string]any{
		"run": map[string]any{
			"url":   "http://bridge.internal:8790/v1/tasks",
			"token": "private-test-token",
		},
	})
	encoded, _ := json.Marshal(value)
	if strings.Contains(string(encoded), "bridge.internal:8790") || strings.Contains(string(encoded), "private-test-token") {
		t.Fatalf("bridge details leaked: %s", encoded)
	}
}

func TestRedactStrixPublicValueSanitizesJobLists(t *testing.T) {
	server := &Server{strix: strix.New(strix.Config{
		BaseURL: "http://bridge.internal:8790", Token: "private-test-token",
	})}
	value := server.redactStrixPublicValue(map[string]any{
		"data": []store.StrixJob{{
			TaskID:    "strix-test",
			LastError: `Post "http://bridge.internal:8790/v1/tasks": token private-test-token`,
		}},
	})
	encoded, _ := json.Marshal(value)
	if strings.Contains(string(encoded), "bridge.internal:8790") || strings.Contains(string(encoded), "private-test-token") {
		t.Fatalf("job list leaked bridge details: %s", encoded)
	}
}

func TestRedactStrixPublicValueRedactsURLUserinfoAndMixedCaseLocalhost(t *testing.T) {
	server := &Server{strix: strix.New(strix.Config{
		BaseURL: "http://bridge.internal:8790", Token: "private-test-token",
	})}
	value := server.redactStrixPublicValue(map[string]any{
		"text": "connect https://user:secret@example.test/path?token=abc and LocalHost:3000",
	})
	encoded, _ := json.Marshal(value)
	text := string(encoded)
	for _, forbidden := range []string{"user:secret", "token=abc", "LocalHost:3000"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("redacted payload leaked %q: %s", forbidden, text)
		}
	}
}
