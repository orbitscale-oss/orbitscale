package cairn

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientUsesBearerAndNativeProjectLifecycle(t *testing.T) {
	const token = "cairn-private-token"
	var paths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /projects":
			_ = json.NewEncoder(w).Encode([]ProjectSummary{})
		case "POST /projects":
			_ = json.NewEncoder(w).Encode(ProjectDetail{
				Project: ProjectMeta{ID: "proj_001", Title: "test", Status: "active", BootstrapEnabled: true, CreatedAt: "2026-01-02T03:04:05Z"},
				Facts:   []Fact{{ID: "origin", Description: "example.com"}, {ID: "goal", Description: "map surface"}},
			})
		case "GET /projects/proj_001":
			_ = json.NewEncoder(w).Encode(ProjectDetail{
				Project: ProjectMeta{ID: "proj_001", Title: "test", Status: "active"},
				Facts:   []Fact{{ID: "origin", Description: "example.com"}},
			})
		case "PUT /projects/proj_001/status":
			_ = json.NewEncoder(w).Encode(ProjectMeta{ID: "proj_001", Status: "stopped"})
		case "POST /projects/proj_001/hints":
			_ = json.NewEncoder(w).Encode(Hint{ID: "h001", Content: "focus", CreatedAt: "2026-01-02T03:04:05Z"})
		case "GET /settings":
			_ = json.NewEncoder(w).Encode(Settings{IntentTimeout: 5, ReasonTimeout: 7})
		case "PUT /settings":
			var body Settings
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(body)
		case "PUT /projects/proj_001/title":
			_ = json.NewEncoder(w).Encode(ProjectMeta{ID: "proj_001", Title: "renamed", Status: "active"})
		case "POST /projects/proj_001/complete":
			_ = json.NewEncoder(w).Encode(Intent{ID: "i-complete", From: []string{"f001"}, To: stringPtr("goal")})
		case "POST /projects/proj_001/reopen":
			_ = json.NewEncoder(w).Encode(ReopenResult{
				Project: ProjectMeta{ID: "proj_001", Status: "active"},
				Fact:    Fact{ID: "f002", Description: "feedback"},
				Intent:  Intent{ID: "i-reopen"},
			})
		case "DELETE /projects/proj_001":
			w.WriteHeader(http.StatusNoContent)
		case "GET /projects/proj_001/export":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("project:\n  title: test\n"))
		case "POST /projects/proj_001/reason/claim", "POST /projects/proj_001/reason/heartbeat", "POST /projects/proj_001/reason/release":
			_ = json.NewEncoder(w).Encode(ProjectMeta{ID: "proj_001", Title: "test", Status: "active", Reason: &ProjectReason{Worker: "worker", Trigger: "manual"}})
		case "POST /projects/proj_001/intents":
			_ = json.NewEncoder(w).Encode(Intent{ID: "i-new", From: []string{"origin"}, Description: "probe", Creator: "orbitscale", CreatedAt: "2026-01-02T03:04:05Z"})
		case "POST /projects/proj_001/intents/i-new/heartbeat", "POST /projects/proj_001/intents/i-new/release":
			_ = json.NewEncoder(w).Encode(Intent{ID: "i-new", From: []string{"origin"}, Description: "probe", Creator: "orbitscale", Worker: stringPtr("worker")})
		case "POST /projects/proj_001/intents/i-new/conclude":
			_ = json.NewEncoder(w).Encode(ConcludeResult{
				Fact:   Fact{ID: "f-new", Description: "confirmed"},
				Intent: Intent{ID: "i-new", From: []string{"origin"}, To: stringPtr("f-new"), Description: "probe"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	client := New(Config{BaseURL: upstream.URL, Token: token, Timeout: 2 * time.Second})
	if err := client.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	created, err := client.CreateProject(t.Context(), CreateProjectRequest{
		Title: "test", Origin: "example.com", Goal: "map surface",
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Project.ID != "proj_001" || !created.Project.BootstrapEnabled {
		t.Fatalf("created project=%+v", created)
	}
	if _, err := client.GetProject(t.Context(), "proj_001"); err != nil {
		t.Fatal(err)
	}
	stopped, err := client.UpdateStatus(t.Context(), "proj_001", "stopped")
	if err != nil || stopped.Status != "stopped" {
		t.Fatalf("stop=%+v err=%v", stopped, err)
	}
	if _, err := client.AddHint(t.Context(), "proj_001", CreateHintRequest{Content: "focus", Creator: "orbitscale"}); err != nil {
		t.Fatal(err)
	}
	settings, err := client.GetSettings(t.Context())
	if err != nil || settings.IntentTimeout != 5 || settings.ReasonTimeout != 7 {
		t.Fatalf("settings=%+v err=%v", settings, err)
	}
	updated, err := client.UpdateSettings(t.Context(), Settings{IntentTimeout: 9, ReasonTimeout: 11})
	if err != nil || updated.IntentTimeout != 9 {
		t.Fatalf("updated settings=%+v err=%v", updated, err)
	}
	if _, err := client.UpdateTitle(t.Context(), "proj_001", "renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CompleteProject(t.Context(), "proj_001", CompleteProjectRequest{
		From: []string{"f001"}, Description: "done", Worker: "orbitscale",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReopenProject(t.Context(), "proj_001", ReopenProjectRequest{
		Description: "feedback", Creator: "orbitscale",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ClaimReason(t.Context(), "proj_001", "worker", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.HeartbeatReason(t.Context(), "proj_001", "worker"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseReason(t.Context(), "proj_001", "worker"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateIntent(t.Context(), "proj_001", CreateIntentRequest{From: []string{"origin"}, Description: "probe", Creator: "orbitscale"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.HeartbeatIntent(t.Context(), "proj_001", "i-new", "worker"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseIntent(t.Context(), "proj_001", "i-new", "worker"); err != nil {
		t.Fatal(err)
	}
	concluded, err := client.ConcludeIntent(t.Context(), "proj_001", "i-new", "worker", "confirmed")
	if err != nil || concluded.Fact.ID != "f-new" || concluded.Intent.ID != "i-new" {
		t.Fatalf("conclude=%+v err=%v", concluded, err)
	}
	if err := client.DeleteProject(t.Context(), "proj_001"); err != nil {
		t.Fatal(err)
	}
	exported, err := client.ExportProject(t.Context(), "proj_001", "yaml")
	if err != nil || !strings.Contains(exported, "title: test") {
		t.Fatalf("export=%q err=%v", exported, err)
	}
	want := []string{
		"GET /projects", "POST /projects", "GET /projects/proj_001",
		"PUT /projects/proj_001/status", "POST /projects/proj_001/hints",
		"GET /settings", "PUT /settings", "PUT /projects/proj_001/title",
		"POST /projects/proj_001/complete", "POST /projects/proj_001/reopen",
		"POST /projects/proj_001/reason/claim", "POST /projects/proj_001/reason/heartbeat",
		"POST /projects/proj_001/reason/release", "POST /projects/proj_001/intents",
		"POST /projects/proj_001/intents/i-new/heartbeat", "POST /projects/proj_001/intents/i-new/release",
		"POST /projects/proj_001/intents/i-new/conclude",
		"DELETE /projects/proj_001", "GET /projects/proj_001/export",
	}
	if strings.Join(paths, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths=%v want=%v", paths, want)
	}
}

func stringPtr(value string) *string { return &value }

func TestPublicRedactionKeepsTargetEvidence(t *testing.T) {
	client := New(Config{
		BaseURL: "http://cairn.internal:8000",
		Token:   "secret-token-value",
	})
	value := map[string]any{
		"private_url": "http://cairn.internal:8000/projects",
		"target_url":  "https://api.example.com/login",
		"token":       "secret-token-value",
		"description": "password: hunter2 confirmed https://api.example.com/login and bearer secret-token-value",
	}
	public := client.PublicValue(value).(map[string]any)
	if _, ok := public["token"]; ok {
		t.Fatalf("sensitive token key survived: %+v", public)
	}
	if public["target_url"] != "https://api.example.com/login" {
		t.Fatalf("target URL was removed: %+v", public)
	}
	description := public["description"].(string)
	if strings.Contains(description, "hunter2") || strings.Contains(description, "secret-token-value") {
		t.Fatalf("credential survived: %q", description)
	}
	if !strings.Contains(description, "https://api.example.com/login") {
		t.Fatalf("target evidence was removed: %q", description)
	}
	err := &apiError{Status: 502, Body: `dial http://cairn.internal:8000: bearer secret-token-value`}
	publicErr := client.PublicError(err)
	if strings.Contains(publicErr, "cairn.internal") || strings.Contains(publicErr, "secret-token-value") {
		t.Fatalf("public error leaked private details: %q", publicErr)
	}

	typed := struct {
		Description     string `json:"description"`
		DispatchProfile string `json:"dispatch_profile"`
	}{
		Description:     "password: typed-secret target https://api.example.com/login",
		DispatchProfile: "private-profile-name",
	}
	typedPublic := client.PublicValue(typed).(map[string]any)
	if _, ok := typedPublic["dispatch_profile"]; ok {
		t.Fatalf("typed dispatch profile survived: %+v", typedPublic)
	}
	typedDescription := typedPublic["description"].(string)
	if strings.Contains(typedDescription, "typed-secret") || !strings.Contains(typedDescription, "https://api.example.com/login") {
		t.Fatalf("typed redaction=%q", typedDescription)
	}
}

func TestPublicProjectOmitsDispatcherActors(t *testing.T) {
	worker := "local-claude-private-profile"
	intent := Intent{
		ID: "i001", From: []string{"origin"}, Description: "probe",
		Creator: worker, Worker: &worker,
	}
	project := PublicProjectDetail(&ProjectDetail{
		Project: ProjectMeta{ID: "proj_001", Status: "active", Reason: &ProjectReason{Worker: worker}},
		Facts:   []Fact{{ID: "origin", Description: "example.com"}},
		Intents: []Intent{intent},
		Hints:   []Hint{{ID: "h001", Creator: worker, Content: "focus"}},
	})
	raw, _ := json.Marshal(project)
	if strings.Contains(string(raw), worker) || strings.Contains(string(raw), "creator") || strings.Contains(string(raw), "worker") {
		t.Fatalf("public project leaked dispatcher actors/config: %s", raw)
	}
	if !project.Reasoning || len(project.Intents) != 1 || project.Intents[0].State != "working" {
		t.Fatalf("public project lost graph shape: %+v", project)
	}
}

func TestClientErrorResponseIsRedactable(t *testing.T) {
	const token = "token-never-print"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"detail":"password: top-secret","upstream":"`+r.Host+`"}`, http.StatusBadGateway)
	}))
	defer upstream.Close()
	client := New(Config{BaseURL: upstream.URL, Token: token})
	_, err := client.GetProject(t.Context(), "proj_404")
	if err == nil {
		t.Fatal("expected API error")
	}
	public := client.PublicError(err)
	for _, forbidden := range []string{upstream.URL, strings.TrimPrefix(upstream.URL, "http://"), token, "top-secret"} {
		if forbidden != "" && strings.Contains(public, forbidden) {
			t.Fatalf("redacted error leaked %q: %s", forbidden, public)
		}
	}
}
