package client

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDoJSONHeadersAndStructuredError(t *testing.T) {
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("authorization=%q", got)
		}
		if got := r.Header.Get("X-Org-ID"); got != "org-1" {
			t.Errorf("X-Org-ID=%q", got)
		}
		switch r.URL.Path {
		case "/v1/ok":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": "value"})
		case "/v1/fail":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid","message":"bad input","hint":"fix it"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	c := New("http://example.test", "secret")
	c.OrgID = "org-1"
	c.HTTP = server.Client()

	var out struct {
		Data string `json:"data"`
	}
	if err := c.Do(t.Context(), http.MethodGet, "/v1/ok", nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Data != "value" {
		t.Fatalf("data=%q", out.Data)
	}
	err := c.Do(t.Context(), http.MethodPost, "/v1/fail", map[string]string{"x": "y"}, nil)
	apiErr, ok := errors.AsType[*APIError](err)
	if !ok {
		t.Fatalf("expected APIError, got %T %v", err, err)
	}
	if apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "invalid" || apiErr.Hint != "fix it" {
		t.Fatalf("api error=%+v", apiErr)
	}
}

func TestIngestNmapUploadsXML(t *testing.T) {
	server := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/ingest/nmap" {
			t.Fatalf("request=%s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer key" {
			t.Fatalf("authorization=%q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != "<nmaprun/>" {
			t.Fatalf("body=%q", body)
		}
		_, _ = w.Write([]byte(`{"data":{"hosts":2}}`))
	}))
	defer server.Close()

	c := New("http://example.test", "key")
	c.HTTP = server.Client()
	out, err := c.IngestNmap(t.Context(), strings.NewReader("<nmaprun/>"))
	if err != nil {
		t.Fatal(err)
	}
	if out["hosts"] != float64(2) {
		t.Fatalf("out=%v", out)
	}
}
