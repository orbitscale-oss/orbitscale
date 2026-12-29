package webui

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesSPAAndAssets(t *testing.T) {
	h := Handler()
	for _, path := range []string{"/ui/", "/ui/search", "/ui/settings"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<div id=\"root\">") {
			t.Fatalf("%s: code=%d body=%q", path, rec.Code, rec.Body.String()[:min(len(rec.Body.String()), 80)])
		}
	}
	req := httptest.NewRequest("GET", "/ui/favicon.svg", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src") {
		t.Fatalf("favicon: %d headers=%v", rec.Code, rec.Header())
	}
}

func TestHandlerCompressesEmbeddedAssets(t *testing.T) {
	h := Handler()
	req := httptest.NewRequest("GET", "/ui/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip index: code=%d headers=%v", rec.Code, rec.Header())
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	body, err := io.ReadAll(zr)
	if err != nil || !strings.Contains(string(body), "<div id=\"root\">") {
		t.Fatalf("decompressed index: err=%v body=%q", err, string(body))
	}
	_ = zr.Close()

	// Without Accept-Encoding the raw response is still readable.
	rawReq := httptest.NewRequest("GET", "/ui/", nil)
	rawRec := httptest.NewRecorder()
	h.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusOK || rawRec.Header().Get("Content-Encoding") != "" || !strings.Contains(rawRec.Body.String(), "<div id=\"root\">") {
		t.Fatalf("raw index: code=%d headers=%v", rawRec.Code, rawRec.Header())
	}
}
