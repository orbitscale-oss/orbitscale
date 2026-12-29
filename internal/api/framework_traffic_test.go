package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/frameworktraffic"
)

func TestFrameworkTrafficListAndDownload(t *testing.T) {
	dir := t.TempDir()
	store, err := frameworktraffic.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(frameworktraffic.Record{
		Timestamp: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Framework: "strix", Method: http.MethodGet, Scheme: "https",
		Host: "app.example.test", OriginalPath: "/", Status: 200,
		ResponseBody: frameworktraffic.EncodeBody([]byte("ok"), 2, 0, false),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(frameworktraffic.Record{
		Timestamp: time.Date(2026, 12, 24, 12, 1, 0, 0, time.UTC),
		Framework: "artex", Method: http.MethodGet, Scheme: "https",
		Host: "app.example.test", OriginalPath: "/x", Status: 404,
	}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{cfg: config.Config{FrameworkTrafficDir: dir}}
	req := httptest.NewRequest(http.MethodGet, "/v1/frameworks/traffic?framework=artex", nil)
	rec := httptest.NewRecorder()
	srv.handleListFrameworkTraffic(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data  []frameworktraffic.FileInfo `json:"data"`
		Total int                         `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 1 || len(body.Data) != 1 || body.Data[0].Framework != "artex" || body.Data[0].Filename != "traffic-artex-2026-12-24.pcap" {
		t.Fatalf("list=%+v", body)
	}
	name := body.Data[0].Filename
	downloadReq := httptest.NewRequest(http.MethodGet, "/v1/frameworks/traffic/"+name, nil)
	downloadReq.SetPathValue("name", name)
	downloadRec := httptest.NewRecorder()
	srv.handleDownloadFrameworkTraffic(downloadRec, downloadReq)
	if downloadRec.Code != http.StatusOK || downloadRec.Header().Get("Content-Type") != "application/vnd.tcpdump.pcap" {
		t.Fatalf("download status=%d headers=%v", downloadRec.Code, downloadRec.Header())
	}
	raw := downloadRec.Body.Bytes()
	if len(raw) < 24 || raw[0] != 0xd4 || raw[1] != 0xc3 || raw[2] != 0xb2 || raw[3] != 0xa1 {
		t.Fatalf("download did not return pcap: %x", raw[:min(4, len(raw))])
	}
	badReq := httptest.NewRequest(http.MethodGet, "/v1/frameworks/traffic/..%2Fsecret.pcap", nil)
	badReq.SetPathValue("name", "../secret.pcap")
	badRec := httptest.NewRecorder()
	srv.handleDownloadFrameworkTraffic(badRec, badReq)
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("traversal status=%d", badRec.Code)
	}
	// Ensure the downloaded bytes are still valid on disk and not JSON.
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}
