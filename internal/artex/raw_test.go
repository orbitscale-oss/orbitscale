package artex

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRawBodyRefreshesAuthAndPreservesMultipartAndBinary(t *testing.T) {
	const payload = "multipart body\x00\xff"
	var uploads int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"fresh"}`)
			return
		}
		uploads++
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != payload || r.Header.Get("Content-Type") != "multipart/form-data; boundary=example" {
			t.Error("upload body or content type changed")
		}
		if r.Header.Get("Authorization") != "Bearer fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="evidence.bin"`)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0, 1, 255})
	}))
	defer upstream.Close()
	client := New(Config{BaseURL: upstream.URL, Token: "expired", Password: "password", HTTP: upstream.Client()})
	raw, headers, err := client.RawBody(t.Context(), http.MethodPost, "/api/upload", "multipart/form-data; boundary=example", []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if uploads != 2 || string(raw) != string([]byte{0, 1, 255}) || headers.Get("Content-Disposition") == "" {
		t.Fatalf("export changed: %v %v %d", raw, headers, uploads)
	}
}
