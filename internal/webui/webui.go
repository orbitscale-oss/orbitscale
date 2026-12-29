// Package webui serves the embedded Orbitscale console.
package webui

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed dist
var bundled embed.FS

const csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

type asset struct {
	data        []byte
	gzip        []byte
	etag        string
	contentType string
	compress    bool
}

func contentTypeFor(name string, data []byte) string {
	switch path.Ext(name) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".ico":
		return "image/x-icon"
	}
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

func compressible(name string) bool {
	switch path.Ext(name) {
	case ".js", ".mjs", ".css", ".html", ".svg", ".json":
		return true
	}
	return false
}

// Handler serves the SPA under /ui/. Unknown paths fall back to index.html so
// client-side routes work on refresh. Compressible assets are served from a
// small in-memory cache with gzip when the client supports it, which avoids
// re-reading and re-compressing embedded files on every request.
func Handler() http.Handler {
	sub, err := fs.Sub(bundled, "dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "ui unavailable", http.StatusInternalServerError)
		})
	}
	assets := map[string]asset{}
	_ = fs.WalkDir(sub, ".", func(p string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, readErr := fs.ReadFile(sub, p)
		if readErr != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		a := asset{
			data:        data,
			etag:        `W/"` + hex.EncodeToString(sum[:8]) + `"`,
			contentType: contentTypeFor(p, data),
			compress:    compressible(p) && len(data) >= 512,
		}
		if a.compress {
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			_, _ = zw.Write(data)
			_ = zw.Close()
			a.gzip = buf.Bytes()
		}
		assets[path.Clean(p)] = a
		return nil
	})
	index, ok := assets["index.html"]
	if !ok {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "ui unavailable", http.StatusInternalServerError)
		})
	}

	serve := func(w http.ResponseWriter, r *http.Request, a asset, immutable bool) {
		w.Header().Set("Content-Type", a.contentType)
		if a.etag != "" {
			w.Header().Set("ETag", a.etag)
		}
		if immutable {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if a.compress {
			w.Header().Set("Vary", "Accept-Encoding")
		}
		if a.etag != "" && strings.Contains(r.Header.Get("If-None-Match"), a.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		body := a.data
		if a.compress && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			body = a.gzip
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		p := strings.TrimPrefix(r.URL.Path, "/ui")
		if p == "" || p == "/" {
			serve(w, r, index, false)
			return
		}
		clean := strings.TrimPrefix(path.Clean(p), "/")
		if clean == "" || strings.HasPrefix(clean, "..") {
			serve(w, r, index, false)
			return
		}
		if a, exists := assets[clean]; exists {
			serve(w, r, a, strings.HasPrefix(p, "/assets/"))
			return
		}
		if strings.HasPrefix(p, "/assets/") {
			http.NotFound(w, r)
			return
		}
		serve(w, r, index, false)
	})
}
