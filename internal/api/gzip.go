package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"sync"
)

const gzipMinBytes = 1024

var gzipWriterPool = sync.Pool{
	New: func() any {
		zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return zw
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	status  int
	decided bool
	useGzip bool
	zw      *gzip.Writer
	buf     bytes.Buffer
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.status != 0 {
		return
	}
	g.status = code
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		g.decided = true
		g.useGzip = false
		g.ResponseWriter.WriteHeader(code)
	}
}

func (g *gzipResponseWriter) shouldCompress() bool {
	if g.Header().Get("Content-Encoding") != "" {
		return false
	}
	ct := strings.ToLower(g.Header().Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") ||
		strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "font/") ||
		strings.Contains(ct, "gzip") ||
		strings.Contains(ct, "zip") ||
		strings.Contains(ct, "octet-stream") {
		return false
	}
	return true
}

func (g *gzipResponseWriter) startGzip() {
	g.decided = true
	g.useGzip = true
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	if !strings.Contains(g.Header().Get("Vary"), "Accept-Encoding") {
		g.Header().Add("Vary", "Accept-Encoding")
	}
	if g.status == 0 {
		g.status = http.StatusOK
	}
	g.ResponseWriter.WriteHeader(g.status)
	zw := gzipWriterPool.Get().(*gzip.Writer)
	zw.Reset(g.ResponseWriter)
	g.zw = zw
}

func (g *gzipResponseWriter) startRaw() {
	g.decided = true
	g.useGzip = false
	if g.status == 0 {
		g.status = http.StatusOK
	}
	g.ResponseWriter.WriteHeader(g.status)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if g.status == 0 {
		g.status = http.StatusOK
	}
	if g.decided {
		if g.useGzip {
			return g.zw.Write(p)
		}
		return g.ResponseWriter.Write(p)
	}
	if !g.shouldCompress() {
		g.startRaw()
		return g.ResponseWriter.Write(p)
	}
	if g.buf.Len()+len(p) < gzipMinBytes {
		return g.buf.Write(p)
	}
	g.startGzip()
	if g.buf.Len() > 0 {
		if _, err := g.zw.Write(g.buf.Bytes()); err != nil {
			return 0, err
		}
		g.buf.Reset()
	}
	return g.zw.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	if !g.decided {
		g.startRaw()
		if g.buf.Len() > 0 {
			_, _ = g.ResponseWriter.Write(g.buf.Bytes())
			g.buf.Reset()
		}
	} else if g.useGzip && g.zw != nil {
		_ = g.zw.Flush()
	}
	if flusher, ok := g.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) finish() {
	if !g.decided {
		if g.status == 0 && g.buf.Len() == 0 {
			return
		}
		g.startRaw()
		if g.buf.Len() > 0 {
			_, _ = g.ResponseWriter.Write(g.buf.Bytes())
			g.buf.Reset()
		}
		return
	}
	if g.useGzip && g.zw != nil {
		_ = g.zw.Close()
		g.zw.Reset(io.Discard)
		gzipWriterPool.Put(g.zw)
		g.zw = nil
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			strings.HasPrefix(r.URL.Path, "/ui/") ||
			r.URL.Path == "/ui" ||
			strings.HasSuffix(r.URL.Path, "/stream") ||
			r.URL.Path == "/v1/events" ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.finish()
		next.ServeHTTP(gw, r)
	})
}
