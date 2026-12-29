package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/orbitscale-oss/orbitscale/internal/client"
	"github.com/orbitscale-oss/orbitscale/internal/mcpserver"
)

const maxMCPResponseBytes = 32 << 20

type mcpInnerKey struct{}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type inProcessResponse struct {
	header http.Header
	buf    bytes.Buffer
	status int
}

func (r *inProcessResponse) Header() http.Header { return r.header }
func (r *inProcessResponse) WriteHeader(statusCode int) {
	if r.status != 0 {
		return
	}
	r.status = statusCode
}
func (r *inProcessResponse) Write(p []byte) (int, error) {
	if r.buf.Len()+len(p) > maxMCPResponseBytes {
		return 0, errors.New("mcp tool response exceeded 32 MiB")
	}
	return r.buf.Write(p)
}
func (r *inProcessResponse) Flush() {}

func (r *inProcessResponse) result(req *http.Request) *http.Response {
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     r.header.Clone(),
		Body:       io.NopCloser(bytes.NewReader(r.buf.Bytes())),
		Request:    req,
	}
}

func newRequestID() string {
	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	return hex.EncodeToString(idBytes[:])
}

func (s *Server) mcpTransport(outer *http.Request) http.RoundTripper {
	outerPrincipal := principalFrom(outer.Context())
	outerIdentity := identityFrom(outer.Context())
	outerRemote := outer.RemoteAddr
	outerXFF := slices.Clone(outer.Header.Values("X-Forwarded-For"))
	outerOrg := orgReference(outer)
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		ctx := req.Context()
		var cancel context.CancelFunc
		if s.cfg.RequestTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, s.cfg.RequestTimeout)
			defer cancel()
		}
		ctx = context.WithValue(ctx, requestIDKey, newRequestID())
		if outerPrincipal != nil {
			ctx = context.WithValue(ctx, mcpInnerKey{}, outerPrincipal)
			if outerIdentity != nil {
				ctx = withIdentity(ctx, outerIdentity)
			}
		}
		clone := req.Clone(ctx)
		clone.RemoteAddr = outerRemote
		clone.Header.Del("X-Org-ID")
		if outerOrg != "" {
			clone.Header.Set("X-Orbitscale-Org", outerOrg)
		} else {
			clone.Header.Del("X-Orbitscale-Org")
		}
		if len(outerXFF) > 0 {
			clone.Header.Del("X-Forwarded-For")
			for _, v := range outerXFF {
				clone.Header.Add("X-Forwarded-For", v)
			}
		}
		rec := &inProcessResponse{header: make(http.Header)}
		s.securityHeaders(rec, clone)
		// Dispatch directly on s.mux so s.middleware inflight counters and
		// load shedding are not double-counted against the outer /mcp request.
		s.mux.ServeHTTP(rec, clone)
		return rec.result(clone), nil
	})
}

func (s *Server) newMCPHandler() http.Handler {
	base := internalBaseURL(s.cfg.Addr)
	inner := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		key := bearerToken(r)
		if key == "" {
			return nil
		}
		c := client.New(base, key)
		c.HTTP = &http.Client{
			Timeout:   120 * time.Second,
			Transport: s.mcpTransport(r),
		}
		return mcpserver.New(c)
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		Logger:       s.log,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
		inner.ServeHTTP(w, r)
	})
}

func internalBaseURL(addr string) string {
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			return "http://127.0.0.1" + addr
		}
		return "http://127.0.0.1:8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	if port == "" {
		port = "8080"
	}
	return "http://" + net.JoinHostPort(host, port)
}
