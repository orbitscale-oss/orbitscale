package api

import (
	"net/http"

	"github.com/orbitscale-oss/orbitscale/internal/metis"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// SetMetis attaches or clears the server-side Metis client.
func (s *Server) SetMetis(client *metis.Client) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.metisClient = client
	s.mu.Unlock()
}

// MetisClient returns the attached client, if any.
func (s *Server) MetisClient() *metis.Client {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metisClient
}

func (s *Server) metis() *metis.Client {
	client := s.MetisClient()
	if client == nil || !client.Configured() {
		return nil
	}
	return client
}

// WireMetis attaches the client and registers all Metis routes on the shared
// Server mux. Call once from main.go after api.New(st, cfg, log).
func (s *Server) WireMetis(client *metis.Client) {
	if s == nil {
		return
	}
	s.SetMetis(client)
	s.registerMetisRoutes()
}

// WireMetisFromEnv loads ORBITSCALE_METIS_* configuration, attaches the
// client, and registers routes. Routes remain available in unconfigured status.
func (s *Server) WireMetisFromEnv() *metis.Client {
	client := metis.New(metis.ConfigFromEnv())
	s.WireMetis(client)
	return client
}

// registerMetisRoutes is also exposed as a package-level wiring helper so a
// shared server.go call can be added as `registerMetisRoutes(s)`.
func registerMetisRoutes(s *Server) {
	if s == nil {
		return
	}
	s.registerMetisRoutes()
}

func (s *Server) registerMetisRoutes() {
	if s == nil || s.mux == nil {
		return
	}
	s.metisOnce.Do(func() {
		search := func(h http.HandlerFunc) http.Handler {
			return s.authSession(store.ScopeSearch, h)
		}
		scan := func(h http.HandlerFunc) http.Handler {
			return s.authSession(store.ScopeScan, h)
		}
		// Status and discovery.
		s.mux.Handle("GET /v1/frameworks/metis/status", search(s.handleMetisStatus))
		s.mux.Handle("GET /v1/frameworks/metis/options", search(s.handleMetisOptions))
		s.mux.Handle("GET /v1/frameworks/metis/repositories", search(s.handleListMetisRepositories))
		s.mux.Handle("POST /v1/frameworks/metis/repositories", scan(s.handleAddMetisRepository))

		// Tasks CRUD and lifecycle.
		s.mux.Handle("GET /v1/frameworks/metis/tasks", search(s.handleListMetisTasks))
		s.mux.Handle("POST /v1/frameworks/metis/tasks", scan(s.handleCreateMetisTask))
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}", search(s.handleMetisTaskDetail))
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}/detail", search(s.handleMetisTaskDetail))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/control", scan(s.handleMetisTaskControl))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/cancel", scan(s.handleMetisTaskStop))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/stop", scan(s.handleMetisTaskStop))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/resume", scan(s.handleMetisTaskResume))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/retry", scan(s.handleMetisTaskRetry))
		s.mux.Handle("POST /v1/frameworks/metis/tasks/{id}/sync", scan(s.handleMetisTaskSync))

		// Activity, streaming, and imported data.
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}/events", search(s.handleMetisTaskEvents))
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}/stream", search(s.handleMetisTaskStream))
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}/findings", search(s.handleMetisTaskFindings))
		s.mux.Handle("GET /v1/frameworks/metis/tasks/{id}/assets", search(s.handleMetisTaskAssets))
	})
}
