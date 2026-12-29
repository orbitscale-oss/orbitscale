package api

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/redact"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
)

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	hooks, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": hooks})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string   `json:"name"`
		URL    string   `json:"url"`
		Secret string   `json:"secret,omitempty"`
		Events []string `json:"events,omitempty"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_url", "webhook url must be http(s) with a host", "")
		return
	}
	if err := safehttp.NewPolicy(safehttp.Options{AllowPrivate: s.cfg.AllowPrivateOutbound}).ValidateURL(req.URL); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_url", err.Error(), "use a public http(s) webhook URL without embedded credentials")
		return
	}
	if len(req.Events) == 0 {
		req.Events = []string{"*"}
	}
	secret := req.Secret
	if secret == "" {
		buf := make([]byte, 24)
		_, _ = rand.Read(buf)
		secret = hex.EncodeToString(buf)
	}
	hook, err := s.store.CreateWebhook(r.Context(), req.Name, req.URL, secret, req.Events)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "webhook.create", hook.ID, map[string]any{"url": redact.URL(hook.URL), "events": hook.Events})
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"id": hook.ID, "name": hook.Name, "url": hook.URL, "events": hook.Events,
		"secret": secret, "notice": "store this secret; signatures use HMAC-SHA256",
	}})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.TrimSpace(id) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "missing webhook id", "")
		return
	}
	if err := s.store.DeleteWebhook(r.Context(), id); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "webhook.delete", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "deleted": true}})
}
