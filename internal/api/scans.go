package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/scope"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var validModules = map[string]bool{
	"tcp": true, "banner": true, "tls": true, "http": true, "favicon": true, "dns": true,
	"jarm": true, "mqtt": true, "rdp": true,
}

var defaultModules = []string{"tcp", "banner", "tls", "http", "favicon", "dns", "mqtt", "rdp"}

type createScanRequest struct {
	Name        string          `json:"name,omitempty"`
	Targets     []string        `json:"targets"`
	Ports       json.RawMessage `json:"ports,omitempty"`
	Modules     []string        `json:"modules,omitempty"`
	EgressID    string          `json:"egress_id,omitempty"`
	AllowPublic bool            `json:"allow_public,omitempty"`
	Options     map[string]any  `json:"options,omitempty"`
}

func parsePortRequest(raw json.RawMessage) ([]int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return scope.ParsePorts("top100")
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return scope.ParsePorts(s)
	}
	var list []int
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		seen := map[int]bool{}
		out := make([]int, 0, len(list))
		for _, p := range list {
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port %d out of range", p)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("ports must be a preset/range string or an array of integers")
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	var req createScanRequest
	if err := decodeJSON(w, r, &req, 4<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if len(req.Targets) == 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "targets is required", "use a list of IPs, CIDRs, or hostnames")
		return
	}
	ports, err := parsePortRequest(req.Ports)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_ports", err.Error(), "examples: top100, web, 22,80,443, 1-1024")
		return
	}
	modules := req.Modules
	if len(modules) == 0 {
		modules = defaultModules
	}
	for _, m := range modules {
		if !validModules[m] {
			writeErr(w, r, http.StatusBadRequest, "invalid_module", "unknown module "+m, "valid: tcp, banner, tls, http, favicon, dns, jarm, mqtt, rdp")
			return
		}
	}
	if req.AllowPublic && !s.cfg.AllowPublicScanning {
		writeErr(w, r, http.StatusForbidden, "public_scanning_disabled", "public scanning is disabled on this server", "set ORBITSCALE_ALLOW_PUBLIC_SCANNING=true to opt in")
		return
	}
	ctx := r.Context()
	if orgID != "" {
		if blocked, reason, err := s.store.ExposureBlocked(ctx, orgID); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		} else if blocked {
			writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before starting a scan")
			return
		}
	}
	exclusions := loadExclusions(ctx, s.store)
	ips, err := scope.Expand(ctx, req.Targets, scope.Config{
		AllowPublic: req.AllowPublic && s.cfg.AllowPublicScanning,
		MaxHosts:    s.cfg.MaxScanHosts,
		Exclusions:  exclusions,
	})
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_targets", err.Error(), "use narrower private ranges or enable public scanning explicitly")
		return
	}
	if len(ips) == 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_targets", "no scannable targets after expansion", "check the IPs, CIDRs, and hostnames")
		return
	}
	if p := principalFrom(ctx); p != nil && len(p.AllowedCIDRs) > 0 {
		var prefixes []netip.Prefix
		for _, raw := range p.AllowedCIDRs {
			if pref, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				prefixes = append(prefixes, pref)
			}
		}
		for _, raw := range ips {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				continue
			}
			ok := false
			for _, pref := range prefixes {
				if pref.Contains(addr) {
					ok = true
					break
				}
			}
			if !ok {
				writeErr(w, r, http.StatusForbidden, "targets_outside_key_scope", "target "+raw+" is outside this key's allowed CIDRs", "use a key whose allowed_cidrs cover the scan targets")
				return
			}
		}
	}
	if req.Options == nil {
		req.Options = map[string]any{}
	}
	if strings.TrimSpace(req.EgressID) != "" {
		req.Options["egress_id"] = strings.TrimSpace(req.EgressID)
	}
	clampIntOption(req.Options, "rate_per_second", 200, 5000)
	clampIntOption(req.Options, "lease_ttl_seconds", 300, 3600)
	clampIntOption(req.Options, "max_attempts", 3, 10)
	clampIntOption(req.Options, "timeout_seconds", 5, 60)
	clampIntOption(req.Options, "chunk_size", 1, 4096)
	scan, err := s.store.CreateScanForOrg(ctx, orgID, req.Name, req.Targets, ips, ports, modules, req.Options, actorFrom(ctx))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(ctx, actorFrom(ctx), "scan.create", scan.ID, map[string]any{
		"targets": req.Targets, "hosts": len(ips), "ports": len(ports), "modules": modules, "allow_public": req.AllowPublic,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"data": scan})
}

func loadExclusions(ctx context.Context, st *store.Store) []netip.Prefix {
	raw, err := st.LoadExclusions(ctx)
	if err != nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, c := range raw {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func clampIntOption(opts map[string]any, key string, def, maxValue int) {
	v, ok := opts[key]
	if !ok {
		return
	}
	n := 0
	switch x := v.(type) {
	case float64:
		n = int(x)
	case int:
		n = x
	case string:
		n, _ = strconv.Atoi(x)
	}
	if n <= 0 {
		n = def
	}
	if n > maxValue {
		n = maxValue
	}
	opts[key] = n
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	scans, err := s.store.ListScansForOrg(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": scans})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	id, ok := scanID(w, r)
	if !ok {
		return
	}
	scan, err := s.store.GetScanForOrg(r.Context(), orgID, id)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": scan})
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	id, ok := scanID(w, r)
	if !ok {
		return
	}
	if err := s.store.CancelScanForOrg(r.Context(), orgID, id); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "scan.cancel", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": id, "status": "cancelled"}})
}

func (s *Server) handleLease(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID  string `json:"agent_id"`
		EgressID string `json:"egress_id"`
		Limit    int    `json:"limit"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.AgentID) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent_id is required", "use a stable unique agent name")
		return
	}
	if strings.TrimSpace(req.EgressID) == "" {
		req.EgressID = "direct"
	}
	tasks, err := s.store.LeaseTasks(r.Context(), req.AgentID, req.EgressID, req.Limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if tasks == nil {
		tasks = []model.Task{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"tasks": tasks}})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	taskID, ok := taskID(w, r)
	if !ok {
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.AgentID) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent_id is required", "")
		return
	}
	if err := s.store.HeartbeatTask(r.Context(), taskID, req.AgentID); err != nil {
		writeTaskErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"ok": true}})
}

func (s *Server) handleComplete(w http.ResponseWriter, r *http.Request) {
	taskID, ok := taskID(w, r)
	if !ok {
		return
	}
	var req struct {
		AgentID string       `json:"agent_id"`
		Hosts   []model.Host `json:"hosts"`
		Source  string       `json:"source"`
	}
	if err := decodeJSON(w, r, &req, 128<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.AgentID) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent_id is required", "")
		return
	}
	if len(req.Hosts) > 10000 {
		writeErr(w, r, http.StatusRequestEntityTooLarge, "too_many_hosts", "at most 10000 hosts per task result", "")
		return
	}
	scan, err := s.store.CompleteTask(r.Context(), taskID, req.AgentID, req.Hosts, req.Source)
	if err != nil {
		writeTaskErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"scan": scan}})
}

func (s *Server) handleFail(w http.ResponseWriter, r *http.Request) {
	taskID, ok := taskID(w, r)
	if !ok {
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Error   string `json:"error"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.AgentID) == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "agent_id is required", "")
		return
	}
	scan, err := s.store.FailTask(r.Context(), taskID, req.AgentID, req.Error)
	if err != nil {
		writeTaskErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"scan": scan}})
}

func scanID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_id", "invalid scan id", "use the UUID returned when the scan was created")
		return "", false
	}
	return id, true
}

func taskID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_id", "invalid task id", "use the UUID returned by the lease endpoint")
		return "", false
	}
	return id, true
}

func writeTaskErr(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "another agent"):
		writeErr(w, r, http.StatusForbidden, "forbidden", msg, "lease the task with this agent id first")
	case strings.Contains(msg, "not leased"):
		writeErr(w, r, http.StatusConflict, "conflict", msg, "the lease may have expired; lease new work")
	case strings.Contains(msg, "agent id required"):
		writeErr(w, r, http.StatusBadRequest, "invalid_request", msg, "")
	default:
		writeStoreErr(w, r, logger, err)
	}
}

func (s *Server) handleAgentStats(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	stats, err := s.store.AgentStats(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": stats})
}

// handleAgentTasks exposes recent task activity, including checkup port work
// claimed by agents. The agents operations page uses it to show provenance
// without reading the operator scan API.
func (s *Server) handleAgentTasks(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	tasks, err := s.store.ListAgentTasks(r.Context(), kind, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": tasks})
}
