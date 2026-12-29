package api

import (
	"net/http"
	"strconv"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleListVulnAlerts(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	alerts, err := s.store.ListVulnAlerts(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	unread := 0
	for _, a := range alerts {
		if a.ReadAt == nil {
			unread++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": alerts,
		"meta": map[string]any{"unread": unread, "returned": len(alerts)},
	})
}

func (s *Server) handleReadVulnAlert(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.store.MarkVulnAlertRead(r.Context(), orgID, id); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]string{"id": id, "status": "read"}})
}

func (s *Server) handleResyncVulnAlerts(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	ids, err := s.store.MatchedCVEIDsForOrg(r.Context(), orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	alerts, err := s.store.SyncVulnAlertsForCVEs(r.Context(), ids, "cve_published", "backfill")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	kev, err := s.store.SyncKEVVulnAlertsForOrg(r.Context(), orgID)
	if err == nil {
		alerts = append(alerts, kev...)
	}
	_ = s.store.MarkVulnAlertsNotified(r.Context(), alertIDs(alerts))
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"cves": len(ids), "alerts": len(alerts)}})
}

func alertIDs(alerts []store.VulnAlert) []string {
	out := make([]string, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, a.ID)
	}
	return out
}
