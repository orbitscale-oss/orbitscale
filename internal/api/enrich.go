package api

import (
	"cmp"
	"net/http"
	"net/netip"
	"slices"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func compareCVEs(a, b model.ServiceCVE) int {
	if a.KEV != b.KEV {
		if a.KEV {
			return -1
		}
		return 1
	}
	return cmp.Compare(b.CVSS, a.CVSS)
}

// handleEnrich returns the compact host shape intended for FailFast and other
// decision systems: identity, exposure, and top CVEs without full banners.
func (s *Server) handleEnrich(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	ip := r.URL.Query().Get("ip")
	if _, err := netip.ParseAddr(ip); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_ip", "invalid or missing ip", "use /v1/enrich?ip=192.0.2.10")
		return
	}
	h, err := s.store.GetHostForOrg(r.Context(), orgID, ip)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	type portInfo struct {
		Port     int                `json:"port"`
		Protocol string             `json:"protocol,omitempty"`
		Product  string             `json:"product,omitempty"`
		Version  string             `json:"version,omitempty"`
		CVECount int                `json:"cve_count,omitempty"`
		CVEs     []model.ServiceCVE `json:"cves,omitempty"`
	}
	ports := make([]portInfo, 0, len(h.Services))
	all := map[string]model.ServiceCVE{}
	for _, svc := range h.Services {
		p := portInfo{Port: svc.Port, Protocol: svc.Protocol, Product: svc.Product, Version: svc.Version, CVECount: svc.CVECount}
		cves := append([]model.ServiceCVE(nil), svc.CVEs...)
		slices.SortFunc(cves, compareCVEs)
		if len(cves) > 3 {
			cves = cves[:3]
		}
		p.CVEs = cves
		ports = append(ports, p)
		for _, sc := range svc.CVEs {
			if old, ok := all[sc.ID]; !ok || sc.CVSS > old.CVSS {
				all[sc.ID] = sc
			}
		}
	}
	top := make([]model.ServiceCVE, 0, len(all))
	for _, sc := range all {
		top = append(top, sc)
	}
	slices.SortFunc(top, compareCVEs)
	if len(top) > 10 {
		top = top[:10]
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"ip": h.IP, "hostnames": h.Hostnames, "country": h.Country, "asn": h.ASN,
		"as_name": h.ASName, "org": h.Org, "os": h.OS, "tags": h.Tags,
		"first_seen": h.FirstSeen, "last_seen": h.LastSeen,
		"cve_count": h.CVECount, "cve_max_cvss": h.CVEMaxCVSS, "cve_has_kev": h.CVEHasKEV,
		"top_cves": top, "ports": ports,
	}})
}
