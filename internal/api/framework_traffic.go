package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/frameworktraffic"
)

func (s *Server) frameworkTrafficDir() string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.cfg.FrameworkTrafficDir)
}

func (s *Server) handleListFrameworkTraffic(w http.ResponseWriter, r *http.Request) {
	dir := s.frameworkTrafficDir()
	if dir == "" {
		writeJSON(w, http.StatusOK, map[string]any{"data": []frameworktraffic.FileInfo{}, "total": 0})
		return
	}
	files, err := frameworktraffic.ListFiles(dir, frameworktraffic.Filter{
		Framework: r.URL.Query().Get("framework"),
		Date:      r.URL.Query().Get("date"),
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "traffic_unavailable", "framework traffic files are unavailable", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": files, "total": len(files)})
}

func (s *Server) handleDownloadFrameworkTraffic(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	dir := s.frameworkTrafficDir()
	if _, err := frameworktraffic.ResolveFile(dir, name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, r, http.StatusNotFound, "traffic_not_found", "framework traffic file not found", "")
			return
		}
		writeErr(w, r, http.StatusInternalServerError, "traffic_unavailable", "framework traffic file is unavailable", "")
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "traffic_unavailable", "framework traffic file is unavailable", "")
		return
	}
	defer root.Close()
	file, err := root.Open(name)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "traffic_unavailable", "framework traffic file is unavailable", "")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "traffic_unavailable", "framework traffic file is unavailable", "")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, info.ModTime(), file)
}
