package api

import (
	"fmt"
	"net/http"

	"github.com/orbitscale-oss/orbitscale/internal/buildinfo"
)

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	m, err := s.store.Metrics(r.Context())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err != nil {
		// Expose process metrics even when Postgres is unavailable so a
		// scrape still shows that the API is alive.
		fmt.Fprintf(w, "# HELP orbitscale_store_metrics_up Whether persisted metrics were collected\n# TYPE orbitscale_store_metrics_up gauge\norbitscale_store_metrics_up 0\n")
		s.log.Warn("metrics snapshot failed", "error", err)
		s.stats.writePrometheus(w)
		fmt.Fprintf(w, "# HELP orbitscale_build_info Build information\n# TYPE orbitscale_build_info gauge\norbitscale_build_info{version=%q} 1\n", buildinfo.Version)
		return
	}
	fmt.Fprintf(w, "# HELP orbitscale_store_metrics_up Whether persisted metrics were collected\n# TYPE orbitscale_store_metrics_up gauge\norbitscale_store_metrics_up 1\n")
	metric := func(name, help string, value int64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, value)
	}
	metric("orbitscale_hosts_total", "Consolidated hosts", m.Hosts)
	metric("orbitscale_services_total", "Open services", m.Services)
	metric("orbitscale_cves_total", "CVE catalog size", m.CVEs)
	metric("orbitscale_kev_cves_total", "CISA KEV CVEs", m.KEVCVEs)
	metric("orbitscale_service_cves_total", "Service-CVE matches", m.ServiceCVEs)
	metric("orbitscale_vulnerable_services_total", "Open services with at least one CVE", m.VulnerableServices)
	metric("orbitscale_kev_services_total", "Open services with at least one KEV CVE", m.KEVServices)
	if m.CVEPublishedMin != nil {
		metric("orbitscale_cves_published_min_timestamp", "Oldest loaded CVE publication time (unix)", m.CVEPublishedMin.Unix())
	}
	if m.CVEPublishedMax != nil {
		metric("orbitscale_cves_published_max_timestamp", "Newest loaded CVE publication time (unix)", m.CVEPublishedMax.Unix())
	}
	for _, y := range m.CVEYears {
		fmt.Fprintf(w, "# HELP orbitscale_cves_by_year CVE catalog size by published year\n# TYPE orbitscale_cves_by_year gauge\norbitscale_cves_by_year{year=%q} %d\n", fmt.Sprint(y.Year), y.Count)
	}
	for _, st := range m.CVESyncStates {
		success := int64(0)
		if st.LastSuccessAt != nil {
			success = st.LastSuccessAt.Unix()
		}
		next := int64(0)
		if st.NextAttemptAt != nil {
			next = st.NextAttemptAt.Unix()
		}
		fmt.Fprintf(w, "# HELP orbitscale_cve_sync_last_success_timestamp Unix time of the last successful feed sync\n# TYPE orbitscale_cve_sync_last_success_timestamp gauge\norbitscale_cve_sync_last_success_timestamp{source=%q} %d\n", st.Source, success)
		fmt.Fprintf(w, "# HELP orbitscale_cve_sync_next_attempt_timestamp Unix time of the next scheduled feed retry\n# TYPE orbitscale_cve_sync_next_attempt_timestamp gauge\norbitscale_cve_sync_next_attempt_timestamp{source=%q} %d\n", st.Source, next)
		fmt.Fprintf(w, "# HELP orbitscale_cve_sync_consecutive_failures Consecutive feed sync failures\n# TYPE orbitscale_cve_sync_consecutive_failures gauge\norbitscale_cve_sync_consecutive_failures{source=%q} %d\n", st.Source, st.ConsecutiveFailures)
	}
	metric("orbitscale_scans_total", "Scans", m.ScansTotal)
	metric("orbitscale_scans_running", "Running scans", m.ScansRunning)
	metric("orbitscale_scan_tasks_pending", "Pending scan tasks", m.TasksPending)
	metric("orbitscale_scan_tasks_leased", "Leased scan tasks", m.TasksLeased)
	metric("orbitscale_scan_tasks_done", "Completed scan tasks", m.TasksDone)
	metric("orbitscale_scan_tasks_failed", "Failed scan tasks", m.TasksFailed)
	metric("orbitscale_agents_total", "Registered agents", m.AgentsTotal)
	metric("orbitscale_agents_active", "Agents seen in the last two minutes", m.AgentsActive)
	metric("orbitscale_webhooks_active", "Active webhooks", m.WebhooksActive)
	metric("orbitscale_webhook_failures", "Cumulative webhook failures", m.WebhookFailures)
	metric("orbitscale_events_total", "Event feed rows", m.Events)

	// Exposure control plane.
	metric("orbitscale_checkups_total", "Checkups", m.Checkups)
	metric("orbitscale_checkups_running", "Running checkups", m.CheckupsRunning)
	metric("orbitscale_checkups_completed", "Completed checkups", m.CheckupsCompleted)
	metric("orbitscale_checkups_failed", "Failed checkups", m.CheckupsFailed)
	metric("orbitscale_checkup_assets_total", "Observed checkup assets", m.CheckupAssets)
	metric("orbitscale_checkup_findings_total", "Checkup findings", m.CheckupFindings)
	metric("orbitscale_checkup_findings_open", "Open or acknowledged findings", m.FindingsOpen)
	metric("orbitscale_checkup_findings_critical", "Open or acknowledged critical findings", m.FindingsCritical)

	// Reachability graph, policies, and validations.
	metric("orbitscale_graph_nodes_total", "Graph nodes", m.GraphNodes)
	metric("orbitscale_graph_edges_total", "Graph edges", m.GraphEdges)
	metric("orbitscale_graph_builds_total", "Distinct graph build runs", m.GraphBuilds)
	metric("orbitscale_policies_total", "Policies", m.Policies)
	metric("orbitscale_policy_results_total", "Policy evaluation results", m.PolicyResults)
	metric("orbitscale_policy_results_blocked_total", "Matched block policy results", m.PolicyResultsBlock)
	metric("orbitscale_gate_runs_total", "Release gate runs", m.GateRuns)
	metric("orbitscale_gate_runs_blocked_total", "Release gate runs that blocked", m.GateRunsBlocked)
	metric("orbitscale_validations_total", "Validation runs", m.Validations)
	metric("orbitscale_validations_running", "Running validation runs", m.ValidationsRunning)
	metric("orbitscale_validations_pending_approval", "Validations awaiting approval", m.ValidationsPending)
	metric("orbitscale_validations_failed", "Failed validation runs", m.ValidationsFailed)

	// Plan and usage signals.
	metric("orbitscale_orgs_paid_total", "Organizations on a non-free plan", m.OrgsPaid)
	metric("orbitscale_usage_events_30d", "Usage events in the last 30 days", m.UsageEvents30d)
	metric("orbitscale_usage_assets_30d", "Assets counted in usage events over 30 days", m.UsageAssets30d)
	metric("orbitscale_usage_findings_30d", "Findings counted in usage events over 30 days", m.UsageFindings30d)

	s.stats.writePrometheus(w)
	fmt.Fprintf(w, "# HELP orbitscale_build_info Build information\n# TYPE orbitscale_build_info gauge\norbitscale_build_info{version=%q} 1\n", buildinfo.Version)
}
