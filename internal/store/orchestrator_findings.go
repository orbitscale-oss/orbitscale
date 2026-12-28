package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrchestratorObservationInput is one normalized source claim.
type OrchestratorObservationInput struct {
	ScopeID         string
	SourceKey       string
	SourceKind      string
	Framework       string
	TaskID          string
	TaskName        string
	TraceID         string
	SourceFindingID string
	Title           string
	Summary         string
	Severity        string
	CVSS            float64
	CVEID           string
	CWE             string
	VulnClass       string
	Asset           string
	Target          string
	URL             string
	Route           string
	Parameter       string
	Repository      string
	CommitRef       string
	FilePath        string
	Symbol          string
	PackageName     string
	PackageVersion  string
	Status          string
	ValidationState string
	Confidence      int
	Evidence        map[string]any
	RawRef          map[string]any
	Raw             map[string]any
	Fingerprint     string
	Aliases         []string
}

// OrchestratorObservation is a persisted normalized source claim.
type OrchestratorObservation struct {
	ID              string         `json:"id"`
	OrgID           string         `json:"org_id,omitempty"`
	RunID           string         `json:"run_id,omitempty"`
	ScopeID         string         `json:"scope_id,omitempty"`
	SourceKey       string         `json:"source_key"`
	SourceKind      string         `json:"source_kind,omitempty"`
	Framework       string         `json:"framework"`
	TaskID          string         `json:"task_id,omitempty"`
	TaskName        string         `json:"task_name,omitempty"`
	TraceID         string         `json:"trace_id,omitempty"`
	SourceFindingID string         `json:"source_finding_id,omitempty"`
	Title           string         `json:"title"`
	Summary         string         `json:"summary,omitempty"`
	Severity        string         `json:"severity"`
	CVSS            float64        `json:"cvss,omitempty"`
	CVEID           string         `json:"cve_id,omitempty"`
	CWE             string         `json:"cwe,omitempty"`
	VulnClass       string         `json:"vuln_class,omitempty"`
	Asset           string         `json:"asset,omitempty"`
	Target          string         `json:"target,omitempty"`
	URL             string         `json:"url,omitempty"`
	Route           string         `json:"route,omitempty"`
	Parameter       string         `json:"parameter,omitempty"`
	Repository      string         `json:"repository,omitempty"`
	CommitRef       string         `json:"commit_ref,omitempty"`
	FilePath        string         `json:"file_path,omitempty"`
	Symbol          string         `json:"symbol,omitempty"`
	PackageName     string         `json:"package_name,omitempty"`
	PackageVersion  string         `json:"package_version,omitempty"`
	Status          string         `json:"status,omitempty"`
	ValidationState string         `json:"validation_state"`
	Confidence      int            `json:"confidence"`
	Evidence        map[string]any `json:"evidence,omitempty"`
	RawRef          map[string]any `json:"raw_ref,omitempty"`
	Raw             map[string]any `json:"raw,omitempty"`
	Fingerprint     string         `json:"fingerprint"`
	Aliases         []string       `json:"aliases,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
}

// OrchestratorFindingSource is one provenance entry attached to a canonical finding.
type OrchestratorFindingSource struct {
	ObservationID   string `json:"observation_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	Framework       string `json:"framework"`
	SourceKind      string `json:"source_kind,omitempty"`
	TaskID          string `json:"task_id,omitempty"`
	SourceFindingID string `json:"source_finding_id,omitempty"`
	TraceID         string `json:"trace_id,omitempty"`
	Relation        string `json:"relation,omitempty"`
	ValidationState string `json:"validation_state,omitempty"`
	Title           string `json:"title,omitempty"`
	Severity        string `json:"severity,omitempty"`
}

// OrchestratorFinding is a deduplicated canonical finding across frameworks.
type OrchestratorFinding struct {
	ID                string                      `json:"id"`
	OrgID             string                      `json:"org_id,omitempty"`
	ScopeID           string                      `json:"scope_id,omitempty"`
	ExposureFindingID string                      `json:"exposure_finding_id,omitempty"`
	Fingerprint       string                      `json:"fingerprint"`
	Title             string                      `json:"title"`
	Summary           string                      `json:"summary,omitempty"`
	Severity          string                      `json:"severity"`
	CVSS              float64                     `json:"cvss"`
	CVEID             string                      `json:"cve_id,omitempty"`
	CWE               string                      `json:"cwe,omitempty"`
	VulnClass         string                      `json:"vuln_class,omitempty"`
	Asset             string                      `json:"asset,omitempty"`
	Target            string                      `json:"target,omitempty"`
	URL               string                      `json:"url,omitempty"`
	Route             string                      `json:"route,omitempty"`
	Parameter         string                      `json:"parameter,omitempty"`
	Repository        string                      `json:"repository,omitempty"`
	CommitRef         string                      `json:"commit_ref,omitempty"`
	FilePath          string                      `json:"file_path,omitempty"`
	Symbol            string                      `json:"symbol,omitempty"`
	PackageName       string                      `json:"package_name,omitempty"`
	PackageVersion    string                      `json:"package_version,omitempty"`
	Status            string                      `json:"status"`
	ValidationState   string                      `json:"validation_state"`
	Confidence        int                         `json:"confidence"`
	Evidence          map[string]any              `json:"evidence,omitempty"`
	RawRefs           []map[string]any            `json:"raw_refs,omitempty"`
	Sources           []OrchestratorFindingSource `json:"sources"`
	SourceCount       int                         `json:"source_count"`
	FirstSeen         time.Time                   `json:"first_seen"`
	LastSeen          time.Time                   `json:"last_seen"`
	CreatedAt         time.Time                   `json:"created_at"`
	UpdatedAt         time.Time                   `json:"updated_at"`
}

// OrchestratorFindingFilter narrows canonical finding queries.
type OrchestratorFindingFilter struct {
	OrgID           string
	RunID           string
	ScopeID         string
	Severity        string
	ValidationState string
	Status          string
	Framework       string
	Query           string
	Limit           int
	Offset          int
}

func observationColumns(prefix string) string {
	cols := []string{
		"id::text", "org_id::text", "run_id::text", "coalesce(scope_id::text,'')",
		"source_key", "source_kind", "framework", "task_id", "task_name",
		"coalesce(trace_id::text,'')", "source_finding_id", "title", "summary",
		"severity", "cvss", "cve_id", "cwe", "vuln_class", "asset", "target", "url",
		"route", "parameter", "repository", "commit_ref", "file_path", "symbol",
		"package_name", "package_version", "status", "validation_state", "confidence",
		"evidence", "raw_ref", "raw", "fingerprint", "aliases", "created_at",
	}
	if prefix != "" {
		cols[0] = prefix + "id::text"
		cols[1] = prefix + "org_id::text"
		cols[2] = prefix + "run_id::text"
		cols[3] = "coalesce(" + prefix + "scope_id::text,'')"
		cols[9] = "coalesce(" + prefix + "trace_id::text,'')"
		for i, c := range cols {
			if i == 0 || i == 1 || i == 2 || i == 3 || i == 9 {
				continue
			}
			cols[i] = prefix + c
		}
	}
	return strings.Join(cols, ", ")
}

func scanOrchestratorObservation(row rowScanner) (*OrchestratorObservation, error) {
	var o OrchestratorObservation
	var evidence, rawRef, raw, aliases []byte
	if err := row.Scan(
		&o.ID, &o.OrgID, &o.RunID, &o.ScopeID, &o.SourceKey, &o.SourceKind,
		&o.Framework, &o.TaskID, &o.TaskName, &o.TraceID, &o.SourceFindingID,
		&o.Title, &o.Summary, &o.Severity, &o.CVSS, &o.CVEID, &o.CWE, &o.VulnClass,
		&o.Asset, &o.Target, &o.URL, &o.Route, &o.Parameter, &o.Repository,
		&o.CommitRef, &o.FilePath, &o.Symbol, &o.PackageName, &o.PackageVersion,
		&o.Status, &o.ValidationState, &o.Confidence, &evidence, &rawRef, &raw,
		&o.Fingerprint, &aliases, &o.CreatedAt,
	); err != nil {
		return nil, err
	}
	o.Evidence = decodeJSONMap(evidence)
	o.RawRef = decodeJSONMap(rawRef)
	o.Raw = decodeJSONMap(raw)
	o.Aliases = decodeJSONStrings(aliases)
	return &o, nil
}

// SaveOrchestratorObservation inserts or updates one normalized observation.
func (s *Store) SaveOrchestratorObservation(ctx context.Context, orgID, runID string, in OrchestratorObservationInput) (*OrchestratorObservation, error) {
	if strings.TrimSpace(in.SourceKey) == "" {
		return nil, errors.New("source_key is required")
	}
	if strings.TrimSpace(in.Framework) == "" {
		return nil, errors.New("framework is required")
	}
	if in.SourceKind == "" {
		in.SourceKind = "framework"
	}
	if in.ValidationState == "" {
		in.ValidationState = "candidate"
	}
	if in.Evidence == nil {
		in.Evidence = map[string]any{}
	}
	if in.RawRef == nil {
		in.RawRef = map[string]any{}
	}
	if in.Raw == nil {
		in.Raw = map[string]any{}
	}
	if in.Aliases == nil {
		in.Aliases = []string{}
	}
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_observations (
			org_id, run_id, scope_id, source_key, source_kind, framework, task_id, task_name,
			trace_id, source_finding_id, title, summary, severity, cvss, cve_id, cwe, vuln_class,
			asset, target, url, route, parameter, repository, commit_ref, file_path, symbol,
			package_name, package_version, status, validation_state, confidence, evidence,
			raw_ref, raw, fingerprint, aliases
		) VALUES (
			$1::uuid, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8,
			NULLIF($9,'')::uuid, $10, $11, $12, $13, $14, $15, $16, $17,
			$18, $19, $20, $21, $22, $23, $24, $25, $26,
			$27, $28, $29, $30, $31, $32::jsonb,
			$33::jsonb, $34::jsonb, $35, $36::jsonb
		)
		ON CONFLICT (run_id, source_key) DO UPDATE SET
			scope_id=EXCLUDED.scope_id, framework=EXCLUDED.framework, task_id=EXCLUDED.task_id,
			task_name=EXCLUDED.task_name, trace_id=EXCLUDED.trace_id,
			source_finding_id=EXCLUDED.source_finding_id, title=EXCLUDED.title, summary=EXCLUDED.summary,
			severity=EXCLUDED.severity, cvss=EXCLUDED.cvss, cve_id=EXCLUDED.cve_id, cwe=EXCLUDED.cwe,
			vuln_class=EXCLUDED.vuln_class, asset=EXCLUDED.asset, target=EXCLUDED.target, url=EXCLUDED.url,
			route=EXCLUDED.route, parameter=EXCLUDED.parameter, repository=EXCLUDED.repository,
			commit_ref=EXCLUDED.commit_ref, file_path=EXCLUDED.file_path, symbol=EXCLUDED.symbol,
			package_name=EXCLUDED.package_name, package_version=EXCLUDED.package_version,
			status=EXCLUDED.status, validation_state=EXCLUDED.validation_state,
			confidence=EXCLUDED.confidence, evidence=EXCLUDED.evidence, raw_ref=EXCLUDED.raw_ref,
			raw=EXCLUDED.raw, fingerprint=EXCLUDED.fingerprint, aliases=EXCLUDED.aliases
		RETURNING `+observationColumns(""),
		orgID, runID, strings.TrimSpace(in.ScopeID), in.SourceKey, in.SourceKind,
		strings.ToLower(strings.TrimSpace(in.Framework)), in.TaskID, in.TaskName,
		strings.TrimSpace(in.TraceID), in.SourceFindingID, in.Title, in.Summary,
		NormalizeOrchestratorSeverity(in.Severity), in.CVSS, strings.ToUpper(strings.TrimSpace(in.CVEID)),
		strings.ToUpper(strings.TrimSpace(in.CWE)), strings.TrimSpace(in.VulnClass),
		strings.TrimSpace(in.Asset), strings.TrimSpace(in.Target), strings.TrimSpace(in.URL),
		strings.TrimSpace(in.Route), strings.TrimSpace(in.Parameter), strings.TrimSpace(in.Repository),
		strings.TrimSpace(in.CommitRef), strings.TrimSpace(in.FilePath), strings.TrimSpace(in.Symbol),
		strings.TrimSpace(in.PackageName), strings.TrimSpace(in.PackageVersion), strings.TrimSpace(in.Status),
		strings.ToLower(strings.TrimSpace(in.ValidationState)), clampOrchestratorInt(in.Confidence, 0, 100),
		marshalJSON(in.Evidence, "{}"), marshalJSON(in.RawRef, "{}"), marshalJSON(in.Raw, "{}"),
		strings.TrimSpace(in.Fingerprint), marshalJSON(in.Aliases, "[]"))
	return scanOrchestratorObservation(row)
}

// NormalizeOrchestratorSeverity maps source severities to the shared contract.
func NormalizeOrchestratorSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "crit":
		return "critical"
	case "high", "severe":
		return "high"
	case "medium", "moderate", "med":
		return "medium"
	case "low", "minor":
		return "low"
	default:
		return "info"
	}
}

func orchestratorSeverityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func orchestratorValidationRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false_positive":
		return 4
	case "confirmed":
		return 3
	case "needs_review":
		return 2
	case "candidate":
		return 1
	case "unconfirmed":
		return 0
	default:
		return 0
	}
}

func mergeOrchestratorValidationState(existing, incoming string) string {
	if orchestratorValidationRank(incoming) > orchestratorValidationRank(existing) {
		return strings.ToLower(strings.TrimSpace(incoming))
	}
	return existing
}

const orchestratorFindingColumnSQL = `
	id::text, org_id::text, coalesce(scope_id::text,''), coalesce(exposure_finding_id::text,''),
	fingerprint, title, summary, severity, cvss, cve_id, cwe, vuln_class, asset, target, url,
	route, parameter, repository, commit_ref, file_path, symbol, package_name, package_version,
	status, validation_state, confidence, evidence, raw_refs, sources, first_seen, last_seen,
	created_at, updated_at`

func scanOrchestratorFinding(row rowScanner) (*OrchestratorFinding, error) {
	var f OrchestratorFinding
	var evidence, rawRefs, sources []byte
	if err := row.Scan(
		&f.ID, &f.OrgID, &f.ScopeID, &f.ExposureFindingID, &f.Fingerprint, &f.Title,
		&f.Summary, &f.Severity, &f.CVSS, &f.CVEID, &f.CWE, &f.VulnClass, &f.Asset,
		&f.Target, &f.URL, &f.Route, &f.Parameter, &f.Repository, &f.CommitRef,
		&f.FilePath, &f.Symbol, &f.PackageName, &f.PackageVersion, &f.Status,
		&f.ValidationState, &f.Confidence, &evidence, &rawRefs, &sources,
		&f.FirstSeen, &f.LastSeen, &f.CreatedAt, &f.UpdatedAt,
	); err != nil {
		return nil, err
	}
	f.Evidence = decodeJSONMap(evidence)
	f.RawRefs = decodeJSONSlice[map[string]any](rawRefs)
	f.Sources = decodeJSONSlice[OrchestratorFindingSource](sources)
	if f.Sources == nil {
		f.Sources = []OrchestratorFindingSource{}
	}
	f.SourceCount = len(f.Sources)
	if f.SourceCount == 0 && len(f.RawRefs) > 0 {
		f.SourceCount = len(f.RawRefs)
	}
	return &f, nil
}

func orchestratorFindingSource(obs *OrchestratorObservation, relation string) OrchestratorFindingSource {
	return OrchestratorFindingSource{
		ObservationID: obs.ID, RunID: obs.RunID, Framework: obs.Framework,
		SourceKind: obs.SourceKind, TaskID: obs.TaskID,
		SourceFindingID: obs.SourceFindingID, TraceID: obs.TraceID,
		Relation: relation, ValidationState: obs.ValidationState,
		Title: obs.Title, Severity: obs.Severity,
	}
}

func findingSourceStableKey(source OrchestratorFindingSource) string {
	if strings.TrimSpace(source.SourceFindingID) != "" {
		return strings.ToLower(strings.TrimSpace(source.Framework)) + "|" + strings.TrimSpace(source.TaskID) + "|" + strings.TrimSpace(source.SourceFindingID)
	}
	return strings.TrimSpace(source.ObservationID)
}

func upsertFindingSource(sources []OrchestratorFindingSource, incoming OrchestratorFindingSource) ([]OrchestratorFindingSource, bool) {
	key := findingSourceStableKey(incoming)
	for i := range sources {
		if sources[i].ObservationID == incoming.ObservationID || (key != "" && findingSourceStableKey(sources[i]) == key) {
			// Keep the latest observation pointer/state while preserving provenance shape.
			if sources[i].ValidationState == "" || orchestratorValidationRank(incoming.ValidationState) >= orchestratorValidationRank(sources[i].ValidationState) {
				sources[i].ValidationState = incoming.ValidationState
			}
			if sources[i].Relation == "" || incoming.Relation == "primary" {
				sources[i].Relation = incoming.Relation
			}
			if sources[i].Title == "" {
				sources[i].Title = incoming.Title
			}
			return sources, false
		}
	}
	return append(sources, incoming), true
}

func appendRawRef(refs []map[string]any, obs *OrchestratorObservation) []map[string]any {
	for _, ref := range refs {
		if key, _ := ref["source_key"].(string); key != "" && key == obs.SourceKey {
			return refs
		}
	}
	entry := map[string]any{
		"source_key": obs.SourceKey, "framework": obs.Framework, "task_id": obs.TaskID,
		"source_finding_id": obs.SourceFindingID, "trace_id": obs.TraceID,
		"raw_ref": obs.RawRef, "evidence": map[string]any{
			"trace_id": obs.TraceID, "source_key": obs.SourceKey,
		},
	}
	if len(refs) >= 100 {
		return refs
	}
	return append(refs, entry)
}

func mergeString(dst *string, value string) {
	if strings.TrimSpace(*dst) == "" {
		*dst = strings.TrimSpace(value)
	}
}

func mergeOrchestratorFinding(existing *OrchestratorFinding, obs *OrchestratorObservation, source OrchestratorFindingSource) {
	mergeString(&existing.ScopeID, obs.ScopeID)
	if strings.TrimSpace(existing.Title) == "" || strings.EqualFold(existing.Title, "untitled finding") {
		if strings.TrimSpace(obs.Title) != "" {
			existing.Title = strings.TrimSpace(obs.Title)
		}
	}
	if len(obs.Summary) > len(existing.Summary) {
		existing.Summary = obs.Summary
	}
	if orchestratorSeverityRank(obs.Severity) > orchestratorSeverityRank(existing.Severity) {
		existing.Severity = NormalizeOrchestratorSeverity(obs.Severity)
	}
	if obs.CVSS > existing.CVSS {
		existing.CVSS = obs.CVSS
	}
	mergeString(&existing.CVEID, obs.CVEID)
	mergeString(&existing.CWE, obs.CWE)
	mergeString(&existing.VulnClass, obs.VulnClass)
	mergeString(&existing.Asset, obs.Asset)
	mergeString(&existing.Target, obs.Target)
	mergeString(&existing.URL, obs.URL)
	mergeString(&existing.Route, obs.Route)
	mergeString(&existing.Parameter, obs.Parameter)
	mergeString(&existing.Repository, obs.Repository)
	mergeString(&existing.CommitRef, obs.CommitRef)
	mergeString(&existing.FilePath, obs.FilePath)
	mergeString(&existing.Symbol, obs.Symbol)
	mergeString(&existing.PackageName, obs.PackageName)
	mergeString(&existing.PackageVersion, obs.PackageVersion)
	if strings.TrimSpace(existing.Status) == "" {
		existing.Status = strings.TrimSpace(obs.Status)
	}
	if existing.Status == "" {
		existing.Status = "open"
	}
	existing.ValidationState = mergeOrchestratorValidationState(existing.ValidationState, obs.ValidationState)
	if obs.Confidence > existing.Confidence {
		existing.Confidence = obs.Confidence
	}
	if existing.Evidence == nil {
		existing.Evidence = map[string]any{}
	}
	// Preserve compact source samples while avoiding unbounded evidence growth.
	for key, value := range obs.Evidence {
		if _, exists := existing.Evidence[key]; !exists {
			existing.Evidence[key] = value
		}
	}
	existing.RawRefs = appendRawRef(existing.RawRefs, obs)
	existing.Sources, _ = upsertFindingSource(existing.Sources, source)
	if obs.CreatedAt.Before(existing.FirstSeen) || existing.FirstSeen.IsZero() {
		existing.FirstSeen = obs.CreatedAt
	}
	if obs.CreatedAt.After(existing.LastSeen) || existing.LastSeen.IsZero() {
		existing.LastSeen = obs.CreatedAt
	}
	existing.SourceCount = len(existing.Sources)
}

func findingFromObservation(obs *OrchestratorObservation, source OrchestratorFindingSource) *OrchestratorFinding {
	now := obs.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return &OrchestratorFinding{
		OrgID: obs.OrgID, ScopeID: obs.ScopeID, Fingerprint: obs.Fingerprint,
		Title: strings.TrimSpace(obs.Title), Summary: obs.Summary,
		Severity: NormalizeOrchestratorSeverity(obs.Severity), CVSS: obs.CVSS,
		CVEID: strings.ToUpper(strings.TrimSpace(obs.CVEID)), CWE: strings.ToUpper(strings.TrimSpace(obs.CWE)),
		VulnClass: obs.VulnClass, Asset: obs.Asset, Target: obs.Target, URL: obs.URL,
		Route: obs.Route, Parameter: obs.Parameter, Repository: obs.Repository,
		CommitRef: obs.CommitRef, FilePath: obs.FilePath, Symbol: obs.Symbol,
		PackageName: obs.PackageName, PackageVersion: obs.PackageVersion,
		Status:          defaultOrchestratorFindingStatus(obs.Status),
		ValidationState: strings.ToLower(strings.TrimSpace(obs.ValidationState)),
		Confidence:      obs.Confidence, Evidence: map[string]any{}, RawRefs: []map[string]any{},
		Sources: []OrchestratorFindingSource{}, FirstSeen: now, LastSeen: now,
		CreatedAt: now, UpdatedAt: now,
	}
}

func defaultOrchestratorFindingStatus(status string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		return "open"
	}
	switch status {
	case "confirmed", "verified", "validated", "reported", "pending", "observed", "candidate", "new":
		return "open"
	case "false_positive", "resolved", "closed":
		return status
	}
	return status
}

func normalizeOrchestratorAliases(aliases []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		alias = strings.ToLower(strings.TrimSpace(alias))
		if alias == "" || seen[alias] {
			continue
		}
		seen[alias] = true
		out = append(out, alias)
	}
	return out
}

// UpsertOrchestratorFindingFromObservation merges one observation into a canonical finding.
func (s *Store) UpsertOrchestratorFindingFromObservation(ctx context.Context, orgID string, obs *OrchestratorObservation, aliases []string) (*OrchestratorFinding, bool, error) {
	if obs == nil {
		return nil, false, errors.New("observation is required")
	}
	aliases = normalizeOrchestratorAliases(append(aliases, "fp:"+obs.Fingerprint))
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, orgID+":orchestrator_finding"); err != nil {
		return nil, false, err
	}
	aliasBytes := marshalJSON(aliases, "[]")
	var existingID string
	err = tx.QueryRow(ctx, `
		SELECT finding_id::text FROM orchestrator_finding_aliases
		WHERE org_id=$1::uuid AND alias = ANY($2::text[])
		ORDER BY created_at ASC LIMIT 1`, orgID, aliases).Scan(&existingID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT id::text FROM orchestrator_findings WHERE org_id=$1::uuid AND fingerprint=$2`,
			orgID, obs.Fingerprint).Scan(&existingID)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	created := false
	var findingID, relation string
	if existingID == "" {
		now := time.Now().UTC()
		if !obs.CreatedAt.IsZero() {
			now = obs.CreatedAt.UTC()
		}
		finding := findingFromObservation(obs, OrchestratorFindingSource{Relation: "primary"})
		finding.OrgID = orgID
		if finding.ValidationState == "" {
			finding.ValidationState = "candidate"
		}
		finding.Sources = []OrchestratorFindingSource{orchestratorFindingSource(obs, "primary")}
		finding.RawRefs = appendRawRef(nil, obs)
		finding.Evidence = map[string]any{}
		for k, v := range obs.Evidence {
			finding.Evidence[k] = v
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO orchestrator_findings (
				org_id, scope_id, fingerprint, title, summary, severity, cvss, cve_id, cwe,
				vuln_class, asset, target, url, route, parameter, repository, commit_ref, file_path,
				symbol, package_name, package_version, status, validation_state, confidence, evidence,
				raw_refs, sources, first_seen, last_seen
			) VALUES (
				$1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
				$14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25::jsonb, $26::jsonb, $27::jsonb, $28, $29
			) RETURNING id::text`,
			orgID, finding.ScopeID, finding.Fingerprint, finding.Title, finding.Summary,
			finding.Severity, finding.CVSS, finding.CVEID, finding.CWE, finding.VulnClass,
			finding.Asset, finding.Target, finding.URL, finding.Route, finding.Parameter,
			finding.Repository, finding.CommitRef, finding.FilePath, finding.Symbol,
			finding.PackageName, finding.PackageVersion, finding.Status, finding.ValidationState,
			clampOrchestratorInt(finding.Confidence, 0, 100),
			marshalJSON(finding.Evidence, "{}"), marshalJSON(finding.RawRefs, "[]"),
			marshalJSON(finding.Sources, "[]"), now, now,
		).Scan(&findingID)
		if err != nil {
			return nil, false, err
		}
		created = true
		relation = "primary"
	} else {
		row := tx.QueryRow(ctx, `SELECT `+orchestratorFindingColumnSQL+` FROM orchestrator_findings
			WHERE org_id=$1::uuid AND id=$2::uuid FOR UPDATE`, orgID, existingID)
		existing, err := scanOrchestratorFinding(row)
		if err != nil {
			return nil, false, err
		}
		relation = "corroborates"
		for _, source := range existing.Sources {
			if strings.EqualFold(source.Framework, obs.Framework) {
				relation = "duplicate"
				break
			}
		}
		mergeOrchestratorFinding(existing, obs, orchestratorFindingSource(obs, relation))
		evidenceJSON := marshalJSON(existing.Evidence, "{}")
		rawRefsJSON := marshalJSON(existing.RawRefs, "[]")
		sourcesJSON := marshalJSON(existing.Sources, "[]")
		err = tx.QueryRow(ctx, `
			UPDATE orchestrator_findings SET
				scope_id=NULLIF($3,'')::uuid, title=$4, summary=$5, severity=$6, cvss=$7,
				cve_id=$8, cwe=$9, vuln_class=$10, asset=$11, target=$12, url=$13, route=$14,
				parameter=$15, repository=$16, commit_ref=$17, file_path=$18, symbol=$19,
				package_name=$20, package_version=$21, status=$22, validation_state=$23,
				confidence=$24, evidence=$25::jsonb, raw_refs=$26::jsonb, sources=$27::jsonb,
				first_seen=$28, last_seen=$29, updated_at=now()
			WHERE org_id=$1::uuid AND id=$2::uuid
			RETURNING id::text`,
			orgID, existing.ID, existing.ScopeID, existing.Title, existing.Summary,
			existing.Severity, existing.CVSS, existing.CVEID, existing.CWE, existing.VulnClass,
			existing.Asset, existing.Target, existing.URL, existing.Route, existing.Parameter,
			existing.Repository, existing.CommitRef, existing.FilePath, existing.Symbol,
			existing.PackageName, existing.PackageVersion, existing.Status, existing.ValidationState,
			clampOrchestratorInt(existing.Confidence, 0, 100), evidenceJSON, rawRefsJSON, sourcesJSON,
			existing.FirstSeen, existing.LastSeen,
		).Scan(&findingID)
		if err != nil {
			return nil, false, err
		}
	}
	for _, alias := range aliases {
		if _, err := tx.Exec(ctx, `
			INSERT INTO orchestrator_finding_aliases (org_id, alias, finding_id)
			VALUES ($1::uuid, $2, $3::uuid) ON CONFLICT (org_id, alias) DO NOTHING`,
			orgID, alias, findingID); err != nil {
			return nil, false, err
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO orchestrator_finding_sources
			(org_id, finding_id, observation_id, run_id, framework, task_id, source_finding_id, trace_id, relation)
		VALUES ($1::uuid,$2::uuid,$3::uuid,$4::uuid,$5,$6,$7,NULLIF($8,'')::uuid,$9)
		ON CONFLICT (finding_id, observation_id) DO NOTHING`,
		orgID, findingID, obs.ID, obs.RunID, obs.Framework, obs.TaskID,
		obs.SourceFindingID, strings.TrimSpace(obs.TraceID), relation); err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE orchestrator_observations SET aliases=$3::jsonb WHERE id=$1::uuid AND org_id=$2::uuid`,
		obs.ID, orgID, aliasBytes); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	reloaded, err := s.GetOrchestratorFinding(ctx, orgID, findingID)
	if err != nil {
		return nil, false, err
	}
	return reloaded, created, nil
}

func clampOrchestratorInt(value, lo, hi int) int {
	if value < lo {
		return lo
	}
	if value > hi {
		return hi
	}
	return value
}

// GetOrchestratorFinding loads one canonical finding.
func (s *Store) GetOrchestratorFinding(ctx context.Context, orgID, id string) (*OrchestratorFinding, error) {
	return scanOrchestratorFinding(s.Pool.QueryRow(ctx, `
		SELECT `+orchestratorFindingColumnSQL+` FROM orchestrator_findings
		WHERE org_id=$1::uuid AND id::text=$2`, orgID, id))
}

// ListOrchestratorFindings lists canonical findings with filters.
func (s *Store) ListOrchestratorFindings(ctx context.Context, f OrchestratorFindingFilter) ([]OrchestratorFinding, int64, error) {
	if f.OrgID == "" {
		return nil, 0, errors.New("org_id is required")
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	args := []any{f.OrgID}
	where := []string{"f.org_id=$1::uuid"}
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.RunID != "" {
		add(`EXISTS (SELECT 1 FROM orchestrator_finding_sources s WHERE s.finding_id=f.id AND s.org_id=f.org_id AND s.run_id=$%d::uuid)`, f.RunID)
	}
	if f.ScopeID != "" {
		add(`f.scope_id=$%d::uuid`, f.ScopeID)
	}
	if f.Severity != "" {
		add(`f.severity=$%d`, strings.ToLower(strings.TrimSpace(f.Severity)))
	}
	if f.ValidationState != "" {
		add(`f.validation_state=$%d`, strings.ToLower(strings.TrimSpace(f.ValidationState)))
	}
	if f.Status != "" {
		add(`f.status=$%d`, strings.ToLower(strings.TrimSpace(f.Status)))
	}
	if f.Framework != "" {
		add(`EXISTS (SELECT 1 FROM orchestrator_finding_sources s WHERE s.finding_id=f.id AND s.org_id=f.org_id AND lower(s.framework)=lower($%d))`, f.Framework)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, q)
		p := fmt.Sprintf("$%d", len(args))
		where = append(where, fmt.Sprintf(`(
			f.title ILIKE '%%' || %s || '%%' OR f.summary ILIKE '%%' || %s || '%%' OR
			f.asset ILIKE '%%' || %s || '%%' OR f.cve_id ILIKE '%%' || %s || '%%' OR
			f.cwe ILIKE '%%' || %s || '%%' OR f.file_path ILIKE '%%' || %s || '%%'
		)`, p, p, p, p, p, p))
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orchestrator_findings f`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.Pool.Query(ctx, `SELECT `+orchestratorFindingColumnSQL+` FROM orchestrator_findings f`+whereSQL+fmt.Sprintf(`
		ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
			WHEN 'low' THEN 3 ELSE 4 END, f.last_seen DESC, f.id
		LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrchestratorFinding, 0)
	for rows.Next() {
		finding, err := scanOrchestratorFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *finding)
	}
	return out, total, rows.Err()
}

// ListOrchestratorObservationsForFinding returns provenance observations.
func (s *Store) ListOrchestratorObservationsForFinding(ctx context.Context, orgID, findingID string) ([]OrchestratorObservation, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT `+observationColumns("o.")+`
		FROM orchestrator_observations o
		JOIN orchestrator_finding_sources s ON s.observation_id=o.id
		WHERE o.org_id=$1::uuid AND s.org_id=$1::uuid AND s.finding_id=$2::uuid
		ORDER BY s.created_at, o.id`, orgID, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrchestratorObservation, 0)
	for rows.Next() {
		obs, err := scanOrchestratorObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *obs)
	}
	return out, rows.Err()
}

// UpdateOrchestratorFindingValidation applies a monotonic validation state.
func (s *Store) UpdateOrchestratorFindingValidation(ctx context.Context, orgID, findingID, validationState string, confidence int) (*OrchestratorFinding, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	row := tx.QueryRow(ctx, `SELECT `+orchestratorFindingColumnSQL+` FROM orchestrator_findings
		WHERE org_id=$1::uuid AND id=$2::uuid FOR UPDATE`, orgID, findingID)
	existing, err := scanOrchestratorFinding(row)
	if err != nil {
		return nil, err
	}
	target := strings.ToLower(strings.TrimSpace(validationState))
	if confidence > existing.Confidence {
		existing.Confidence = clampOrchestratorInt(confidence, 0, 100)
	}
	// The latest live validation is authoritative: it can promote or demote
	// the stored verdict when the target or evidence changes.
	existing.ValidationState = target
	if target == "false_positive" {
		existing.Status = "false_positive"
	} else if existing.Status == "false_positive" {
		existing.Status = "open"
	}
	row = tx.QueryRow(ctx, `
		UPDATE orchestrator_findings SET validation_state=$3, confidence=$4, status=$5, updated_at=now()
		WHERE org_id=$1::uuid AND id=$2::uuid
		RETURNING `+orchestratorFindingColumnSQL,
		orgID, findingID, existing.ValidationState, existing.Confidence, existing.Status)
	updated, err := scanOrchestratorFinding(row)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return updated, nil
}

// SetOrchestratorFindingExposureID links a canonical finding to the public feed row.
func (s *Store) SetOrchestratorFindingExposureID(ctx context.Context, orgID, findingID, exposureID string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE orchestrator_findings SET exposure_finding_id=NULLIF($3,'')::uuid, updated_at=now()
		WHERE org_id=$1::uuid AND id=$2::uuid`, orgID, findingID, exposureID)
	return err
}
