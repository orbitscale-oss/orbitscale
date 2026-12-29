package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExposureFinding is the canonical finding row projected by frameworks and the
// orchestrator, with merge semantics for duplicate sources.
type ExposureFinding struct {
	ID              string         `json:"id"`
	OrgID           string         `json:"org_id,omitempty"`
	ScopeID         string         `json:"scope_id,omitempty"`
	Fingerprint     string         `json:"fingerprint"`
	Title           string         `json:"title"`
	Summary         string         `json:"summary,omitempty"`
	Severity        string         `json:"severity"`
	CVSS            float64        `json:"cvss"`
	CVEID           string         `json:"cve_id,omitempty"`
	CWE             string         `json:"cwe,omitempty"`
	Kind            string         `json:"kind,omitempty"`
	Asset           string         `json:"asset,omitempty"`
	Target          string         `json:"target,omitempty"`
	URL             string         `json:"url,omitempty"`
	Status          string         `json:"status"`
	ValidationState string         `json:"validation_state"`
	Confidence      int            `json:"confidence"`
	Evidence        map[string]any `json:"evidence"`
	Native          map[string]any `json:"native"`
	Sources         []string       `json:"sources"`
	Source          string         `json:"-"`
	SourceFindingID string         `json:"-"`
	FirstSeen       time.Time      `json:"first_seen"`
	LastSeen        time.Time      `json:"last_seen"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

var exposureFindingValidationStates = map[string]bool{
	"candidate": true, "confirmed": true, "unconfirmed": true,
	"needs_review": true, "false_positive": true,
}

var exposureFindingStatuses = map[string]bool{
	"open": true, "acknowledged": true, "resolved": true,
	"accepted_risk": true, "false_positive": true,
}

const exposureFindingColumns = `
	id, org_id::text, coalesce(scope_id::text,''), fingerprint, title, summary,
	severity, cvss, cve_id, cwe, kind, asset, target, url, status,
	validation_state, confidence, evidence, native, sources, first_seen,
	last_seen, created_at, updated_at`

func scanExposureFinding(row rowScanner) (*ExposureFinding, error) {
	var out ExposureFinding
	var evidence, native, sources []byte
	err := row.Scan(
		&out.ID, &out.OrgID, &out.ScopeID, &out.Fingerprint, &out.Title,
		&out.Summary, &out.Severity, &out.CVSS, &out.CVEID, &out.CWE,
		&out.Kind, &out.Asset, &out.Target, &out.URL, &out.Status,
		&out.ValidationState, &out.Confidence, &evidence, &native, &sources,
		&out.FirstSeen, &out.LastSeen, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	out.Evidence = map[string]any{}
	out.Native = map[string]any{}
	out.Sources = []string{}
	if len(evidence) > 0 {
		_ = json.Unmarshal(evidence, &out.Evidence)
	}
	if len(native) > 0 {
		_ = json.Unmarshal(native, &out.Native)
	}
	if len(sources) > 0 {
		out.Sources = decodeExposureSources(sources)
	}
	return &out, nil
}

func decodeExposureSources(raw []byte) []string {
	var values []any
	if err := json.Unmarshal(raw, &values); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		switch v := value.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			if source, _ := v["source"].(string); source != "" {
				out = append(out, source)
			}
		}
	}
	return normalizeExposureSources(out)
}

// ExposureFindingFingerprint returns the canonical cross-source identity.
func ExposureFindingFingerprint(target, rawURL, kind, title, cve, source, sourceFindingID string) string {
	canonicalTarget := canonicalExposureTarget(target, rawURL)
	normalizedKind := normalizeExposureText(kind)
	normalizedTitle := normalizeExposureText(title)
	normalizedCVE := strings.ToUpper(strings.TrimSpace(cve))
	h := sha256.New()
	if canonicalTarget == "" && normalizedKind == "" && normalizedTitle == "" && normalizedCVE == "" {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(source))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strings.TrimSpace(sourceFindingID)))
	} else {
		for _, part := range []string{canonicalTarget, normalizedKind, normalizedTitle, normalizedCVE} {
			_, _ = h.Write([]byte(part))
			_, _ = h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func canonicalExposureTarget(target, rawURL string) string {
	value := strings.TrimSpace(rawURL)
	if value == "" {
		value = strings.TrimSpace(target)
	}
	if value == "" {
		return ""
	}
	return strings.TrimRight(normalizeExposureText(value), "/")
}

func normalizeExposureText(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func normalizeExposureSources(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	slices.Sort(out)
	return out
}

func normalizeExposureSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "medium"
	}
}

func normalizeExposureFinding(orgID string, in ExposureFinding, now time.Time) (ExposureFinding, error) {
	in.OrgID = strings.TrimSpace(orgID)
	if in.OrgID == "" {
		return in, errors.New("org_id is required")
	}
	in.ScopeID = strings.TrimSpace(in.ScopeID)
	if in.Fingerprint = strings.TrimSpace(in.Fingerprint); in.Fingerprint == "" {
		in.Fingerprint = ExposureFindingFingerprint(
			in.Target, in.URL, in.Kind, in.Title, in.CVEID,
			in.Source, in.SourceFindingID,
		)
	}
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" {
		in.Title = "Untitled finding"
	}
	in.Summary = strings.TrimSpace(in.Summary)
	in.Severity = normalizeExposureSeverity(in.Severity)
	if in.CVSS < 0 || in.CVSS > 10 {
		return in, errors.New("cvss must be between 0 and 10")
	}
	in.CVEID = strings.ToUpper(strings.TrimSpace(in.CVEID))
	in.CWE = strings.ToUpper(strings.TrimSpace(in.CWE))
	in.Kind = strings.TrimSpace(in.Kind)
	in.Asset = strings.TrimSpace(in.Asset)
	in.Target = strings.TrimSpace(in.Target)
	in.URL = strings.TrimSpace(in.URL)
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = "open"
	}
	if !exposureFindingStatuses[in.Status] {
		return in, fmt.Errorf("invalid finding status %q", in.Status)
	}
	in.ValidationState = strings.ToLower(strings.TrimSpace(in.ValidationState))
	if in.ValidationState == "" {
		in.ValidationState = "candidate"
	}
	if !exposureFindingValidationStates[in.ValidationState] {
		return in, fmt.Errorf("invalid validation_state %q", in.ValidationState)
	}
	if in.Status == "false_positive" {
		in.ValidationState = "false_positive"
	}
	if in.ValidationState == "false_positive" {
		in.Status = "false_positive"
	}
	if in.Confidence < 0 {
		in.Confidence = 0
	}
	if in.Confidence > 100 {
		in.Confidence = 100
	}
	if in.FirstSeen.IsZero() {
		in.FirstSeen = now
	}
	if in.LastSeen.IsZero() {
		in.LastSeen = in.FirstSeen
	}
	if in.LastSeen.Before(in.FirstSeen) {
		in.LastSeen = in.FirstSeen
	}
	if in.Evidence == nil {
		in.Evidence = map[string]any{}
	}
	if in.Native == nil {
		in.Native = map[string]any{}
	}
	in.Sources = normalizeExposureSources(in.Sources)
	return in, nil
}

func mergeExposureFinding(existing, incoming *ExposureFinding) {
	if existing.ScopeID == "" && incoming.ScopeID != "" {
		existing.ScopeID = incoming.ScopeID
	}
	if existing.Title == "" || strings.EqualFold(existing.Title, "untitled finding") {
		if incoming.Title != "" {
			existing.Title = incoming.Title
		}
	}
	if len(incoming.Summary) > len(existing.Summary) {
		existing.Summary = incoming.Summary
	}
	if exposureSeverityRank(incoming.Severity) > exposureSeverityRank(existing.Severity) {
		existing.Severity = incoming.Severity
	}
	if incoming.CVSS > existing.CVSS {
		existing.CVSS = incoming.CVSS
	}
	fill := func(dst *string, value string) {
		if strings.TrimSpace(*dst) == "" {
			*dst = value
		}
	}
	fill(&existing.CVEID, incoming.CVEID)
	fill(&existing.CWE, incoming.CWE)
	fill(&existing.Kind, incoming.Kind)
	fill(&existing.Asset, incoming.Asset)
	fill(&existing.Target, incoming.Target)
	fill(&existing.URL, incoming.URL)
	if incoming.FirstSeen.Before(existing.FirstSeen) {
		existing.FirstSeen = incoming.FirstSeen
	}
	if incoming.LastSeen.After(existing.LastSeen) {
		existing.LastSeen = incoming.LastSeen
	}
	existing.Evidence = mergeExposureJSON(existing.Evidence, incoming.Evidence)
	existing.Native = mergeExposureJSON(existing.Native, incoming.Native)
	existing.Sources = normalizeExposureSources(append(existing.Sources, incoming.Sources...))
	existing.ValidationState = mergeExposureValidationState(existing.ValidationState, incoming.ValidationState)
	existing.Status = mergeExposureStatus(existing.Status, incoming.Status)
	if incoming.Confidence > existing.Confidence {
		existing.Confidence = incoming.Confidence
	}
}

func exposureSeverityRank(value string) int {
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

func mergeExposureValidationState(existing, incoming string) string {
	if incoming == "" {
		return existing
	}
	if existing == "false_positive" && incoming != "false_positive" {
		return existing
	}
	if incoming == "false_positive" {
		return incoming
	}
	if existing == "confirmed" && incoming != "confirmed" {
		return existing
	}
	if incoming == "confirmed" {
		return incoming
	}
	if incoming == "candidate" && existing != "candidate" {
		return existing
	}
	return incoming
}

func mergeExposureStatus(existing, incoming string) string {
	if incoming == "" || incoming == existing {
		return existing
	}
	if existing == "false_positive" || existing == "accepted_risk" {
		if incoming == "false_positive" || incoming == "accepted_risk" {
			return incoming
		}
		return existing
	}
	if incoming == "false_positive" || incoming == "accepted_risk" {
		return incoming
	}
	if existing == "resolved" {
		if incoming == "open" || incoming == "acknowledged" {
			return incoming
		}
		return existing
	}
	return incoming
}

func mergeExposureJSON(existing, incoming map[string]any) map[string]any {
	out := cloneExposureMap(existing)
	for key, value := range incoming {
		existingValue, exists := out[key]
		if !exists {
			out[key] = cloneExposureValue(value)
			continue
		}
		existingMap, existingOK := existingValue.(map[string]any)
		incomingMap, incomingOK := value.(map[string]any)
		if existingOK && incomingOK {
			out[key] = mergeExposureJSON(existingMap, incomingMap)
			continue
		}
		existingSlice, existingSliceOK := existingValue.([]any)
		incomingSlice, incomingSliceOK := value.([]any)
		if existingSliceOK && incomingSliceOK {
			out[key] = mergeExposureSlice(existingSlice, incomingSlice)
			continue
		}
		if !exposureValueEmpty(value) {
			out[key] = cloneExposureValue(value)
		}
	}
	return out
}

func mergeExposureSlice(existing, incoming []any) []any {
	out := make([]any, 0, len(existing)+len(incoming))
	seen := map[string]bool{}
	for _, values := range [][]any{existing, incoming} {
		for _, value := range values {
			raw, _ := json.Marshal(value)
			key := string(raw)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, cloneExposureValue(value))
		}
	}
	return out
}

func cloneExposureMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = cloneExposureValue(value)
	}
	return out
}

func cloneExposureValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneExposureMap(v)
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = cloneExposureValue(v[i])
		}
		return out
	default:
		return v
	}
}

func exposureValueEmpty(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// UpsertExposureFinding creates or merges the canonical row.
func (s *Store) UpsertExposureFinding(ctx context.Context, orgID string, finding ExposureFinding) (*ExposureFinding, bool, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback(ctx)
	out, created, err := s.upsertExposureFindingTx(ctx, tx, orgID, finding, "system")
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return out, created, nil
}

func (s *Store) upsertExposureFindingTx(ctx context.Context, tx pgx.Tx, orgID string, finding ExposureFinding, actor string) (*ExposureFinding, bool, error) {
	now := time.Now().UTC()
	incoming, err := normalizeExposureFinding(orgID, finding, now)
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `
		SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		incoming.OrgID+":"+incoming.Fingerprint); err != nil {
		return nil, false, err
	}
	existing, err := scanExposureFinding(tx.QueryRow(ctx, `
		SELECT `+exposureFindingColumns+`
		FROM exposure_findings
		WHERE org_id=$1::uuid AND fingerprint=$2
		FOR UPDATE`, incoming.OrgID, incoming.Fingerprint))
	if errors.Is(err, pgx.ErrNoRows) {
		out, insertErr := insertExposureFindingTx(ctx, tx, incoming)
		if insertErr != nil {
			return nil, false, insertErr
		}
		if err := recordExposureEventTx(ctx, tx, out.OrgID, out.ID, "created",
			"", out.Status, actor, "", map[string]any{
				"validation_state": out.ValidationState,
				"severity":         out.Severity,
				"source":           out.Sources,
			}); err != nil {
			return nil, false, err
		}
		return out, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	oldStatus := existing.Status
	oldValidation := existing.ValidationState
	mergeExposureFinding(existing, &incoming)
	existing.UpdatedAt = now
	out, err := updateExposureFindingTx(ctx, tx, *existing)
	if err != nil {
		return nil, false, err
	}
	if oldStatus != out.Status {
		kind := "status_changed"
		if (oldStatus == "resolved" || oldStatus == "false_positive") &&
			(out.Status == "open" || out.Status == "acknowledged") {
			kind = "reopened"
		}
		if err := recordExposureEventTx(ctx, tx, out.OrgID, out.ID, kind,
			oldStatus, out.Status, actor, "", nil); err != nil {
			return nil, false, err
		}
	}
	if oldValidation != out.ValidationState {
		if err := recordExposureEventTx(ctx, tx, out.OrgID, out.ID, "validation_changed",
			"", "", actor, "", map[string]any{
				"from":       oldValidation,
				"to":         out.ValidationState,
				"confidence": out.Confidence,
			}); err != nil {
			return nil, false, err
		}
	}
	return out, false, nil
}

func insertExposureFindingTx(ctx context.Context, tx pgx.Tx, finding ExposureFinding) (*ExposureFinding, error) {
	evidence, _ := json.Marshal(finding.Evidence)
	native, _ := json.Marshal(finding.Native)
	sources, _ := json.Marshal(finding.Sources)
	return scanExposureFinding(tx.QueryRow(ctx, `
		INSERT INTO exposure_findings (
			org_id, scope_id, fingerprint, title, summary, severity, cvss, cve_id,
			cwe, kind, asset, target, url, status, validation_state, confidence,
			evidence, native, sources, first_seen, last_seen
		)
		VALUES (
			$1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9, $10,
			$11, $12, $13, $14, $15, $16, $17::jsonb, $18::jsonb,
			$19::jsonb, $20, $21
		)
		RETURNING `+exposureFindingColumns,
		finding.OrgID, finding.ScopeID, finding.Fingerprint, finding.Title,
		finding.Summary, finding.Severity, finding.CVSS, finding.CVEID,
		finding.CWE, finding.Kind, finding.Asset, finding.Target, finding.URL,
		finding.Status, finding.ValidationState, finding.Confidence, evidence,
		native, sources, finding.FirstSeen, finding.LastSeen,
	))
}

func updateExposureFindingTx(ctx context.Context, tx pgx.Tx, finding ExposureFinding) (*ExposureFinding, error) {
	evidence, _ := json.Marshal(finding.Evidence)
	native, _ := json.Marshal(finding.Native)
	sources, _ := json.Marshal(finding.Sources)
	return scanExposureFinding(tx.QueryRow(ctx, `
		UPDATE exposure_findings SET
			scope_id=NULLIF($3,'')::uuid, title=$4, summary=$5, severity=$6,
			cvss=$7, cve_id=$8, cwe=$9, kind=$10, asset=$11, target=$12, url=$13,
			status=$14, validation_state=$15, confidence=$16, evidence=$17::jsonb,
			native=$18::jsonb, sources=$19::jsonb, first_seen=$20, last_seen=$21,
			updated_at=$22
		WHERE id=$1::uuid AND org_id=$2::uuid
		RETURNING `+exposureFindingColumns,
		finding.ID, finding.OrgID, finding.ScopeID, finding.Title, finding.Summary, finding.Severity,
		finding.CVSS, finding.CVEID, finding.CWE, finding.Kind, finding.Asset,
		finding.Target, finding.URL, finding.Status, finding.ValidationState,
		finding.Confidence, evidence, native, sources, finding.FirstSeen,
		finding.LastSeen, finding.UpdatedAt,
	))
}

func (s *Store) GetExposureFinding(ctx context.Context, orgID, id string) (*ExposureFinding, error) {
	return scanExposureFinding(s.Pool.QueryRow(ctx, `
		SELECT `+exposureFindingColumns+`
		FROM exposure_findings
		WHERE id=$1::uuid AND org_id=$2::uuid`, id, orgID))
}

func recordExposureEventTx(ctx context.Context, tx pgx.Tx, orgID, findingID, kind, from, to, actor, note string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	raw, _ := json.Marshal(data)
	_, err := tx.Exec(ctx, `
		INSERT INTO exposure_finding_events (
			org_id, exposure_finding_id, kind, "from", "to", actor, note, data
		)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8::jsonb)`,
		orgID, findingID, kind, from, to, actor, note, raw)
	return err
}

type ExposureFindingFilter struct {
	OrgID           string
	Source          string
	CampaignID      string
	CheckupID       string
	ScopeID         string
	Status          string
	Severity        string
	ValidationState string
	Query           string
	Limit           int
	Offset          int
}

// ExposureFindingUpdate is the canonical operator-controlled lifecycle update.
type ExposureFindingUpdate struct {
	Status          string
	ValidationState string
	Confidence      *int
	Evidence        map[string]any
	Actor           string
	Note            string
}

// ExposureFindingEvent is one canonical lifecycle entry.
type ExposureFindingEvent struct {
	ID                int64          `json:"id"`
	OrgID             string         `json:"org_id,omitempty"`
	ExposureFindingID string         `json:"exposure_finding_id"`
	Kind              string         `json:"kind"`
	From              string         `json:"from"`
	To                string         `json:"to"`
	Actor             string         `json:"actor,omitempty"`
	Note              string         `json:"note,omitempty"`
	Data              map[string]any `json:"data"`
	CreatedAt         time.Time      `json:"created_at"`
}

var ErrExposureFindingInvalidTransition = errors.New("invalid exposure finding transition")

// canTransitionFinding keeps the lifecycle intentional. Reopening is always
// allowed from a closed state because a rescan is the regression signal.
func canTransitionFinding(from, to string) bool {
	if from == to {
		return true
	}
	switch from {
	case "open":
		return to == "acknowledged" || to == "resolved" || to == "accepted_risk" || to == "false_positive"
	case "acknowledged":
		return to == "open" || to == "resolved" || to == "accepted_risk" || to == "false_positive"
	case "resolved", "accepted_risk", "false_positive":
		return to == "open" || to == "false_positive"
	}
	return false
}

var campaignFindingSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// NormalizeCampaignFindingSeverity maps framework severity spellings to the
// campaign vocabulary. Unknown or absent values are informational rather than
// silently escalated.
func NormalizeCampaignFindingSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "severe", "blocker", "p0":
		return "critical"
	case "high", "major", "p1":
		return "high"
	case "medium", "moderate", "p2":
		return "medium"
	case "low", "minor", "p3":
		return "low"
	case "info", "informational", "none", "negligible", "unknown", "p4", "":
		return "info"
	default:
		return "info"
	}
}

// IsCampaignFindingSeverity reports whether value is a valid stored severity.
func IsCampaignFindingSeverity(value string) bool {
	return campaignFindingSeverities[strings.ToLower(strings.TrimSpace(value))]
}

// ListExposureFindings returns a filtered canonical page and total count.
func (s *Store) ListExposureFindings(ctx context.Context, filter ExposureFindingFilter) ([]ExposureFinding, int64, error) {
	if strings.TrimSpace(filter.OrgID) == "" {
		return nil, 0, errors.New("org_id is required")
	}
	if filter.Limit <= 0 || filter.Limit > 500 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	filter.Source = strings.ToLower(strings.TrimSpace(filter.Source))
	filter.Status = strings.ToLower(strings.TrimSpace(filter.Status))
	filter.Severity = strings.ToLower(strings.TrimSpace(filter.Severity))
	filter.ValidationState = strings.ToLower(strings.TrimSpace(filter.ValidationState))
	filter.Query = strings.TrimSpace(filter.Query)

	args := []any{filter.OrgID}
	where := []string{`ef.org_id=$1::uuid`}
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if filter.Source != "" {
		add(`EXISTS (
			SELECT 1
			FROM jsonb_array_elements(
				CASE WHEN jsonb_typeof(ef.sources)='array' THEN ef.sources ELSE '[]'::jsonb END
			) source_item
			WHERE lower(CASE
				WHEN jsonb_typeof(source_item)='string' THEN source_item #>> '{}'
				ELSE coalesce(source_item->>'source','')
			END)=$%d
		)`, filter.Source)
	}
	if filter.CampaignID = strings.TrimSpace(filter.CampaignID); filter.CampaignID != "" {
		add(`EXISTS (
			SELECT 1 FROM campaign_findings cf
			WHERE cf.exposure_finding_id=ef.id AND cf.org_id=ef.org_id
			  AND cf.campaign_id=$%d::uuid
		)`, filter.CampaignID)
	}
	if filter.CheckupID = strings.TrimSpace(filter.CheckupID); filter.CheckupID != "" {
		add(`EXISTS (
			SELECT 1 FROM checkup_findings f
			WHERE f.exposure_finding_id=ef.id AND f.org_id=ef.org_id
			  AND f.checkup_id=$%d::uuid
		)`, filter.CheckupID)
	}
	if filter.ScopeID = strings.TrimSpace(filter.ScopeID); filter.ScopeID != "" {
		add(`ef.scope_id=$%d::uuid`, filter.ScopeID)
	}
	if filter.Status != "" {
		add(`ef.status=$%d`, filter.Status)
	}
	if filter.Severity != "" {
		add(`ef.severity=$%d`, filter.Severity)
	}
	if filter.ValidationState != "" {
		add(`ef.validation_state=$%d`, filter.ValidationState)
	}
	if filter.Query != "" {
		args = append(args, filter.Query)
		placeholder := fmt.Sprintf("$%d", len(args))
		clause := `(
			ef.title ILIKE '%' || $query || '%' OR
			ef.summary ILIKE '%' || $query || '%' OR
			ef.asset ILIKE '%' || $query || '%' OR
			ef.target ILIKE '%' || $query || '%' OR
			ef.url ILIKE '%' || $query || '%' OR
			ef.cve_id ILIKE '%' || $query || '%' OR
			ef.cwe ILIKE '%' || $query || '%'
		)`
		where = append(where, strings.ReplaceAll(clause, "$query", placeholder))
	}
	whereSQL := ` WHERE ` + strings.Join(where, ` AND `)
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM exposure_findings ef`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.Pool.Query(ctx, `
		SELECT `+exposureFindingColumns+`
		FROM exposure_findings ef`+whereSQL+fmt.Sprintf(`
		ORDER BY CASE ef.severity
			WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
			WHEN 'low' THEN 3 ELSE 4 END,
			ef.last_seen DESC, ef.id DESC
		LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]ExposureFinding, 0)
	for rows.Next() {
		finding, err := scanExposureFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *finding)
	}
	return out, total, rows.Err()
}

// UpdateExposureFinding applies an operator lifecycle change and records it.
func (s *Store) UpdateExposureFinding(ctx context.Context, orgID, id string, update ExposureFindingUpdate) (*ExposureFinding, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	current, err := scanExposureFinding(tx.QueryRow(ctx, `
		SELECT `+exposureFindingColumns+`
		FROM exposure_findings
		WHERE id=$1::uuid AND org_id=$2::uuid
		FOR UPDATE`, id, orgID))
	if err != nil {
		return nil, err
	}
	originalStatus := current.Status
	originalValidation := current.ValidationState

	nextStatus := current.Status
	update.Status = strings.ToLower(strings.TrimSpace(update.Status))
	if update.Status != "" {
		if !exposureFindingStatuses[update.Status] {
			return nil, fmt.Errorf("invalid finding status %q", update.Status)
		}
		if !canTransitionFinding(current.Status, update.Status) {
			return nil, fmt.Errorf("%w: cannot move finding from %s to %s",
				ErrExposureFindingInvalidTransition, current.Status, update.Status)
		}
		nextStatus = update.Status
	}
	nextValidation := current.ValidationState
	update.ValidationState = strings.ToLower(strings.TrimSpace(update.ValidationState))
	if update.ValidationState != "" {
		if !exposureFindingValidationStates[update.ValidationState] {
			return nil, fmt.Errorf("invalid validation_state %q", update.ValidationState)
		}
		nextValidation = update.ValidationState
	}
	nextConfidence := current.Confidence
	if update.Confidence != nil {
		if *update.Confidence < 0 || *update.Confidence > 100 {
			return nil, errors.New("confidence must be between 0 and 100")
		}
		nextConfidence = *update.Confidence
	}
	if update.Status == "" && update.ValidationState == "" && update.Confidence == nil && update.Evidence == nil {
		return nil, errors.New("no exposure finding state supplied")
	}
	if nextStatus == "false_positive" || nextValidation == "false_positive" {
		nextStatus = "false_positive"
		nextValidation = "false_positive"
	}
	current.Status = nextStatus
	current.ValidationState = nextValidation
	current.Confidence = nextConfidence
	if update.Evidence != nil {
		current.Evidence = mergeExposureJSON(current.Evidence, update.Evidence)
	}
	current.UpdatedAt = time.Now().UTC()
	out, err := updateExposureFindingTx(ctx, tx, *current)
	if err != nil {
		return nil, err
	}
	actor := strings.TrimSpace(update.Actor)
	if actor == "" {
		actor = "api"
	}
	if originalStatus != out.Status {
		kind := "status_changed"
		if (originalStatus == "resolved" || originalStatus == "false_positive") &&
			(out.Status == "open" || out.Status == "acknowledged") {
			kind = "reopened"
		}
		if err := recordExposureEventTx(ctx, tx, out.OrgID, out.ID, kind,
			originalStatus, out.Status, actor, update.Note, nil); err != nil {
			return nil, err
		}
	}
	if originalValidation != out.ValidationState || update.Confidence != nil {
		if err := recordExposureEventTx(ctx, tx, out.OrgID, out.ID, "validation_changed",
			"", "", actor, update.Note, map[string]any{
				"from":       originalValidation,
				"to":         out.ValidationState,
				"confidence": out.Confidence,
			}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// ListExposureFindingEvents returns canonical lifecycle entries newest-first.
func (s *Store) ListExposureFindingEvents(ctx context.Context, orgID, id string, limit int) ([]ExposureFindingEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, org_id::text, exposure_finding_id::text, kind, "from", "to",
		       actor, note, data, created_at
		FROM exposure_finding_events
		WHERE org_id=$1::uuid AND exposure_finding_id=$2::uuid
		ORDER BY created_at DESC, id DESC
		LIMIT $3`, orgID, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ExposureFindingEvent, 0)
	for rows.Next() {
		var event ExposureFindingEvent
		var data []byte
		if err := rows.Scan(&event.ID, &event.OrgID, &event.ExposureFindingID,
			&event.Kind, &event.From, &event.To, &event.Actor, &event.Note,
			&data, &event.CreatedAt); err != nil {
			return nil, err
		}
		event.Data = map[string]any{}
		if len(data) > 0 {
			_ = json.Unmarshal(data, &event.Data)
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

// IsExposureFindingValidationState reports whether an API value is accepted.
func IsExposureFindingValidationState(value string) bool {
	return exposureFindingValidationStates[strings.ToLower(strings.TrimSpace(value))]
}

// IsExposureFindingStatus reports whether an API value is accepted.
func IsExposureFindingStatus(value string) bool {
	return exposureFindingStatuses[strings.ToLower(strings.TrimSpace(value))]
}
