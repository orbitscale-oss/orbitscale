package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrchestratorGraphNode is one normalized graph entity for a scope.
type OrchestratorGraphNode struct {
	ID           string           `json:"id"`
	OrgID        string           `json:"org_id,omitempty"`
	ScopeID      string           `json:"scope_id,omitempty"`
	RunID        string           `json:"run_id,omitempty"`
	Kind         string           `json:"kind"`
	CanonicalKey string           `json:"canonical_key"`
	Label        string           `json:"label"`
	Attrs        map[string]any   `json:"attrs,omitempty"`
	Confidence   int              `json:"confidence"`
	EvidenceRefs []map[string]any `json:"evidence_refs,omitempty"`
	FirstSeen    time.Time        `json:"first_seen"`
	LastSeen     time.Time        `json:"last_seen"`
}

// OrchestratorGraphNodeInput creates/updates one graph node.
type OrchestratorGraphNodeInput struct {
	ScopeID      string
	RunID        string
	Kind         string
	Key          string
	Label        string
	Attrs        map[string]any
	Confidence   int
	EvidenceRefs []map[string]any
}

// OrchestratorGraphEdge is one directed relation between graph nodes.
type OrchestratorGraphEdge struct {
	ID           string           `json:"id"`
	OrgID        string           `json:"org_id,omitempty"`
	ScopeID      string           `json:"scope_id,omitempty"`
	RunID        string           `json:"run_id,omitempty"`
	SrcNodeID    string           `json:"src_node_id"`
	DstNodeID    string           `json:"dst_node_id"`
	Relation     string           `json:"relation"`
	Label        string           `json:"label"`
	Confidence   int              `json:"confidence"`
	EvidenceRefs []map[string]any `json:"evidence_refs,omitempty"`
	FirstSeen    time.Time        `json:"first_seen"`
	LastSeen     time.Time        `json:"last_seen"`
}

// OrchestratorGraphEdgeInput creates/updates one graph edge.
type OrchestratorGraphEdgeInput struct {
	ScopeID      string
	RunID        string
	SrcNodeID    string
	DstNodeID    string
	Relation     string
	Label        string
	Confidence   int
	EvidenceRefs []map[string]any
}

// OrchestratorChainStep is one grounded hop in a chain.
type OrchestratorChainStep struct {
	Order          int              `json:"order"`
	Kind           string           `json:"kind"`
	Title          string           `json:"title"`
	Summary        string           `json:"summary,omitempty"`
	FromNodeID     string           `json:"from_node_id,omitempty"`
	ToNodeID       string           `json:"to_node_id,omitempty"`
	Relation       string           `json:"relation,omitempty"`
	FindingIDs     []string         `json:"finding_ids,omitempty"`
	ObservationIDs []string         `json:"observation_ids,omitempty"`
	TraceID        string           `json:"trace_id,omitempty"`
	EvidenceRefs   []map[string]any `json:"evidence_refs,omitempty"`
	State          string           `json:"state"`
	Confidence     int              `json:"confidence"`
	MissingProof   string           `json:"missing_proof,omitempty"`
}

// OrchestratorChain is a directional multi-step chain hypothesis.
type OrchestratorChain struct {
	ID            string                  `json:"id"`
	OrgID         string                  `json:"org_id,omitempty"`
	ScopeID       string                  `json:"scope_id,omitempty"`
	RunID         string                  `json:"run_id"`
	Fingerprint   string                  `json:"fingerprint"`
	Title         string                  `json:"title"`
	Thesis        string                  `json:"thesis,omitempty"`
	Summary       string                  `json:"summary,omitempty"`
	Severity      string                  `json:"severity"`
	ImpactScore   int                     `json:"impact_score"`
	Confidence    int                     `json:"confidence"`
	Status        string                  `json:"status"`
	EntryNodeID   string                  `json:"entry_node_id,omitempty"`
	ImpactNodeID  string                  `json:"impact_node_id,omitempty"`
	Steps         []OrchestratorChainStep `json:"steps"`
	Prerequisites []map[string]any        `json:"prerequisites,omitempty"`
	MissingLinks  []map[string]any        `json:"missing_links,omitempty"`
	Evaluation    map[string]any          `json:"evaluation,omitempty"`
	InputDigest   string                  `json:"input_digest,omitempty"`
	EvidenceRefs  []map[string]any        `json:"evidence_refs,omitempty"`
	CreatedAt     time.Time               `json:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
}

// OrchestratorChainFilter narrows chain queries.
type OrchestratorChainFilter struct {
	OrgID   string
	RunID   string
	ScopeID string
	Status  string
	Limit   int
	Offset  int
}

func chainScopeKey(scopeID string) string { return strings.TrimSpace(scopeID) }

const orchestratorGraphNodeColumns = `
	id::text, org_id::text, coalesce(scope_id::text,''), coalesce(run_id::text,''),
	kind, canonical_key, label, attrs, confidence, evidence_refs, first_seen, last_seen`

func scanOrchestratorGraphNode(row rowScanner) (*OrchestratorGraphNode, error) {
	var n OrchestratorGraphNode
	var attrs, refs []byte
	if err := row.Scan(&n.ID, &n.OrgID, &n.ScopeID, &n.RunID, &n.Kind, &n.CanonicalKey,
		&n.Label, &attrs, &n.Confidence, &refs, &n.FirstSeen, &n.LastSeen); err != nil {
		return nil, err
	}
	n.Attrs = decodeJSONMap(attrs)
	n.EvidenceRefs = decodeJSONMapSlice(refs)
	return &n, nil
}

func decodeJSONMapSlice(raw []byte) []map[string]any {
	if len(raw) == 0 {
		return []map[string]any{}
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []map[string]any{}
	}
	return out
}

// UpsertOrchestratorGraphNode persists one scope graph node.
func (s *Store) UpsertOrchestratorGraphNode(ctx context.Context, orgID string, in OrchestratorGraphNodeInput) (*OrchestratorGraphNode, error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(in.Kind) == "" || strings.TrimSpace(in.Key) == "" {
		return nil, errors.New("org_id, kind, and key are required")
	}
	scopeID := strings.TrimSpace(in.ScopeID)
	scopeKey := chainScopeKey(scopeID)
	if in.Attrs == nil {
		in.Attrs = map[string]any{}
	}
	if in.EvidenceRefs == nil {
		in.EvidenceRefs = []map[string]any{}
	}
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = strings.TrimSpace(in.Key)
	}
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_graph_nodes
			(org_id, scope_id, scope_key, run_id, kind, canonical_key, label, attrs, confidence, evidence_refs)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, NULLIF($4,'')::uuid, $5, $6, $7, $8::jsonb, $9, $10::jsonb)
		ON CONFLICT (org_id, scope_key, kind, canonical_key) DO UPDATE SET
			run_id=EXCLUDED.run_id,
			label=EXCLUDED.label,
			attrs=orchestrator_graph_nodes.attrs || EXCLUDED.attrs,
			confidence=GREATEST(orchestrator_graph_nodes.confidence, EXCLUDED.confidence),
			evidence_refs=EXCLUDED.evidence_refs,
			last_seen=now()
		RETURNING `+orchestratorGraphNodeColumns,
		orgID, scopeID, scopeKey, strings.TrimSpace(in.RunID),
		strings.ToLower(strings.TrimSpace(in.Kind)), strings.ToLower(strings.TrimSpace(in.Key)),
		label, marshalJSON(in.Attrs, "{}"), clampOrchestratorInt(in.Confidence, 0, 100),
		marshalJSON(in.EvidenceRefs, "[]"))
	return scanOrchestratorGraphNode(row)
}

// UpsertOrchestratorGraphEdge persists one scope graph edge.
func (s *Store) UpsertOrchestratorGraphEdge(ctx context.Context, orgID string, in OrchestratorGraphEdgeInput) (*OrchestratorGraphEdge, error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(in.SrcNodeID) == "" || strings.TrimSpace(in.DstNodeID) == "" || strings.TrimSpace(in.Relation) == "" {
		return nil, errors.New("org_id, src_node_id, dst_node_id, and relation are required")
	}
	scopeID := strings.TrimSpace(in.ScopeID)
	scopeKey := chainScopeKey(scopeID)
	if in.EvidenceRefs == nil {
		in.EvidenceRefs = []map[string]any{}
	}
	var e OrchestratorGraphEdge
	var refs []byte
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_graph_edges
			(org_id, scope_id, scope_key, run_id, src_node_id, dst_node_id, relation, label, confidence, evidence_refs)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, NULLIF($4,'')::uuid, $5::uuid, $6::uuid, $7, $8, $9, $10::jsonb)
		ON CONFLICT (org_id, scope_key, src_node_id, dst_node_id, relation) DO UPDATE SET
			run_id=EXCLUDED.run_id,
			label=EXCLUDED.label,
			confidence=GREATEST(orchestrator_graph_edges.confidence, EXCLUDED.confidence),
			evidence_refs=EXCLUDED.evidence_refs,
			last_seen=now()
		RETURNING id::text, org_id::text, coalesce(scope_id::text,''), coalesce(run_id::text,''),
			src_node_id::text, dst_node_id::text, relation, label, confidence, evidence_refs, first_seen, last_seen`,
		orgID, scopeID, scopeKey, strings.TrimSpace(in.RunID),
		in.SrcNodeID, in.DstNodeID, strings.ToLower(strings.TrimSpace(in.Relation)),
		strings.TrimSpace(in.Label), clampOrchestratorInt(in.Confidence, 0, 100),
		marshalJSON(in.EvidenceRefs, "[]"),
	).Scan(&e.ID, &e.OrgID, &e.ScopeID, &e.RunID, &e.SrcNodeID, &e.DstNodeID,
		&e.Relation, &e.Label, &e.Confidence, &refs, &e.FirstSeen, &e.LastSeen)
	if err != nil {
		return nil, err
	}
	e.EvidenceRefs = decodeJSONMapSlice(refs)
	return &e, nil
}

const orchestratorChainColumns = `
	id::text, org_id::text, coalesce(scope_id::text,''), run_id::text, fingerprint,
	title, thesis, summary, severity, impact_score, confidence, status,
	coalesce(entry_node_id::text,''), coalesce(impact_node_id::text,''),
	steps, prerequisites, missing_links, evaluation, input_digest, evidence_refs,
	created_at, updated_at`

func scanOrchestratorChain(row rowScanner) (*OrchestratorChain, error) {
	var c OrchestratorChain
	var steps, prerequisites, missing, evaluation, refs []byte
	if err := row.Scan(&c.ID, &c.OrgID, &c.ScopeID, &c.RunID, &c.Fingerprint,
		&c.Title, &c.Thesis, &c.Summary, &c.Severity, &c.ImpactScore, &c.Confidence, &c.Status,
		&c.EntryNodeID, &c.ImpactNodeID, &steps, &prerequisites, &missing, &evaluation,
		&c.InputDigest, &refs, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Steps = []OrchestratorChainStep{}
	if len(steps) > 0 {
		_ = json.Unmarshal(steps, &c.Steps)
	}
	c.Prerequisites = decodeJSONMapSlice(prerequisites)
	c.MissingLinks = decodeJSONMapSlice(missing)
	c.Evaluation = decodeJSONMap(evaluation)
	c.EvidenceRefs = decodeJSONMapSlice(refs)
	return &c, nil
}

// SaveOrchestratorChain inserts or updates one chain hypothesis.
func (s *Store) SaveOrchestratorChain(ctx context.Context, orgID string, c OrchestratorChain) (*OrchestratorChain, error) {
	if strings.TrimSpace(orgID) == "" || strings.TrimSpace(c.RunID) == "" || strings.TrimSpace(c.Fingerprint) == "" {
		return nil, errors.New("org_id, run_id, and fingerprint are required")
	}
	if c.Steps == nil {
		c.Steps = []OrchestratorChainStep{}
	}
	if c.Prerequisites == nil {
		c.Prerequisites = []map[string]any{}
	}
	if c.MissingLinks == nil {
		c.MissingLinks = []map[string]any{}
	}
	if c.Evaluation == nil {
		c.Evaluation = map[string]any{}
	}
	if c.EvidenceRefs == nil {
		c.EvidenceRefs = []map[string]any{}
	}
	scopeID := strings.TrimSpace(c.ScopeID)
	row := s.Pool.QueryRow(ctx, `
		INSERT INTO orchestrator_chains
			(org_id, scope_id, scope_key, run_id, fingerprint, title, thesis, summary, severity,
			 impact_score, confidence, status, entry_node_id, impact_node_id, steps,
			 prerequisites, missing_links, evaluation, input_digest, evidence_refs)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4::uuid, $5, $6, $7, $8, $9,
			$10, $11, $12, NULLIF($13,'')::uuid, NULLIF($14,'')::uuid, $15::jsonb,
			$16::jsonb, $17::jsonb, $18::jsonb, $19, $20::jsonb)
		ON CONFLICT (run_id, fingerprint) DO UPDATE SET
			title=EXCLUDED.title, thesis=EXCLUDED.thesis, summary=EXCLUDED.summary,
			severity=EXCLUDED.severity, impact_score=EXCLUDED.impact_score,
			confidence=EXCLUDED.confidence, status=EXCLUDED.status,
			entry_node_id=EXCLUDED.entry_node_id, impact_node_id=EXCLUDED.impact_node_id,
			steps=EXCLUDED.steps, prerequisites=EXCLUDED.prerequisites,
			missing_links=EXCLUDED.missing_links, evaluation=EXCLUDED.evaluation,
			input_digest=EXCLUDED.input_digest, evidence_refs=EXCLUDED.evidence_refs,
			updated_at=now()
		RETURNING `+orchestratorChainColumns,
		orgID, scopeID, chainScopeKey(scopeID), strings.TrimSpace(c.RunID),
		strings.TrimSpace(c.Fingerprint), strings.TrimSpace(c.Title), strings.TrimSpace(c.Thesis),
		strings.TrimSpace(c.Summary), NormalizeOrchestratorSeverity(c.Severity),
		clampOrchestratorInt(c.ImpactScore, 0, 100), clampOrchestratorInt(c.Confidence, 0, 100),
		normalizeChainStatus(c.Status), strings.TrimSpace(c.EntryNodeID), strings.TrimSpace(c.ImpactNodeID),
		marshalJSON(c.Steps, "[]"), marshalJSON(c.Prerequisites, "[]"),
		marshalJSON(c.MissingLinks, "[]"), marshalJSON(c.Evaluation, "{}"),
		strings.TrimSpace(c.InputDigest), marshalJSON(c.EvidenceRefs, "[]"))
	return scanOrchestratorChain(row)
}

func normalizeChainStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "partially_validated", "validated", "rejected", "inconclusive":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return "candidate"
	}
}

// GetOrchestratorChain loads one chain for an org.
func (s *Store) GetOrchestratorChain(ctx context.Context, orgID, id string) (*OrchestratorChain, error) {
	c, err := scanOrchestratorChain(s.Pool.QueryRow(ctx,
		`SELECT `+orchestratorChainColumns+` FROM orchestrator_chains
		 WHERE org_id=$1::uuid AND id::text=$2`, orgID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrOrchestratorNotFound
	}
	return c, err
}

// ListOrchestratorChains lists evaluated chains newest/most impactful first.
func (s *Store) ListOrchestratorChains(ctx context.Context, f OrchestratorChainFilter) ([]OrchestratorChain, int64, error) {
	if strings.TrimSpace(f.OrgID) == "" {
		return nil, 0, errors.New("org_id is required")
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	args := []any{f.OrgID}
	where := []string{"org_id=$1::uuid"}
	if id := strings.TrimSpace(f.RunID); id != "" {
		args = append(args, id)
		where = append(where, fmt.Sprintf("run_id=$%d::uuid", len(args)))
	}
	if id := strings.TrimSpace(f.ScopeID); id != "" {
		args = append(args, id)
		where = append(where, fmt.Sprintf("scope_id=$%d::uuid", len(args)))
	}
	if status := strings.ToLower(strings.TrimSpace(f.Status)); status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM orchestrator_chains`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.Pool.Query(ctx, `SELECT `+orchestratorChainColumns+` FROM orchestrator_chains`+whereSQL+
		fmt.Sprintf(` ORDER BY impact_score DESC, confidence DESC, created_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]OrchestratorChain, 0)
	for rows.Next() {
		c, err := scanOrchestratorChain(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *c)
	}
	return out, total, rows.Err()
}
