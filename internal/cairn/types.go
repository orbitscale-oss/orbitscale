package cairn

// ProjectReason is Cairn's project-level reasoning lease. It is coordination
// state, not a graph fact.
type ProjectReason struct {
	Worker          string `json:"worker"`
	Trigger         string `json:"trigger"`
	StartedAt       string `json:"started_at"`
	LastHeartbeatAt string `json:"last_heartbeat_at"`
}

// ProjectMeta is the project header returned by Cairn.
type ProjectMeta struct {
	ID               string         `json:"id"`
	Title            string         `json:"title"`
	Status           string         `json:"status"`
	BootstrapEnabled bool           `json:"bootstrap_enabled"`
	CreatedAt        string         `json:"created_at"`
	Reason           *ProjectReason `json:"reason,omitempty"`
}

// ProjectSummary is one row from Cairn's project list.
type ProjectSummary struct {
	ProjectMeta
	FactCount            int `json:"fact_count"`
	IntentCount          int `json:"intent_count"`
	WorkingIntentCount   int `json:"working_intent_count"`
	UnclaimedIntentCount int `json:"unclaimed_intent_count"`
	HintCount            int `json:"hint_count"`
}

// Fact is a confirmed, append-only result written to Cairn's fact graph.
type Fact struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

// Intent is one declared exploration edge in Cairn's fact graph.
type Intent struct {
	ID              string   `json:"id"`
	From            []string `json:"from"`
	To              *string  `json:"to"`
	Description     string   `json:"description"`
	Creator         string   `json:"creator"`
	Worker          *string  `json:"worker"`
	LastHeartbeatAt *string  `json:"last_heartbeat_at"`
	CreatedAt       string   `json:"created_at"`
	ConcludedAt     *string  `json:"concluded_at"`
}

// Hint is project-level human or agent guidance outside the fact graph.
type Hint struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Creator   string `json:"creator"`
	CreatedAt string `json:"created_at"`
}

// ProjectDetail is Cairn's complete project graph.
type ProjectDetail struct {
	Project ProjectMeta `json:"project"`
	Facts   []Fact      `json:"facts"`
	Intents []Intent    `json:"intents"`
	Hints   []Hint      `json:"hints"`
}

// HintInput is human guidance supplied when a project is created or extended.
type HintInput struct {
	Content string `json:"content"`
	Creator string `json:"creator"`
}

// CreateProjectRequest creates one Cairn project. Cairn supplies generated
// fact and intent IDs; Orbitscale never invents graph content.
type CreateProjectRequest struct {
	Title            string      `json:"title"`
	Origin           string      `json:"origin"`
	Goal             string      `json:"goal"`
	BootstrapEnabled *bool       `json:"bootstrap_enabled,omitempty"`
	Hints            []HintInput `json:"hints,omitempty"`
}

// CreateHintRequest appends a hint to an existing project.
type CreateHintRequest struct {
	Content string `json:"content"`
	Creator string `json:"creator"`
}

// Settings are Cairn's global lease timeouts, in seconds.
type Settings struct {
	IntentTimeout int `json:"intent_timeout"`
	ReasonTimeout int `json:"reason_timeout"`
}

// UpdateTitleRequest renames a project without changing its graph or status.
type UpdateTitleRequest struct {
	Title string `json:"title"`
}

// CompleteProjectRequest records a completion edge from confirmed facts to the
// project goal.
type CompleteProjectRequest struct {
	From        []string `json:"from"`
	Description string   `json:"description"`
	Worker      string   `json:"worker"`
}

// ReopenProjectRequest reverses a completion after external feedback and adds
// that feedback as a new confirmed fact.
type ReopenProjectRequest struct {
	Description string `json:"description"`
	Creator     string `json:"creator"`
}

// ReopenResult is Cairn's atomic correction response.
type ReopenResult struct {
	Project ProjectMeta `json:"project"`
	Fact    Fact        `json:"fact"`
	Intent  Intent      `json:"intent"`
}

// ReasonClaimRequest claims a project reasoning lease for a dispatcher worker.
type ReasonClaimRequest struct {
	Worker  string `json:"worker"`
	Trigger string `json:"trigger"`
}

// HeartbeatRequest renews or releases an intent/reason lease.
type HeartbeatRequest struct {
	Worker string `json:"worker"`
}

// CreateIntentRequest declares an exploration edge from existing facts.
type CreateIntentRequest struct {
	From        []string `json:"from"`
	Description string   `json:"description"`
	Creator     string   `json:"creator"`
	Worker      *string  `json:"worker,omitempty"`
}

// ConcludeRequest closes an intent with a new confirmed fact.
type ConcludeRequest struct {
	Worker      string `json:"worker"`
	Description string `json:"description"`
}

// ConcludeResult is Cairn's atomic intent conclusion response.
type ConcludeResult struct {
	Fact   Fact   `json:"fact"`
	Intent Intent `json:"intent"`
}

// PublicIntent omits Cairn worker and creator identities because they can
// reveal dispatcher profile names. The graph shape and lifecycle remain.
type PublicIntent struct {
	ID          string   `json:"id"`
	From        []string `json:"from"`
	To          *string  `json:"to"`
	Description string   `json:"description"`
	State       string   `json:"state"`
	CreatedAt   string   `json:"created_at"`
	ConcludedAt *string  `json:"concluded_at"`
}

// PublicHint omits the author identity for the same reason.
type PublicHint struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	CreatedAt string `json:"created_at"`
}

// Asset is a literal network value found in a confirmed Cairn fact. Extraction
// is deterministic and never asks a model to invent targets or services.
type Asset struct {
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Domain     string         `json:"domain,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Port       *int           `json:"port,omitempty"`
	URL        string         `json:"url,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Finding is one Cairn fact. Cairn defines a fact as a confirmed objective
// result; Orbitscale preserves it verbatim instead of interpreting or embellishing.
type Finding struct {
	ExternalID   string         `json:"external_id"`
	Title        string         `json:"title"`
	Summary      string         `json:"summary"`
	Severity     string         `json:"severity"`
	Status       string         `json:"status"`
	Category     string         `json:"category"`
	Verification string         `json:"verification"`
	SourceFactID string         `json:"source_fact_id"`
	Data         map[string]any `json:"data,omitempty"`
}

// Usage is the generic framework ledger row. Cairn does not expose LLM token
// counters, so graph and dispatch counts are the only reported usage evidence.
type Usage struct {
	Model        string         `json:"model,omitempty"`
	Provider     string         `json:"provider,omitempty"`
	Requests     int64          `json:"requests"`
	InputTokens  int64          `json:"input_tokens"`
	OutputTokens int64          `json:"output_tokens"`
	TotalTokens  int64          `json:"total_tokens"`
	CostUSD      float64        `json:"cost_usd"`
	Data         map[string]any `json:"data,omitempty"`
}

// PublicProject is the user-safe project graph projection.
type PublicProject struct {
	ID               string         `json:"id"`
	Title            string         `json:"title"`
	Status           string         `json:"status"`
	BootstrapEnabled bool           `json:"bootstrap_enabled"`
	CreatedAt        string         `json:"created_at"`
	Reasoning        bool           `json:"reasoning"`
	Facts            []Fact         `json:"facts"`
	Intents          []PublicIntent `json:"intents"`
	Hints            []PublicHint   `json:"hints"`
}

// PublicProjectDetail returns a redacted graph without protocol actor labels.
func PublicProjectDetail(detail *ProjectDetail) PublicProject {
	if detail == nil {
		return PublicProject{}
	}
	out := PublicProject{
		ID: detail.Project.ID, Title: detail.Project.Title,
		Status: detail.Project.Status, BootstrapEnabled: detail.Project.BootstrapEnabled,
		CreatedAt: detail.Project.CreatedAt, Reasoning: detail.Project.Reason != nil,
		Facts:   append([]Fact(nil), detail.Facts...),
		Intents: make([]PublicIntent, 0, len(detail.Intents)),
		Hints:   make([]PublicHint, 0, len(detail.Hints)),
	}
	for _, intent := range detail.Intents {
		state := "unclaimed"
		if intent.To != nil {
			state = "concluded"
		} else if intent.Worker != nil && *intent.Worker != "" {
			state = "working"
		}
		out.Intents = append(out.Intents, PublicIntent{
			ID: intent.ID, From: append([]string(nil), intent.From...), To: intent.To,
			Description: intent.Description, State: state, CreatedAt: intent.CreatedAt,
			ConcludedAt: intent.ConcludedAt,
		})
	}
	for _, hint := range detail.Hints {
		out.Hints = append(out.Hints, PublicHint{
			ID: hint.ID, Content: hint.Content, CreatedAt: hint.CreatedAt,
		})
	}
	return out
}
