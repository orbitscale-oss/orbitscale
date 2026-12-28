package pentagi

import (
	"encoding/json"
	"time"
)

// CreateFlowRequest is the stable subset of POST /api/v1/flows.
type CreateFlowRequest struct {
	Input       string         `json:"input"`
	Provider    string         `json:"provider"`
	Functions   map[string]any `json:"functions,omitempty"`
	ResourceIDs []uint64       `json:"resource_ids,omitempty"`
}

// CreateAssistantRequest starts an assistant flow. Passing flowID "0" to the
// REST endpoint creates both the flow and assistant in one upstream operation.
type CreateAssistantRequest struct {
	Input       string         `json:"input"`
	Provider    string         `json:"provider"`
	UseAgents   bool           `json:"use_agents"`
	Functions   map[string]any `json:"functions,omitempty"`
	ResourceIDs []uint64       `json:"resource_ids,omitempty"`
}

// ControlAssistantRequest is the REST PUT payload for an assistant.
type ControlAssistantRequest struct {
	Action      string   `json:"action"`
	Input       *string  `json:"input,omitempty"`
	UseAgents   bool     `json:"use_agents,omitempty"`
	ResourceIDs []uint64 `json:"resource_ids,omitempty"`
}

// ControlRequest is the documented PUT /api/v1/flows/{id} action payload.
type ControlRequest struct {
	Action      string   `json:"action"`
	Input       *string  `json:"input,omitempty"`
	Provider    *string  `json:"provider,omitempty"`
	Name        *string  `json:"name,omitempty"`
	ResourceIDs []uint64 `json:"resource_ids,omitempty"`
	Timeout     *uint64  `json:"timeout,omitempty"`
}

// Flow is a PentAGI automation run.
type Flow struct {
	ID                int64     `json:"id"`
	Status            string    `json:"status"`
	Title             string    `json:"title"`
	Model             string    `json:"model"`
	ModelProviderName string    `json:"model_provider_name"`
	ModelProviderType string    `json:"model_provider_type"`
	Language          string    `json:"language"`
	UserID            int64     `json:"user_id"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Task is one top-level objective/run inside a flow.
type Task struct {
	ID        int64     `json:"id"`
	Status    string    `json:"status"`
	Title     string    `json:"title"`
	Input     string    `json:"input"`
	Result    string    `json:"result"`
	FlowID    int64     `json:"flow_id"`
	Subtasks  []Subtask `json:"subtasks,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Subtask is one concrete agent run under a task.
type Subtask struct {
	ID          int64     `json:"id"`
	Status      string    `json:"status"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Context     string    `json:"context"`
	Result      string    `json:"result"`
	TaskID      int64     `json:"task_id"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Asset is a normalized network observation extracted from PentAGI output.
type Asset struct {
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	IP         string         `json:"ip,omitempty"`
	Domain     string         `json:"domain,omitempty"`
	URL        string         `json:"url,omitempty"`
	Port       *int           `json:"port,omitempty"`
	Service    string         `json:"service,omitempty"`
	Evidence   string         `json:"evidence,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Finding is a normalized PentAGI security observation.
type Finding struct {
	ExternalID string         `json:"external_id"`
	Name       string         `json:"name"`
	Severity   string         `json:"severity"`
	Status     string         `json:"status"`
	Summary    string         `json:"summary"`
	Evidence   string         `json:"evidence"`
	Data       map[string]any `json:"data,omitempty"`
}

// Detail is the full task bundle returned by Orbitscale. Raw contains the complete
// framework sections so newer upstream fields are not discarded.
type Detail struct {
	Flow          Flow              `json:"flow"`
	Tasks         []Task            `json:"tasks"`
	Subtasks      []Subtask         `json:"subtasks"`
	TermLogs      []map[string]any  `json:"termlogs"`
	AgentLogs     []map[string]any  `json:"agentlogs"`
	AssistantLogs []map[string]any  `json:"assistantlogs"`
	MsgLogs       []map[string]any  `json:"msglogs"`
	SearchLogs    []map[string]any  `json:"searchlogs"`
	VecstoreLogs  []map[string]any  `json:"vecstorelogs"`
	Toolcalls     []map[string]any  `json:"toolcalls"`
	Assistants    []map[string]any  `json:"assistants"`
	Containers    []map[string]any  `json:"containers"`
	Files         []map[string]any  `json:"files"`
	Screenshots   []map[string]any  `json:"screenshots"`
	Usage         map[string]any    `json:"usage"`
	Raw           map[string]any    `json:"raw"`
	Errors        map[string]string `json:"errors,omitempty"`
	Bounded       bool              `json:"bounded,omitempty"`
}

// MarshalMap returns a copy suitable for a JSON response.
func (d Detail) MarshalMap() map[string]any {
	raw, _ := json.Marshal(d)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}
