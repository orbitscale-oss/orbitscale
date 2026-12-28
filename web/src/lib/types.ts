export type ServiceCVE = {
  id: string;
  severity?: string;
  cvss?: number;
  kev?: boolean;
  epss?: number;
  matched_by?: string;
  confidence?: number;
};

export type TLSSummary = {
  version?: string;
  cipher?: string;
  subject?: string;
  subject_cn?: string;
  issuer?: string;
  issuer_cn?: string;
  sans?: string[];
  not_before?: string;
  not_after?: string;
  serial?: string;
  sha256?: string;
  key_type?: string;
  key_bits?: number;
  self_signed?: boolean;
  expired?: boolean;
};

export type HTTPSummary = {
  url?: string;
  final_url?: string;
  status?: number;
  status_line?: string;
  title?: string;
  server?: string;
  content_type?: string;
  headers?: Record<string, string[]>;
  body_hash?: string;
  body_preview?: string;
  favicon_hash?: number;
  redirects?: string[];
};

export type Service = {
  port: number;
  transport?: string;
  state?: string;
  protocol?: string;
  product?: string;
  version?: string;
  cpe?: string;
  banner?: string;
  banner_hash?: string;
  tls?: TLSSummary;
  http?: HTTPSummary;
  ssh?: { banner?: string; product?: string; version?: string; os?: string; hassh?: string };
  favicon_hash?: number;
  jarm?: string;
  hassh?: string;
  scripts?: { id: string; output?: string; data?: Record<string, unknown> }[];
  source?: string;
  confidence?: number;
  first_seen?: string;
  last_seen?: string;
  cve_count?: number;
  cve_max_cvss?: number;
  cve_has_kev?: boolean;
  cves?: ServiceCVE[];
};

export type Host = {
  ip: string;
  hostnames?: string[];
  domains?: string[];
  country?: string;
  country_name?: string;
  region?: string;
  city?: string;
  asn?: number;
  as_name?: string;
  org?: string;
  os?: string;
  tags?: string[];
  first_seen?: string;
  last_seen?: string;
  last_scan_id?: string;
  cve_count?: number;
  cve_max_cvss?: number;
  cve_has_kev?: boolean;
  services?: Service[];
  extra?: Record<string, unknown>;
};

export type Page = {
  limit: number;
  returned: number;
  total: number;
  next_cursor?: string;
};

export type SearchResponse = {
  data: Host[];
  page: Page;
  query: { query: string; took_ms?: number };
  hints?: string[];
};

export type SchemaField = {
  name: string;
  scope: string;
  type: string;
  description: string;
  aliases?: string[];
  examples?: string[];
};

export type SchemaResponse = {
  version: string;
  fields: SchemaField[];
  grammar: string;
  examples: string[];
  has_values?: string[];
  facets?: string[];
  sort?: string[];
  limits?: Record<string, unknown>;
};

export type Stats = {
  hosts: number;
  services: number;
  distinct_products: number;
  distinct_countries: number;
  distinct_ports: number;
  scans: number;
  last_seen?: string;
  top_ports?: { port: number; count: number }[];
  top_products?: { value: string; count: number }[];
  top_countries?: { value: string; count: number }[];
  vulns?: VulnStats;
};

export type VulnStats = {
  cves: number;
  kev_cves: number;
  vulnerable_services: number;
  kev_services: number;
  critical_services: number;
  high_services: number;
  by_severity?: { severity: string; count: number }[];
  by_year?: { year: number; count: number }[];
  top_cves?: { id: string; severity: string; cvss: number; kev: boolean; count: number }[];
  published_min?: string;
  published_max?: string;
  last_sync?: string;
};

export type CVEAffected = {
  vendor?: string;
  product?: string;
  version?: string;
  version_start_including?: string;
  version_start_excluding?: string;
  version_end_including?: string;
  version_end_excluding?: string;
  criteria?: string;
};

export type CVERecord = {
  id: string;
  description?: string;
  published?: string;
  modified?: string;
  cvss_score?: number;
  severity?: string;
  cvss_vector?: string;
  cwe?: string[];
  references?: { url: string; source?: string; tags?: string[] }[];
  affected?: CVEAffected[];
  kev?: boolean;
  kev_added?: string;
  kev_due?: string;
  epss?: number;
  epss_percentile?: number;
  source?: string;
  affected_count?: number;
  service_count?: number;
  host_count?: number;
};

export type CVEListResponse = {
  data: CVERecord[];
  page: { limit: number; offset: number; total: number; returned: number };
  facets?: { years?: { year: number; count: number }[] };
};

export type ScanProgress = {
  total: number;
  hosts_total: number;
  pending: number;
  leased: number;
  done: number;
  failed: number;
  hosts_seen: number;
  services: number;
};

export type Scan = {
  id: string;
  name?: string;
  targets: string[];
  ports?: number[];
  modules?: string[];
  status: "running" | "completed" | "failed" | "cancelled" | string;
  options?: Record<string, unknown>;
  created_by?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  error?: string;
  progress: ScanProgress;
};

export type FacetResult = {
  field: string;
  scope: "host" | "service" | string;
  values: { value: string | number; count: number }[];
};

export type Org = {
  id: string;
  name: string;
  slug?: string;
  created_at?: string;
  suspended?: boolean;
};

export type Session = {
  authenticated: boolean;
  auth_method?: "api_key" | string;
  org?: Org;
  orgs: Org[];
  api_key?: { id: string; name: string; scopes?: string[]; org_id?: string };
};

export type ScopeStatus =
  | "pending"
  | "verifying"
  | "verified"
  | "failed"
  | "expired"
  | "suspended"
  | string;

export type ScopeVerification = {
  method: "dns_txt" | "http" | string;
  txt_name: string;
  txt_value: string;
  http_url: string;
  http_body: string;
  last_checked_at?: string;
  verified_at?: string;
  expires_at?: string;
  error?: string;
  attempts?: number;
};

export type Scope = {
  id: string;
  org_id?: string;
  kind?: string;
  value?: string;
  domain: string;
  status: ScopeStatus;
  profile?: string;
  schedule?: string;
  enabled?: boolean;
  max_assets?: number;
  ports?: number[];
  last_checkup_at?: string;
  next_checkup_at?: string;
  created_at?: string;
  verified_at?: string;
  expires_at?: string;
  last_checked_at?: string;
  verification: ScopeVerification;
};


export type ArtexStatus = {
  configured: boolean;
  url?: string;
  reachable: boolean;
  error?: string;
};

export type ArtexTask = {
  id: string;
  name?: string;
  description?: string;
  goal?: string;
  status: string;
  created_at?: string;
  completed_at?: string;
};

export type ArtexJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  description: string;
  goal: string;
  status: string;
  last_error?: string;
  last_synced_at?: string;
  created_at: string;
  updated_at: string;
  task?: ArtexTask;
};


// -- PentAGI offensive-framework bridge ------------------------------------
export type PentagiStatus = {
  configured: boolean;
  reachable: boolean;
  provider?: string;
  default_model?: string;
  fallback_model?: string;
  error?: string;
};

export type PentagiJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  name: string;
  instruction: string;
  provider: string;
  status: string;
  last_error?: string;
  options?: Record<string, unknown>;
  deadline_at?: string;
  started_at?: string;
  max_tool_calls?: number;
  last_synced_at?: string;
  created_at: string;
  updated_at: string;
};


// -- Strix offensive-framework bridge --------------------------------------
export type StrixStatus = {
  configured: boolean;
  reachable: boolean;
  error?: string;
  kill_switch?: boolean;
  blocked_reason?: string;
};

export type StrixTask = {
  id: string;
  run_name?: string;
  name?: string;
  status: string;
  targets?: string[];
  instruction?: string;
  scan_mode?: string;
  scope_mode?: string;
  diff_base?: string;
  max_budget_usd?: number;
  max_turns?: number;
  fail_on?: string;
  skills?: string[];
  timeout_seconds?: number;
  timeout_at?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  updated_at: string;
  paused?: boolean;
  exit_code?: number;
  last_error?: string;
  retry_of?: string;
  action_approvals?: boolean;
  action_approval_mode?: string;
  action_approval_timeout_seconds?: number;
  action_approval_on_timeout?: string;
};

export type StrixJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  run_name?: string;
  name: string;
  targets: string[];
  instruction: string;
  status: string;
  scan_mode: string;
  scope_mode: string;
  max_budget_usd: number;
  max_turns: number;
  timeout_seconds: number;
  last_error?: string;
  last_synced_at?: string;
  finding_counts?: Record<string, number>;
  created_at: string;
  updated_at: string;
};


export type StrixCreateInput = {
  scope_id: string;
  name?: string;
  targets?: string[];
  goal?: string;
  instruction?: string;
  scan_mode?: "quick" | "standard" | "deep";
  scope_mode?: "auto" | "diff" | "full";
  diff_base?: string;
  max_budget_usd?: number;
  max_turns?: number;
  fail_on?: "critical" | "high" | "medium" | "low" | "info";
  skills?: string[];
  timeout_seconds?: number;
  action_approvals?: boolean;
  action_approval_mode?: "auto" | "ask";
  action_approval_timeout_seconds?: number;
  action_approval_on_timeout?: "block" | "allow";
  workspace_files?: { path: string; content: string }[];
  source_repository?: string;
};

// -- Vercel DeepSec code scanner -------------------------------------------
export type DeepsecStatus = {
  configured: boolean;
  reachable: boolean;
  error?: string;
};

export type DeepsecJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  name: string;
  repository: string;
  goal: string;
  status: string;
  phase: string;
  last_error?: string;
  result_summary?: Record<string, unknown>;
  last_synced_at?: string;
  created_at: string;
  updated_at: string;
};


export type DeepsecCreateInput = {
  repository: string;
  goal?: string;
  name?: string;
};

// -- Shared code-review framework types (DeepAudit, Metis) -----------------
export type CodeReviewStatus = {
  configured: boolean;
  reachable: boolean;
  error?: string;
  kill_switch?: boolean;
  blocked_reason?: string;
  [key: string]: unknown;
};

export type CodeReviewJob = {
  id: string;
  org_id?: string;
  scope_id?: string;
  task_id?: string;
  name?: string;
  repository?: string;
  goal?: string;
  status: string;
  phase?: string;
  last_error?: string;
  result_summary?: Record<string, unknown>;
  last_synced_at?: string;
  created_at?: string;
  updated_at?: string;
  [key: string]: unknown;
};

export type CodeReviewFinding = {
  id?: string;
  external_id?: string;
  task_id?: string;
  title?: string;
  name?: string;
  vuln_class?: string;
  severity?: string;
  status?: string;
  confidence?: string;
  summary?: string;
  evidence?: string;
  recommendation?: string;
  file_path?: string;
  line_numbers?: number[];
  data?: Record<string, unknown>;
  [key: string]: unknown;
};

export type CodeReviewCreateInput = {
  repository: string;
  goal?: string;
  name?: string;
  scope_id?: string;
  [key: string]: unknown;
};

export type DeepauditStatus = CodeReviewStatus;
export type DeepauditJob = CodeReviewJob;
export type DeepauditFinding = CodeReviewFinding;
export type DeepauditCreateInput = CodeReviewCreateInput;

export type MetisStatus = CodeReviewStatus;
export type MetisJob = CodeReviewJob;
export type MetisFinding = CodeReviewFinding;
export type MetisCreateInput = CodeReviewCreateInput;

// -- Cairn fact-graph framework --------------------------------------------
export type CairnStatus = {
  configured: boolean;
  reachable: boolean;
  error?: string;
  kill_switch?: boolean;
  blocked_reason?: string;
};

export type CairnJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  name: string;
  origin: string;
  goal: string;
  bootstrap_enabled: boolean;
  status: string;
  native_status: string;
  dispatch_state: string;
  fact_count: number;
  intent_count: number;
  working_intents: number;
  unclaimed_intents: number;
  hint_count: number;
  last_error?: string;
  remote_created_at?: string;
  last_synced_at?: string;
  created_at: string;
  updated_at: string;
};

export type CairnFact = {
  id: string;
  description: string;
};

export type CairnIntent = {
  id: string;
  from: string[];
  to?: string | null;
  description: string;
  state: "working" | "unclaimed" | "concluded" | string;
  created_at: string;
  concluded_at?: string | null;
};

export type CairnHint = {
  id: string;
  content: string;
  created_at: string;
};

export type CairnProject = {
  id: string;
  title: string;
  status: string;
  bootstrap_enabled: boolean;
  created_at: string;
  reasoning: boolean;
  facts: CairnFact[];
  intents: CairnIntent[];
  hints: CairnHint[];
};

export type CairnAsset = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  external_id: string;
  type: string;
  value: string;
  domain?: string;
  ip?: string;
  port?: number;
  url?: string;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
};

export type CairnFinding = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  external_id: string;
  title: string;
  summary: string;
  severity: string;
  status: string;
  category: string;
  verification: string;
  source_fact_id: string;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
};

export type CairnUsage = {
  id: string;
  framework: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  run_id?: string;
  provider?: string;
  model?: string;
  requests: number;
  total_tokens: number;
  cost_usd: number;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
};

export type CairnCreateInput = {
  scope_id: string;
  name?: string;
  goal?: string;
  bootstrap_enabled?: boolean;
  hints?: { content: string }[];
};


// -- Shannon offensive-framework bridge ------------------------------------
export type ShannonStatus = {
  configured: boolean;
  reachable: boolean;
  error?: string;
};

export type ShannonTask = {
  id: string;
  workspace: string;
  workflow_id: string;
  model: string;
  task_queue: string;
  container_id?: string;
  target_url: string;
  repository: string;
  name: string;
  description: string;
  goal: string;
  status: string;
  phase?: string;
};

export type ShannonJob = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  workspace: string;
  workflow_id: string;
  task_queue: string;
  container_id?: string;
  name: string;
  target_url: string;
  repository: string;
  description: string;
  goal: string;
  status: string;
  temporal_status?: string;
  phase?: string;
  last_error?: string;
  options?: Record<string, unknown>;
  last_synced_at?: string;
  created_at: string;
  updated_at: string;
};

export type ShannonAsset = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  external_id: string;
  type: string;
  value: string;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
};

export type ShannonFinding = {
  id: string;
  org_id: string;
  scope_id?: string;
  task_id: string;
  external_id: string;
  title: string;
  category: string;
  severity: string;
  status: string;
  confidence: string;
  owasp: string;
  location: string;
  summary: string;
  evidence: string;
  remediation: string;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
};

// Unified token/usage ledger, shared by ARTEX, PentAGI, Strix, Shannon and
// future framework adapters. Fields not reported by a provider stay zero.
export type FrameworkUsage = {
  id: string;
  org_id: string;
  scope_id?: string;
  framework: string;
  task_id: string;
  run_id?: string;
  external_task_id?: string;
  provider?: string;
  model?: string;
  requests: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  reasoning_tokens: number;
  total_tokens: number;
  tool_calls: number;
  turns: number;
  input_cost: number;
  output_cost: number;
  cost_usd: number;
  data?: Record<string, unknown>;
  recorded_at?: string;
  first_seen?: string;
  last_seen?: string;
  created_at?: string;
  updated_at: string;
};


// -- Orchestrator ----------------------------------------------------------
export type OrchestratorRun = {
  id: string;
  org_id?: string;
  scope_id?: string;
  mode: string;
  status: string;
  stop_reason?: string;
  requested_by?: string;
  options?: Record<string, unknown>;
  budget?: Record<string, unknown>;
  progress?: Record<string, unknown>;
  summary?: Record<string, unknown>;
  error?: string;
  started_at?: string | null;
  completed_at?: string | null;
  cancelled_at?: string | null;
  created_at: string;
  updated_at: string;
  steps?: OrchestratorStep[];
};

export type OrchestratorStep = {
  id: string;
  org_id?: string;
  run_id: string;
  seq: number;
  stage: string;
  title: string;
  status: string;
  detail?: string;
  stats?: Record<string, unknown>;
  error?: string;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
  updated_at: string;
};


export type OrchestratorRunEvent = {
  id: number;
  org_id?: string;
  run_id: string;
  session: string;
  worker?: string;
  kind: string;
  label?: string;
  tool?: string;
  message: string;
  is_error?: boolean;
  data?: Record<string, unknown>;
  created_at: string;
};

export type OrchestratorFindingSource = {
  observation_id?: string;
  run_id?: string;
  framework: string;
  source_kind?: string;
  task_id?: string;
  source_finding_id?: string;
  trace_id?: string;
  relation?: string;
  validation_state?: string;
  title?: string;
  severity?: string;
};

export type OrchestratorFinding = {
  id: string;
  org_id?: string;
  scope_id?: string;
  exposure_finding_id?: string;
  fingerprint: string;
  title: string;
  summary?: string;
  severity: string;
  cvss?: number;
  cve_id?: string;
  cwe?: string;
  vuln_class?: string;
  asset?: string;
  target?: string;
  url?: string;
  route?: string;
  parameter?: string;
  repository?: string;
  commit_ref?: string;
  file_path?: string;
  symbol?: string;
  package_name?: string;
  package_version?: string;
  status: string;
  validation_state: string;
  confidence: number;
  evidence?: Record<string, unknown>;
  raw_refs?: Record<string, unknown>[];
  sources?: OrchestratorFindingSource[];
  source_count?: number;
  first_seen?: string;
  last_seen?: string;
  created_at?: string;
  updated_at?: string;
};

export type OrchestratorObservation = {
  id: string;
  org_id?: string;
  run_id?: string;
  scope_id?: string;
  source_key: string;
  source_kind?: string;
  framework: string;
  task_id?: string;
  task_name?: string;
  trace_id?: string;
  source_finding_id?: string;
  title: string;
  summary?: string;
  severity: string;
  cvss?: number;
  cve_id?: string;
  cwe?: string;
  vuln_class?: string;
  asset?: string;
  target?: string;
  url?: string;
  route?: string;
  parameter?: string;
  repository?: string;
  commit_ref?: string;
  file_path?: string;
  symbol?: string;
  package_name?: string;
  package_version?: string;
  status?: string;
  validation_state: string;
  confidence: number;
  evidence?: Record<string, unknown>;
  raw_ref?: Record<string, unknown>;
  raw?: Record<string, unknown>;
  fingerprint?: string;
  aliases?: string[];
  created_at?: string;
};

export type OrchestratorValidation = {
  id: string;
  org_id?: string;
  finding_id: string;
  run_id?: string;
  scope_id?: string;
  evidence_hash: string;
  validator_version: string;
  kind: string;
  status: string;
  verdict?: string;
  summary?: string;
  evidence_check?: Record<string, unknown>;
  plan?: Record<string, unknown>;
  result?: Record<string, unknown>;
  signature?: string;
  requested_by?: string;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
  updated_at: string;
  finding_title?: string;
  finding_severity?: string;
  finding_asset?: string;
  finding_validation_state?: string;
};

export type OrchestratorOverview = {
  runs: number;
  active_runs: number;
  findings: number;
  multi_source_findings: number;
  validations: number;
  confirmed: number;
  needs_review: number;
  chains?: number;
  validated_chains?: number;
  severity: Record<string, number>;
  last_run?: OrchestratorRun;
};

export type OrchestratorChainStep = {
  order: number;
  kind: string;
  title: string;
  summary?: string;
  from_node_id?: string;
  to_node_id?: string;
  relation?: string;
  finding_ids?: string[];
  observation_ids?: string[];
  trace_id?: string;
  evidence_refs?: Record<string, unknown>[];
  state: string;
  confidence: number;
  missing_proof?: string;
};

export type OrchestratorChain = {
  id: string;
  org_id?: string;
  scope_id?: string;
  run_id: string;
  fingerprint: string;
  title: string;
  thesis?: string;
  summary?: string;
  severity: string;
  impact_score: number;
  confidence: number;
  status: string;
  entry_node_id?: string;
  impact_node_id?: string;
  steps: OrchestratorChainStep[];
  prerequisites?: Record<string, unknown>[];
  missing_links?: Record<string, unknown>[];
  evaluation?: Record<string, unknown>;
  input_digest?: string;
  evidence_refs?: Record<string, unknown>[];
  created_at: string;
  updated_at: string;
};

export type OrchestratorFindingDetail = {
  finding: OrchestratorFinding;
  observations: OrchestratorObservation[];
  validations: OrchestratorValidation[];
};
export type OrchestratorOrchestrationTask = {
  framework: string;
  task_id: string;
  title?: string;
};

export type OrchestratorOrchestrationTaskState = OrchestratorOrchestrationTask & {
  status: string;
  terminal: boolean;
  error?: string;
};

export type OrchestratorOrchestration = {
  id: string;
  org_id?: string;
  scope_id?: string;
  status: "waiting" | "validating" | "completed" | "failed" | string;
  validate_after_scan: boolean;
  tasks: OrchestratorOrchestrationTask[];
  task_states: OrchestratorOrchestrationTaskState[];
  validation_run_id?: string;
  validation_run_status?: string;
  error?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  completed_at?: string;
};

export type OrchestratorOrchestrationCreate = {
  scope_id: string;
  validate_after_scan: boolean;
  tasks: OrchestratorOrchestrationTask[];
};

export type Change = {
  id: number;
  at: string;
  type: string;
  ip?: string;
  port?: number;
  scan_id?: string;
  data?: Record<string, unknown>;
};

export type FindingStatus =
  | "open"
  | "acknowledged"
  | "resolved"
  | "accepted_risk"
  | "false_positive"
  | string;

export type ExposureFindingValidationState =
  | "candidate"
  | "confirmed"
  | "unconfirmed"
  | "needs_review"
  | "false_positive"
  | string;

export type ExposureFinding = {
  id: string;
  org_id?: string;
  scope_id?: string;
  fingerprint: string;
  title: string;
  summary?: string;
  severity: string;
  cvss?: number;
  cve_id?: string;
  cwe?: string;
  kind?: string;
  asset?: string;
  target?: string;
  url?: string;
  status: FindingStatus;
  validation_state: ExposureFindingValidationState;
  confidence: number;
  evidence?: unknown;
  native?: unknown;
  sources?: unknown;
  source?: string;
  first_seen?: string;
  last_seen?: string;
  created_at?: string;
  updated_at?: string;
};

export type ExposureFindingEvent = {
  id: string;
  org_id?: string;
  exposure_finding_id: string;
  kind: string;
  from?: string;
  to?: string;
  actor?: string;
  note?: string;
  data?: unknown;
  created_at: string;
};

export type ExposureFindingPage = {
  data: ExposureFinding[];
  page: {
    limit: number;
    offset: number;
    returned: number;
    total: number;
  };
};

export type ExposureFindingFilters = {
  source?: string;
  campaign_id?: string;
  checkup_id?: string;
  scope_id?: string;
  status?: string;
  severity?: string;
  validation_state?: string;
  q?: string;
  limit?: number;
  offset?: number;
};

export type ExposureFindingUpdate = {
  status?: FindingStatus;
  validation_state?: ExposureFindingValidationState;
  confidence?: number;
};

export type VulnAlert = {
  id: string;
  org_id: string;
  host_id: string;
  service_id: string;
  cve_id: string;
  kind: string;
  title: string;
  severity: string;
  cvss: number;
  epss: number;
  kev: boolean;
  source: string;
  detail: string;
  first_seen: string;
  last_seen: string;
  read_at?: string;
  notified_at?: string;
  host_ip?: string;
  port?: number;
  product?: string;
};

export type IntelReference = {
  url: string;
  title?: string;
  tags?: string[];
};

export type IntelItem = {
  id: string;
  org_id?: string;
  source: string;
  source_id?: string;
  url: string;
  title: string;
  summary?: string;
  published?: string;
  modified?: string;
  cve_ids: string[];
  severity?: string;
  cvss?: number;
  exploit_available: boolean;
  tags: string[];
  author?: string;
  refs: IntelReference[];
  merged_into?: string;
  first_seen?: string;
  last_seen?: string;
  related?: IntelItem[];
  catalog_cves?: string[];
  cve_resolved?: boolean;
};

export type IntelSource = {
  id: string;
  name: string;
  kind: string;
  category?: string;
  url: string;
  homepage?: string;
  description?: string;
  license?: string;
  enabled: boolean;
  min_interval_seconds: number;
  last_sync_at?: string;
  last_success_at?: string;
  last_error?: string;
  consecutive_failures: number;
  next_sync_at?: string;
  item_count: number;
  last_run?: IntelSyncRun;
};

export type IntelSyncRun = {
  id: number;
  source: string;
  mode: string;
  status: string;
  started_at: string;
  finished_at?: string;
  fetched: number;
  imported: number;
  updated: number;
  deduped: number;
  not_modified: boolean;
  error?: string;
};

export type IntelCount = { value: string; count: number };

export type IntelStats = {
  total: number;
  exploit: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  with_cve: number;
  last_24h: number;
  last_7d: number;
  sources: number;
  sync_runs: number;
  last_sync_at?: string;
  last_success_at?: string;
  by_source: IntelCount[];
  by_severity: IntelCount[];
  failing_sources: number;
  disabled_sources: number;
};
