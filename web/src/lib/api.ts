import type {
  CVEAffected, CVERecord, CVEListResponse, Host, Org, Scan, Change,
  ExposureFinding, ExposureFindingEvent, ExposureFindingPage, ExposureFindingFilters, ExposureFindingUpdate,
  IntelItem, IntelSource, IntelStats, IntelSyncRun, VulnAlert,
  SchemaResponse, Scope, SearchResponse, Session, Stats, VulnStats,
  ArtexStatus, ArtexTask, ArtexJob,
  PentagiStatus, PentagiJob,
  StrixStatus, StrixTask, StrixJob, StrixCreateInput,
  DeepsecStatus, DeepsecJob, DeepsecCreateInput,
  DeepauditStatus, DeepauditJob, DeepauditCreateInput,
  MetisStatus, MetisJob, MetisFinding, MetisCreateInput,
  CairnStatus, CairnJob, CairnProject, CairnAsset, CairnFinding, CairnUsage, CairnCreateInput,
  ShannonStatus, ShannonTask, ShannonJob, ShannonAsset, ShannonFinding,
  FrameworkUsage,
  OrchestratorRun, OrchestratorStep, OrchestratorRunEvent, OrchestratorFinding, OrchestratorFindingDetail,
  OrchestratorValidation, OrchestratorOverview, OrchestratorChain, OrchestratorOrchestration, OrchestratorOrchestrationCreate,
} from "./types";
import {
  normalizeOrgResponse, normalizeOrgs, normalizeScope, normalizeScopes, normalizeSession,
} from "./normalize";
import {
  clampDeepauditEventLimit,
  fetchAllDeepauditEvents,
  type DeepauditEventPage,
} from "./deepaudit-events";

const KEY_STORAGE = "orbitscale.apiKey";
const ORG_STORAGE = "orbitscale.activeOrg";
const API_EVENT = "orbitscale:unauthorized";
const ORG_EVENT = "orbitscale:org-changed";

type ApiErrorPayload = {
  code?: string;
  message?: string;
  hint?: string;
  position?: number;
  request_id?: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function errorPayload(value: unknown): ApiErrorPayload {
  if (!isRecord(value) || !isRecord(value.error)) return {};
  const error = value.error;
  return {
    code: typeof error.code === "string" ? error.code : undefined,
    message: typeof error.message === "string" ? error.message : undefined,
    hint: typeof error.hint === "string" ? error.hint : undefined,
    position: typeof error.position === "number" && Number.isFinite(error.position) ? error.position : undefined,
    request_id: typeof error.request_id === "string" ? error.request_id : undefined,
  };
}

export class ApiError extends Error {
  status: number;
  code: string;
  hint?: string;
  position?: number;
  requestId?: string;
  constructor(status: number, code: string, message: string, hint?: string, position?: number, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.hint = hint;
    this.position = position;
    this.requestId = requestId;
  }
}

let apiKey = typeof localStorage !== "undefined" ? localStorage.getItem(KEY_STORAGE) || "" : "";
let activeOrgID = typeof localStorage !== "undefined" ? localStorage.getItem(ORG_STORAGE) || "" : "";

export function getApiKey() { return apiKey; }
export function setApiKey(key: string) {
  apiKey = key.trim();
  if (apiKey) localStorage.setItem(KEY_STORAGE, apiKey);
  else localStorage.removeItem(KEY_STORAGE);
}
export function clearApiKey() { setApiKey(""); window.dispatchEvent(new Event(API_EVENT)); }
export function onUnauthorized(fn: () => void) {
  const handler = () => fn();
  window.addEventListener(API_EVENT, handler);
  return () => window.removeEventListener(API_EVENT, handler);
}

/** The active workspace is persisted so every API request targets the same org. */
export function getActiveOrgID() { return activeOrgID; }
export function setActiveOrgID(orgID: string) {
  const next = orgID.trim();
  if (next === activeOrgID) return;
  activeOrgID = next;
  if (next) localStorage.setItem(ORG_STORAGE, next);
  else localStorage.removeItem(ORG_STORAGE);
  window.dispatchEvent(new Event(ORG_EVENT));
}
export function onActiveOrgChange(fn: () => void) {
  const handler = () => fn();
  window.addEventListener(ORG_EVENT, handler);
  return () => window.removeEventListener(ORG_EVENT, handler);
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (apiKey) headers.set("Authorization", `Bearer ${apiKey}`);
  if (activeOrgID) headers.set("X-Orbitscale-Org", activeOrgID);
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  headers.set("Accept", "application/json");
  headers.set("X-Requested-With", "XMLHttpRequest");
  const res = await fetch(path, { credentials: "same-origin", ...init, headers });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      const parsed: unknown = JSON.parse(text);
      data = parsed;
    } catch { data = text; }
  }
  if (!res.ok) {
    const err = errorPayload(data);
    // A missing or expired session is an expected state while booting. It must
    // not revoke a valid API key supplied through the fallback login.
    if (res.status === 401 && apiKey && !path.startsWith("/v1/auth/session")) {
      apiKey = "";
      localStorage.removeItem(KEY_STORAGE);
      window.dispatchEvent(new Event(API_EVENT));
    }
    throw new ApiError(res.status, err.code || "http_error", err.message || res.statusText, err.hint, err.position, err.request_id);
  }
  // JSON response bodies are validated against the caller's declared contract.
  return data as T;
}

async function requestBlob(path: string, init: RequestInit = {}): Promise<Blob> {
  const headers = new Headers(init.headers);
  if (apiKey) headers.set("Authorization", `Bearer ${apiKey}`);
  if (activeOrgID) headers.set("X-Orbitscale-Org", activeOrgID);
  if (!headers.has("Accept")) headers.set("Accept", "application/json, text/csv, application/yaml, text/plain, */*");
  headers.set("X-Requested-With", "XMLHttpRequest");
  const res = await fetch(path, { credentials: "same-origin", ...init, headers });
  if (!res.ok) {
    const text = await res.text();
    let data: unknown = null;
    if (text) {
      try {
        const parsed: unknown = JSON.parse(text);
        data = parsed;
      } catch { data = text; }
    }
    const err = errorPayload(data);
    throw new ApiError(
      res.status,
      err.code || "http_error",
      err.message || res.statusText,
      err.hint,
    );
  }
  return res.blob();
}

async function downloadApiFile(path: string, filename: string) {
  const blob = await requestBlob(path);
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(href);
}

function qs(params: Record<string, string | number | boolean | undefined | null>) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}


function stringValue(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function finiteNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function firstArray(...values: unknown[]): unknown[] | undefined {
  for (const value of values) if (Array.isArray(value)) return value;
  return undefined;
}

function jsonValue(value: unknown): unknown {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed || !["{", "["].includes(trimmed[0])) return value;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return parsed;
  } catch {
    return value;
  }
}

function numberValue(...values: unknown[]): number {
  for (const value of values) {
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string" && value.trim() !== "" && Number.isFinite(Number(value))) {
      return Number(value);
    }
  }
  return 0;
}

function exposureFindingFrom(row: Record<string, unknown>): ExposureFinding | null {
  const id = String(row.id ?? row.finding_id ?? "");
  if (!id) return null;
  return {
    id,
    org_id: stringValue(row.org_id),
    scope_id: stringValue(row.scope_id),
    fingerprint: String(row.fingerprint ?? ""),
    title: String(row.title ?? row.summary ?? "Untitled finding"),
    summary: stringValue(row.summary),
    severity: String(row.severity ?? "info").toLowerCase(),
    cvss: finiteNumber(row.cvss),
    cve_id: stringValue(row.cve_id),
    cwe: stringValue(row.cwe),
    kind: stringValue(row.kind),
    asset: stringValue(row.asset),
    target: stringValue(row.target),
    url: stringValue(row.url),
    status: String(row.status ?? "open"),
    validation_state: String(row.validation_state ?? "candidate"),
    confidence: numberValue(row.confidence),
    evidence: jsonValue(row.evidence),
    native: jsonValue(row.native),
    sources: jsonValue(row.sources ?? row.source_refs),
    source: stringValue(row.source),
    first_seen: stringValue(row.first_seen),
    last_seen: stringValue(row.last_seen),
    created_at: stringValue(row.created_at),
    updated_at: stringValue(row.updated_at),
  };
}

function exposureFindingRows(raw: unknown): ExposureFinding[] {
  const candidates: unknown[] = [];
  let single: Record<string, unknown> | undefined;
  if (Array.isArray(raw)) candidates.push(raw);
  if (isRecord(raw)) {
    candidates.push(raw.data, raw.findings, raw.items, raw.results);
    if (raw.id || raw.finding_id) single = raw;
    if (isRecord(raw.data)) {
      candidates.push(raw.data.data, raw.data.findings, raw.data.items, raw.data.results);
      if (raw.data.id || raw.data.finding_id) single = raw.data;
    }
  }
  const rows = firstArray(...candidates);
  if (rows) {
    return rows.flatMap((row) => {
      const finding = isRecord(row) ? exposureFindingFrom(row) : null;
      return finding ? [finding] : [];
    });
  }
  const finding = single ? exposureFindingFrom(single) : null;
  return finding ? [finding] : [];
}

function exposureFindingPage(raw: unknown, requested: { limit: number; offset: number }): ExposureFindingPage {
  const outer = isRecord(raw) ? raw : {};
  const inner = isRecord(outer.data) ? outer.data : outer;
  const page = isRecord(outer.page)
    ? outer.page
    : isRecord(inner.page)
      ? inner.page
      : {};
  const data = exposureFindingRows(raw);
  return {
    data,
    page: {
      limit: numberValue(page.limit, inner.limit, requested.limit) || requested.limit,
      offset: numberValue(page.offset, inner.offset, requested.offset),
      returned: numberValue(page.returned, inner.returned, data.length),
      total: numberValue(page.total, outer.total, inner.total, inner.count, data.length),
    },
  };
}

function exposureFindingEvents(raw: unknown): ExposureFindingEvent[] {
  const candidates: unknown[] = [];
  if (Array.isArray(raw)) candidates.push(raw);
  if (isRecord(raw)) {
    candidates.push(raw.data, raw.events, raw.items);
    if (isRecord(raw.data)) candidates.push(raw.data.events, raw.data.items);
  }
  const rows = firstArray(...candidates);
  if (!rows) return [];
  return rows.flatMap((row) => {
    if (!isRecord(row)) return [];
    const id = String(row.id ?? "");
    const findingID = String(row.exposure_finding_id ?? row.finding_id ?? "");
    if (!id || !findingID) return [];
    return [{
      id,
      org_id: stringValue(row.org_id),
      exposure_finding_id: findingID,
      kind: String(row.kind ?? row.type ?? "event"),
      from: stringValue(row.from),
      to: stringValue(row.to),
      actor: stringValue(row.actor),
      note: stringValue(row.note),
      data: jsonValue(row.data),
      created_at: String(row.created_at ?? ""),
    }];
  });
}

export const api = {
  schema: () => request<SchemaResponse>("/v1/schema"),
  stats: () => request<{ data: Stats }>("/v1/stats").then((r) => r.data),
  vulnStats: () => request<{ data: VulnStats }>("/v1/vulns/stats").then((r) => r.data),
  search: (opts: { query: string; limit?: number; cursor?: string; detail?: string; sort?: string; order?: string }) =>
    request<SearchResponse>("/v1/search", {
      method: "POST",
      body: JSON.stringify({
        query: opts.query, limit: opts.limit ?? 50, cursor: opts.cursor,
        detail: opts.detail ?? "summary", sort: opts.sort, order: opts.order,
      }),
    }),
  host: (ip: string) => request<{ data: Host }>(`/v1/hosts/${encodeURIComponent(ip)}`).then((r) => r.data),
  cves: (opts: { q?: string; severity?: string; kev?: boolean; minCVSS?: number; year?: number; years?: number[]; sort?: string; limit?: number; offset?: number }) =>
    request<CVEListResponse>(`/v1/cves${qs({
      q: opts.q, severity: opts.severity, kev: opts.kev ? "true" : undefined,
      min_cvss: opts.minCVSS, year: opts.year, years: opts.years?.join(","), sort: opts.sort,
      limit: opts.limit ?? 50, offset: opts.offset ?? 0,
    })}`),
  cve: (id: string) => request<{ data: CVERecord & { affected?: CVEAffected[] } }>(`/v1/cves/${encodeURIComponent(id)}`).then((r) => r.data),
  intel: (opts: {
    source?: string; cve?: string; exploit?: boolean; severity?: string; since?: string;
    q?: string; limit?: number; offset?: number; merged?: boolean;
  } = {}) =>
    request<{ data: IntelItem[]; page: { limit: number; offset: number; returned: number; total: number } }>(
      `/v1/intel${qs({
        source: opts.source, cve: opts.cve, exploit: opts.exploit === undefined ? undefined : String(opts.exploit),
        severity: opts.severity, since: opts.since, q: opts.q,
        limit: opts.limit ?? 50, offset: opts.offset ?? 0, merged: opts.merged ? "true" : undefined,
      })}`,
    ),
  intelItem: (id: string) => request<{ data: IntelItem }>(`/v1/intel/${encodeURIComponent(id)}`).then((r) => r.data),
  intelSources: () => request<{ data: IntelSource[] }>("/v1/intel/sources").then((r) => r.data ?? []),
  intelStats: () => request<{ data: IntelStats }>("/v1/intel/stats").then((r) => r.data),
  intelRuns: (source = "", limit = 20) =>
    request<{ data: IntelSyncRun[] }>(`/v1/intel/runs${qs({ source, limit })}`).then((r) => r.data ?? []),
  intelSync: (opts: { source?: string; mode?: "incremental" | "backfill"; wait?: boolean } = {}) =>
    request<{ data: unknown }>(`/v1/intel/sync${qs({ wait: opts.wait ? "true" : undefined })}`, {
      method: "POST", body: JSON.stringify({ source: opts.source, mode: opts.mode, wait: opts.wait }),
    }),
  createIntelSource: (body: {
    id: string;
    name: string;
    kind: string;
    category?: string;
    url: string;
    homepage?: string;
    description?: string;
    min_interval_seconds?: number;
  }) => request<{ data: IntelSource }>("/v1/intel/sources", { method: "POST", body: JSON.stringify(body) }).then((r) => r.data),
  vulnAlerts: (limit = 100) =>
    request<{ data: VulnAlert[]; meta: { unread: number } }>(`/v1/vuln-alerts?limit=${limit}`),
  resyncVulnAlerts: () =>
    request<{ data: { cves: number; alerts: number } }>("/v1/vuln-alerts/resync", { method: "POST" }),
  markVulnAlertRead: (id: string) =>
    request<{ data: { id: string; status: string } }>(`/v1/vuln-alerts/${encodeURIComponent(id)}/read`, { method: "POST" }),
  changes: (since = 0, limit = 50) => request<{ data: Change[]; next_since_id: number }>(`/v1/changes?since_id=${since}&limit=${limit}`),
  exposureFindings: async (opts: ExposureFindingFilters = {}): Promise<ExposureFindingPage> => {
    const requested = { limit: opts.limit ?? 100, offset: opts.offset ?? 0 };
    const raw = await request<unknown>(`/v1/exposure-findings${qs({ ...opts, ...requested })}`);
    return exposureFindingPage(raw, requested);
  },
  exposureFinding: async (id: string): Promise<ExposureFinding | null> => {
    const rows = exposureFindingRows(await request<unknown>(`/v1/exposure-findings/${encodeURIComponent(id)}`));
    return rows[0] ?? null;
  },
  updateExposureFinding: async (id: string, body: ExposureFindingUpdate): Promise<ExposureFinding | null> => {
    const rows = exposureFindingRows(await request<unknown>(`/v1/exposure-findings/${encodeURIComponent(id)}`, {
      method: "PATCH", body: JSON.stringify(body),
    }));
    return rows[0] ?? null;
  },
  exposureFindingEvents: async (id: string): Promise<ExposureFindingEvent[]> =>
    exposureFindingEvents(await request<unknown>(`/v1/exposure-findings/${encodeURIComponent(id)}/events`)),
  scans: () => request<{ data: Scan[] }>("/v1/scans?limit=50").then((r) => r.data),
  facets: (field: string, query = "", limit = 8) =>
    request<{ data: import("./types").FacetResult }>(`/v1/facets${qs({ field, q: query, limit })}`).then((r) => r.data),

  // -- authentication --------------------------------------------------------
  session: async (token?: string): Promise<Session | null> => {
    const raw = await request<unknown>(`/v1/auth/session${qs({ token })}`);
    return normalizeSession(raw);
  },
  // -- orgs and scopes -------------------------------------------------------
  orgs: async (): Promise<Org[]> => normalizeOrgs(await request<unknown>("/v1/orgs")),
  createOrg: async (name: string): Promise<Org | null> => {
    const raw = await request<unknown>("/v1/orgs", { method: "POST", body: JSON.stringify({ name: name.trim() }) });
    return normalizeOrgResponse(raw);
  },
  scopes: async (): Promise<Scope[]> => normalizeScopes(await request<unknown>("/v1/scopes")),
  createScope: async (domain: string, profile?: string): Promise<Scope | null> => {
    const body: Record<string, string> = { domain: domain.trim().toLowerCase() };
    if (profile) body.profile = profile;
    const raw = await request<unknown>("/v1/scopes", { method: "POST", body: JSON.stringify(body) });
    return normalizeScope(raw);
  },
};

// -- recorded agent traces --------------------------------------------------
export const agentTraceApi = {
  list: async (opts: { framework?: string; task_id?: string; scope_id?: string; limit?: number; offset?: number } = {}) => {
    const raw = await request<{ data?: unknown; page?: unknown }>(`/v1/agent-traces${qs({
      framework: opts.framework, task_id: opts.task_id, scope_id: opts.scope_id, limit: opts.limit ?? 20, offset: opts.offset ?? 0,
    })}`);
    return {
      data: Array.isArray(raw.data) ? raw.data : [],
      page: isRecord(raw.page) ? raw.page : {},
    };
  },
  download: (id: string, filename: string) => downloadApiFile(`/v1/agent-traces/${encodeURIComponent(id)}/download`, filename),
};

// -- ARTEX offensive-framework bridge ---------------------------------------
export const artexApi = {
  status: () => request<{ data: ArtexStatus }>("/v1/artex/status").then((r) => r.data),
  egress: () => request<{ data: { ip: string; interface?: string; id?: string } }>("/v1/frameworks/egress").then((r) => r.data),
  tasks: (opts: { status?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: ArtexJob[]; total: number }>(`/v1/artex/tasks${qs(opts)}`),
  detail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/artex/tasks/${encodeURIComponent(taskID)}/detail`)
      .then((r) => r.data),
  uiDetail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/artex/tasks/${encodeURIComponent(taskID)}/detail?view=ui`)
      .then((r) => r.data),
  findings: (taskID: string, params: { limit?: number; offset?: number } = {}) =>
    request<{ data: Record<string, unknown>[]; total?: number }>(
      `/v1/artex/findings${qs({ task_id: taskID, limit: params.limit ?? 500, offset: params.offset ?? 0 })}`,
    ),
  activityDetail: (taskID: string, seq: string) =>
    request<{ data: { detail?: string } }>(`/v1/artex/tasks/${encodeURIComponent(taskID)}/activity/${encodeURIComponent(seq)}`)
      .then((r) => r.data),
  history: (taskID: string, session: string, opts: { before?: number; limit?: number } = {}) =>
    request<{ data: { items?: unknown[]; snapshot_cursor?: number; earliest_cursor?: number; has_more?: boolean } }>(
      `/v1/artex/tasks/${encodeURIComponent(taskID)}/history${qs({ session, limit: opts.limit ?? 200, before: opts.before })}`,
    ).then((r) => r.data),
  createTask: (body: {
    scope_id: string;
    name?: string;
    description?: string;
    goal?: string;
    category_id?: number;
    llm_profile_id?: number;
    llm_profile_ids?: number[];
    llm_rotate?: boolean;
    source_task_ids?: string[];
    company_ids?: number[];
    timeout_seconds?: number;
    plan_heartbeat_seconds?: number;
    plan_quiet_mode?: boolean;
    seed_first_intent?: boolean;
    coverage_enabled?: boolean;
    target_gate?: boolean;
    intercept_rules?: Record<string, unknown>[];
    credentials?: Record<string, unknown>[];
  }) =>
    request<{ data: { task: ArtexTask; job: ArtexJob } }>("/v1/artex/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (taskID: string, action: "pause" | "resume" | "resume_planning") =>
    request<{ data: Record<string, unknown> }>(`/v1/artex/tasks/${encodeURIComponent(taskID)}/control`, {
      method: "POST", body: JSON.stringify({ action }),
    }).then((r) => r.data),
};

// -- PentAGI offensive-framework bridge ------------------------------------
export const pentagiApi = {
  status: () => request<{ data: PentagiStatus }>("/v1/frameworks/pentagi/status").then((r) => r.data),
  tasks: (limit = 50, offset = 0) =>
    request<{ data: PentagiJob[]; total: number }>(`/v1/frameworks/pentagi/tasks?limit=${limit}&offset=${offset}`),
  detail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/pentagi/tasks/${encodeURIComponent(taskID)}/detail`)
      .then((r) => r.data),
  uiDetail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/pentagi/tasks/${encodeURIComponent(taskID)}/detail?view=ui`)
      .then((r) => r.data),
  findings: (taskID: string, params: { limit?: number; offset?: number } = {}) =>
    request<{ data: Record<string, unknown>[]; total?: number }>(
      `/v1/frameworks/pentagi/findings${qs({ task_id: taskID, limit: params.limit ?? 500, offset: params.offset ?? 0 })}`,
    ),
  createTask: (body: {
    scope_id: string;
    name?: string;
    goal?: string;
    instruction?: string;
    provider?: string;
    mode?: "automation" | "assistant";
    use_agents?: boolean;
    timeout_seconds?: number;
    max_tool_calls?: number;
    resource_ids?: number[];
    functions?: Record<string, unknown>;
    scope_rules?: string[];
    allow_rules?: string[];
    deny_rules?: string[];
    approval_rules?: string[];
    approval_required?: boolean;
    credentials?: Record<string, unknown>[];
  }) =>
    request<{ data: { job: PentagiJob } }>("/v1/frameworks/pentagi/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (taskID: string, body: {
    action: "stop" | "finish" | "input" | "report" | "rename";
    text?: string;
    name?: string;
    provider?: string;
    resource_ids?: number[];
    timeout?: number;
  }) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/pentagi/tasks/${encodeURIComponent(taskID)}/control`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
};

// -- Strix offensive-framework bridge --------------------------------------
export const strixApi = {
  status: () => request<{ data: StrixStatus }>("/v1/frameworks/strix/status").then((r) => r.data),
  options: () => request<{ data: Record<string, unknown> }>("/v1/frameworks/strix/options").then((r) => r.data ?? {}),
  tasks: (limit = 50) =>
    request<{ data: StrixJob[] }>(`/v1/frameworks/strix/tasks?limit=${limit}`).then((r) => r.data ?? []),
  detail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/strix/tasks/${encodeURIComponent(taskID)}`)
      .then((r) => r.data),
  uiDetail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/strix/tasks/${encodeURIComponent(taskID)}?view=ui`)
      .then((r) => r.data),
  findings: (taskID: string, params: { limit?: number; offset?: number } = {}) =>
    request<{ data: Record<string, unknown>[]; total?: number }>(
      `/v1/frameworks/strix/findings${qs({ task_id: taskID, limit: params.limit ?? 500, offset: params.offset ?? 0 })}`,
    ),
  createTask: (body: StrixCreateInput) =>
    request<{ data: { task: StrixTask; job: StrixJob } }>("/v1/frameworks/strix/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (taskID: string, action: "pause" | "resume" | "cancel") =>
    request<{ data: StrixTask }>(`/v1/frameworks/strix/tasks/${encodeURIComponent(taskID)}/control`, {
      method: "POST", body: JSON.stringify({ action }),
    }).then((r) => r.data),
  steer: (taskID: string, agentID: string, message: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/strix/tasks/${encodeURIComponent(taskID)}/steer`, {
      method: "POST", body: JSON.stringify({ agent_id: agentID, message }),
    }).then((r) => r.data),
};

// -- Vercel DeepSec code scanner -------------------------------------------
type DeepsecArtifact = {
  name: string;
  path: string;
  kind?: string;
  content_type?: string;
  size?: number;
  modified_at?: string;
};

type DeepsecArtifactList = {
  artifacts?: DeepsecArtifact[];
  reports?: DeepsecArtifact[];
  exports?: DeepsecArtifact[];
  console?: Record<string, unknown>[];
};

type DeepsecReport = {
  reports?: DeepsecArtifact[];
  name?: string;
  content?: string;
  content_type?: string;
};

export type DeepsecCreateRequest = DeepsecCreateInput & {
  command?: string;
  mode?: string;
  subcommand?: string;
  timeout_seconds?: number;
  model?: string;
  agent?: string;
  [key: string]: unknown;
};

export const deepsecApi = {
  status: () => request<{ data: DeepsecStatus }>("/v1/frameworks/deepsec/status").then((r) => r.data),
  options: () => request<{ data: { repositories?: string[]; model?: string } }>("/v1/frameworks/deepsec/options").then((r) => r.data ?? {}),
  tasks: (limit = 50) =>
    request<{ data: DeepsecJob[] }>(`/v1/frameworks/deepsec/tasks?limit=${limit}`).then((r) => r.data ?? []),
  detail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}`)
      .then((r) => r.data),
  addRepository: (body: { url: string; branch?: string }) =>
    request<{ data: { name: string; repository: string } }>("/v1/frameworks/deepsec/repositories", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  createTask: (body: DeepsecCreateRequest) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>("/v1/frameworks/deepsec/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  stop: (taskID: string) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/stop`, {
      method: "POST",
    }).then((r) => r.data),
  resume: (taskID: string) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/resume`, {
      method: "POST",
    }).then((r) => r.data),
  retry: (taskID: string, body: Record<string, unknown> = {}) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/retry`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  command: (taskID: string, body: Record<string, unknown>) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/commands`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  exportTask: (taskID: string, body: Record<string, unknown> = {}) =>
    request<{ data: { task: DeepsecJob; job: DeepsecJob } }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/export`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  artifacts: (taskID: string) =>
    request<{ data: DeepsecArtifactList }>(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/artifacts`)
      .then((r) => r.data ?? {}),
  report: (taskID: string, format?: string) =>
    request<{ data: DeepsecReport }>(
      `/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/report${format ? `?format=${encodeURIComponent(format)}` : ""}`,
    ).then((r) => r.data ?? {}),
  artifactBlob: (taskID: string, path: string) => {
    const encoded = path.split("/").map(encodeURIComponent).join("/");
    return requestBlob(`/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/artifacts/${encoded}?download=1`);
  },
  downloadArtifact: async (taskID: string, path: string) => {
    const encoded = path.split("/").map(encodeURIComponent).join("/");
    await downloadApiFile(
      `/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskID)}/artifacts/${encoded}?download=1`,
      path.split("/").pop() || "artifact",
    );
  },
};

// -- Code-review frameworks: DeepAudit, Metis ----------------------------
type CodeReviewApiConfig = {
  framework: "deepaudit" | "metis";
};

function makeCodeReviewApi<
  TStatus extends { configured: boolean; reachable: boolean },
  TJob extends { id: string; status: string },
  TFinding extends Record<string, unknown>,
  TCreate extends Record<string, unknown>,
>({ framework }: CodeReviewApiConfig) {
  const base = `/v1/frameworks/${framework}`;
  const taskPath = (taskID: string) => `${base}/tasks/${encodeURIComponent(taskID)}`;

  return {
    status: () => request<{ data: TStatus }>(`${base}/status`).then((r) => r.data),
    options: () => request<{ data: Record<string, unknown> }>(`${base}/options`).then((r) => r.data ?? {}),
    tasks: (opts: number | { status?: string; scope_id?: string; limit?: number; offset?: number } = {}) => {
      const params = typeof opts === "number" ? { limit: opts } : opts;
      return request<{ data: TJob[]; total?: number }>(`${base}/tasks${qs(params)}`).then((r) => r.data ?? []);
    },
    detail: (taskID: string) =>
      request<{ data: Record<string, unknown> }>(taskPath(taskID)).then((r) => r.data ?? {}),
    createTask: (body: TCreate) =>
      request<{
        data: {
          job: { task_id: string; id?: string; [key: string]: unknown };
          task?: { id?: string; task_id?: string; [key: string]: unknown };
          [key: string]: unknown;
        };
      }>(`${base}/tasks`, {
        method: "POST", body: JSON.stringify(body),
      }).then((r) => r.data),
    addRepository: (body: { url: string; branch?: string; [key: string]: unknown }) =>
      request<{ data: { name?: string; repository?: string; [key: string]: unknown } }>(`${base}/repositories`, {
        method: "POST", body: JSON.stringify(body),
      }).then((r) => r.data),
    control: (
      taskID: string,
      action: "stop" | "cancel" | "resume" | "retry" | string,
      opts: Record<string, unknown> = {},
    ) =>
      request<{ data: Record<string, unknown> }>(`${taskPath(taskID)}/control`, {
        method: "POST", body: JSON.stringify({ action, ...opts }),
      }).then((r) => r.data),
    syncTask: (taskID: string) =>
      request<{ data: { assets?: number; findings?: number; [key: string]: unknown } }>(`${taskPath(taskID)}/sync`, {
        method: "POST",
      }).then((r) => r.data),
    events: (taskID: string, opts: { after?: number; limit?: number; offset?: number } = {}) =>
      request<{ data: Record<string, unknown>[]; total?: number }>(`${taskPath(taskID)}/events${qs(opts)}`),
    findings: (
      taskID: string,
      opts: { severity?: string; status?: string; q?: string; limit?: number; offset?: number } = {},
    ) =>
      request<{ data: TFinding[]; total?: number }>(`${taskPath(taskID)}/findings${qs(opts)}`),
  };
}

type DeepauditRow = Record<string, unknown>;
type DeepauditList = { data: DeepauditRow[]; total?: number };

function isDeepauditRow(item: unknown): item is DeepauditRow {
  return Boolean(item) && typeof item === "object" && !Array.isArray(item);
}

function deepauditRows(raw: unknown, keys: string[]): DeepauditRow[] {
  if (Array.isArray(raw)) {
    return raw.filter(isDeepauditRow);
  }
  if (isRecord(raw)) {
    for (const key of keys) {
      if (Array.isArray(raw[key])) return deepauditRows(raw[key], keys);
    }
  }
  return [];
}

function deepauditList(raw: unknown, keys: string[]): DeepauditList {
  const rows = deepauditRows(raw, keys);
  const totalValue = isRecord(raw) ? raw.total : undefined;
  const total = typeof totalValue === "number" ? totalValue : undefined;
  return total === undefined ? { data: rows } : { data: rows, total };
}

function deepauditTask(row: DeepauditRow): DeepauditJob {
  return {
    ...row,
    id: String(row.id ?? row.task_id ?? row.job_id ?? ""),
    status: String(row.status ?? ""),
  };
}

const deepauditBase = "/v1/frameworks/deepaudit";
const deepauditTaskPath = (taskID: string) => `${deepauditBase}/tasks/${encodeURIComponent(taskID)}`;

type DeepauditEventOpts = {
  after?: number;
  after_sequence?: number;
  before?: number;
  before_sequence?: number;
  limit?: number;
  offset?: number;
};

async function fetchDeepauditEventPage(
  taskID: string,
  opts: DeepauditEventOpts = {},
): Promise<DeepauditEventPage> {
  const params: Record<string, string | number | boolean | undefined | null> = { ...opts };
  if (params.limit !== undefined && params.limit !== null) {
    params.limit = clampDeepauditEventLimit(params.limit);
  }
  if (params.after_sequence === undefined && params.after !== undefined) {
    params.after_sequence = params.after;
  }
  delete params.after;
  if (params.before_sequence === undefined && params.before !== undefined) {
    params.before_sequence = params.before;
  }
  delete params.before;
  const response = await request<{ data: unknown }>(`${deepauditTaskPath(taskID)}/events${qs(params)}`);
  return deepauditList(response.data, ["events", "items"]);
}

/** DeepAudit API client. Kept separate from the generic shared helper so the
 * task list, events, and findings envelopes are normalized for the UI. */
export const deepauditApi = {
  status: () => request<{ data: DeepauditStatus }>(`${deepauditBase}/status`).then((r) => r.data),
  options: () => request<{ data: Record<string, unknown> }>(`${deepauditBase}/options`).then((r) => r.data ?? {}),
  repositories: (scopeID?: string) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories${qs({ scope_id: scopeID })}`)
      .then((r) => deepauditRows(r.data, ["repositories", "items"])),
  localRepositories: () =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/local`)
      .then((r) => deepauditRows(r.data, ["repositories", "items"])),
  addRepository: (body: Record<string, unknown>) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data ?? {}),
  createRepository: (body: Record<string, unknown>) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data ?? {}),
  uploadRepository: (form: FormData) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories/upload`, {
      method: "POST", body: form,
    }).then((r) => r.data ?? {}),
  updateRepository: (projectID: string, body: Record<string, unknown>) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}`, {
      method: "PATCH", body: JSON.stringify(body),
    }).then((r) => r.data ?? {}),
  deleteRepository: (projectID: string, permanent = false) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}${qs({ permanent: permanent ? 1 : undefined })}`, {
      method: "DELETE",
    }).then((r) => r.data ?? {}),
  repository: (projectID: string) =>
    request<{ data: DeepauditRow }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}`).then((r) => r.data ?? {}),
  repositoryFiles: (projectID: string, params: Record<string, string | number | undefined> = {}) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/files${qs(params)}`).then((r) => r.data),
  repositoryBranches: (projectID: string) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/branches`).then((r) => r.data),
  repositoryZipInfo: (projectID: string) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/zip`).then((r) => r.data),
  uploadRepositoryZip: (projectID: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/zip`, {
      method: "POST", body: form,
    }).then((r) => r.data);
  },
  deleteRepositoryZip: (projectID: string) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/zip`, { method: "DELETE" }).then((r) => r.data),
  scanRepository: (projectID: string, body: Record<string, unknown>) =>
    request<{ data: unknown }>(`${deepauditBase}/repositories/${encodeURIComponent(projectID)}/scan`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  tasks: (opts: number | { status?: string; scope_id?: string; limit?: number; offset?: number } = {}) => {
    const params = typeof opts === "number" ? { limit: opts } : opts;
    return request<{ data: unknown }>(`${deepauditBase}/tasks${qs(params)}`)
      .then((r) => deepauditRows(r.data, ["tasks", "jobs"]).map(deepauditTask));
  },
  detail: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(deepauditTaskPath(taskID)).then((r) => r.data ?? {}),
  createTask: (body: DeepauditCreateInput) =>
    request<{ data: Record<string, unknown> }>(`${deepauditBase}/tasks`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (
    taskID: string,
    action: "start" | "stop" | "cancel" | "resume" | "retry" | string,
    opts: Record<string, unknown> = {},
  ) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/control`, {
      method: "POST", body: JSON.stringify({ action, ...opts }),
    }).then((r) => r.data),
  start: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/start`, { method: "POST" }).then((r) => r.data),
  stop: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/stop`, { method: "POST" }).then((r) => r.data),
  cancel: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/cancel`, { method: "POST" }).then((r) => r.data),
  resume: (taskID: string, body?: Record<string, unknown>) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/resume`, {
      method: "POST", body: body ? JSON.stringify(body) : undefined,
    }).then((r) => r.data),
  retry: (taskID: string, body: Record<string, unknown> = {}) =>
    request<{ data: Record<string, unknown> }>(`${deepauditTaskPath(taskID)}/retry`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  syncTask: (taskID: string) =>
    request<{ data: { assets?: number; findings?: number; [key: string]: unknown } }>(`${deepauditTaskPath(taskID)}/sync`, {
      method: "POST",
    }).then((r) => r.data),
  remove: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(deepauditTaskPath(taskID), { method: "DELETE" }).then((r) => r.data),
  events: (taskID: string, opts: DeepauditEventOpts = {}) =>
    fetchDeepauditEventPage(taskID, opts),
  allEvents: (taskID: string) =>
    fetchAllDeepauditEvents((opts) => fetchDeepauditEventPage(taskID, opts)),
  findings: (
    taskID: string,
    opts: { severity?: string; status?: string; q?: string; search?: string; limit?: number; offset?: number } = {},
  ) =>
    request<{ data: unknown }>(`${deepauditTaskPath(taskID)}/findings${qs(opts)}`)
      .then((r) => deepauditList(r.data, ["findings", "items"])),
  finding: (taskID: string, findingID: string) =>
    request<{ data: DeepauditRow }>(`${deepauditTaskPath(taskID)}/findings/${encodeURIComponent(findingID)}`)
      .then((r) => r.data ?? {}),
  updateFinding: (taskID: string, findingID: string, statusOrBody: string | Record<string, unknown>) =>
    request<{ data: DeepauditRow }>(`${deepauditTaskPath(taskID)}/findings/${encodeURIComponent(findingID)}`, {
      method: "PATCH",
      body: JSON.stringify(typeof statusOrBody === "string" ? { status: statusOrBody } : statusOrBody),
    }).then((r) => r.data ?? {}),
  assets: (
    taskID: string,
    opts: { type?: string; q?: string; search?: string; limit?: number; offset?: number } = {},
  ) =>
    request<{ data: unknown }>(`${deepauditTaskPath(taskID)}/assets${qs(opts)}`)
      .then((r) => deepauditList(r.data, ["assets", "asset_list", "items"])),
  taskAssets: (
    taskID: string,
    opts: { type?: string; q?: string; search?: string; limit?: number; offset?: number } = {},
  ) =>
    request<{ data: unknown }>(`${deepauditTaskPath(taskID)}/assets${qs(opts)}`)
      .then((r) => deepauditList(r.data, ["assets", "asset_list", "items"])),
  globalAssets: (opts: { scope_id?: string; project_id?: string; type?: string; search?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: unknown }>(`${deepauditBase}/assets${qs(opts)}`)
      .then((r) => deepauditList(r.data, ["assets", "asset_list", "items"])),
  globalFindings: (opts: { task_id?: string; scope_id?: string; severity?: string; status?: string; search?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: unknown }>(`${deepauditBase}/findings${qs(opts)}`)
      .then((r) => deepauditList(r.data, ["findings", "items"])),
  stream: async (
    taskID: string,
    onEvent: (event: { event: string; data: unknown; raw: string }) => void,
    signal?: AbortSignal,
  ) => {
    const headers = new Headers({ Accept: "text/event-stream", "X-Requested-With": "XMLHttpRequest" });
    if (apiKey) headers.set("Authorization", `Bearer ${apiKey}`);
    if (activeOrgID) headers.set("X-Orbitscale-Org", activeOrgID);
    const res = await fetch(`${deepauditTaskPath(taskID)}/stream`, {
      credentials: "same-origin",
      headers,
      signal,
    });
    if (!res.ok) {
      let message = res.statusText;
      try {
        const payload: unknown = await res.json();
        const err = errorPayload(payload);
        message = err.message || message;
      } catch {
        // Keep HTTP status text for non-JSON errors.
      }
      throw new ApiError(res.status, "deepaudit_stream_failed", message);
    }
    const reader = res.body?.getReader();
    if (!reader) throw new ApiError(res.status, "deepaudit_stream_failed", "streaming response is unavailable");
    const decoder = new TextDecoder();
    let buffer = "";
    const emit = (frame: string) => {
      let event = "message";
      const dataLines: string[] = [];
      for (const line of frame.split("\n")) {
        if (line.startsWith(":")) continue;
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
      }
      if (dataLines.length === 0) return;
      const raw = dataLines.join("\n");
      let data: unknown = raw;
      try {
        const parsed: unknown = JSON.parse(raw);
        data = parsed;
      } catch { /* keep raw text */ }
      onEvent({ event, data, raw });
    };
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replaceAll("\r\n", "\n");
      let boundary = buffer.indexOf("\n\n");
      while (boundary >= 0) {
        const frame = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        boundary = buffer.indexOf("\n\n");
        emit(frame);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) emit(buffer);
  },
};

const metisBase = "/v1/frameworks/metis";

export const metisApi = {
  ...makeCodeReviewApi<
    MetisStatus, MetisJob, MetisFinding, MetisCreateInput
  >({ framework: "metis" }),
  repositories: () =>
    request<{ data: string[]; total?: number }>(`${metisBase}/repositories`).then((r) => r.data ?? []),
  addRepository: (body: { url?: string; branch?: string; name?: string; path?: string }) =>
    request<{ data: { name?: string; repository?: string; [key: string]: unknown } }>(`${metisBase}/repositories`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  cancelTask: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${metisBase}/tasks/${encodeURIComponent(taskID)}/cancel`, {
      method: "POST",
    }).then((r) => r.data),
  stopTask: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${metisBase}/tasks/${encodeURIComponent(taskID)}/stop`, {
      method: "POST",
    }).then((r) => r.data),
  resumeTask: (taskID: string) =>
    request<{ data: Record<string, unknown> }>(`${metisBase}/tasks/${encodeURIComponent(taskID)}/resume`, {
      method: "POST",
    }).then((r) => r.data),
  retryTask: (taskID: string, body: Record<string, unknown> = {}) =>
    request<{ data: Record<string, unknown> }>(`${metisBase}/tasks/${encodeURIComponent(taskID)}/retry`, {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  assets: (taskID: string, opts: { type?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: Record<string, unknown>[]; total?: number }>(
      `${metisBase}/tasks/${encodeURIComponent(taskID)}/assets${qs(opts)}`,
    ),
};

// -- Cairn fact-graph framework --------------------------------------------
export const cairnApi = {
  status: () => request<{ data: CairnStatus }>("/v1/frameworks/cairn/status").then((r) => r.data),
  tasks: (opts: { status?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: CairnJob[]; total: number }>(`/v1/frameworks/cairn/tasks${qs(opts)}`),
  detail: (taskID: string) =>
    request<{
      data: {
        job: CairnJob;
        project?: CairnProject;
        assets?: CairnAsset[];
        asset_total?: number;
        findings?: CairnFinding[];
        finding_total?: number;
        usage?: CairnUsage;
        detail_error?: string;
      };
    }>(`/v1/frameworks/cairn/tasks/${encodeURIComponent(taskID)}`).then((r) => r.data),
  createTask: (body: CairnCreateInput) =>
    request<{ data: { job: CairnJob; project?: CairnProject } }>("/v1/frameworks/cairn/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (taskID: string, action: "stop" | "resume" | "complete" | "reopen", opts: { from?: string[]; description?: string } = {}) =>
    request<{ data: Record<string, unknown> }>(`/v1/frameworks/cairn/tasks/${encodeURIComponent(taskID)}/control`, {
      method: "POST", body: JSON.stringify({ action, ...opts }),
    }).then((r) => r.data),
  hint: (taskID: string, content: string) =>
    request<{ data: { id: string; created_at: string } }>(`/v1/frameworks/cairn/tasks/${encodeURIComponent(taskID)}/hint`, {
      method: "POST", body: JSON.stringify({ content }),
    }).then((r) => r.data),
  sync: () =>
    request<{ data: { jobs: number; assets: number; findings: number } }>("/v1/frameworks/cairn/sync", {
      method: "POST",
    }).then((r) => r.data),
  assets: (opts: { task_id?: string; scope_id?: string; type?: string; q?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: CairnAsset[]; total: number }>(`/v1/frameworks/cairn/assets${qs(opts)}`),
  findings: (opts: { task_id?: string; scope_id?: string; severity?: string; q?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: CairnFinding[]; total: number }>(`/v1/frameworks/cairn/findings${qs(opts)}`),
};

// -- Shannon offensive-framework bridge ------------------------------------
export const shannonApi = {
  status: () => request<{ data: ShannonStatus }>("/v1/frameworks/shannon/status").then((r) => r.data),
  options: () => request<{ data: Record<string, unknown> }>("/v1/frameworks/shannon/options").then((r) => r.data ?? {}),
  tasks: (limit = 50) =>
    request<{ data: ShannonJob[] }>(`/v1/frameworks/shannon/tasks?limit=${limit}`).then((r) => r.data ?? []),
  detail: (taskID: string) =>
    request<{
      data: {
        job: ShannonJob;
        detail: Record<string, unknown>;
        usage: FrameworkUsage | null;
        assets: ShannonAsset[];
        asset_total: number;
        findings: ShannonFinding[];
        finding_total: number;
        actions_available: boolean;
      };
    }>(
      `/v1/frameworks/shannon/tasks/${encodeURIComponent(taskID)}`,
    ).then((r) => r.data),
  createTask: (body: Record<string, unknown>) =>
    request<{ data: { task: ShannonTask; job: ShannonJob } }>("/v1/frameworks/shannon/tasks", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  control: (taskID: string, action: "cancel" | "resume" | "retry" | "fallback" | "validate_auth" | "validate_model") =>
    request<{ data: unknown }>(`/v1/frameworks/shannon/tasks/${encodeURIComponent(taskID)}/control`, {
      method: "POST", body: JSON.stringify({ action }),
    }).then((r) => r.data),
  logs: (taskID: string, agent = "") =>
    request<{ data: { workspace: string; agents: string[]; combined: string; agent?: string; agent_log?: string } }>(
      `/v1/frameworks/shannon/tasks/${encodeURIComponent(taskID)}/logs${agent ? `?agent=${encodeURIComponent(agent)}` : ""}`,
    ).then((r) => r.data),
};

// -- Orchestrator ----------------------------------------------------------
export const orchestratorApi = {
  overview: () =>
    request<{ data: OrchestratorOverview }>("/v1/orchestrator/overview").then((r) => r.data),
  runs: (opts: { limit?: number; offset?: number } = {}) =>
    request<{ data: OrchestratorRun[]; page: { limit: number; offset: number; total: number; returned: number } }>(
      `/v1/orchestrator/runs${qs(opts)}`,
    ),
  run: (id: string) =>
    request<{ data: OrchestratorRun & { steps?: OrchestratorStep[] } }>(`/v1/orchestrator/runs/${encodeURIComponent(id)}`)
      .then((r) => r.data),
  events: (id: string, opts: { after?: number; limit?: number } = {}) =>
    request<{ data: OrchestratorRunEvent[]; page: { after: number; returned: number } }>(
      `/v1/orchestrator/runs/${encodeURIComponent(id)}/events${qs(opts)}`,
    ).then((r) => r.data ?? []),
  createRun: (body: { scope_id?: string; mode?: string; options?: Record<string, unknown>; budget?: Record<string, unknown> }) =>
    request<{ data: OrchestratorRun }>("/v1/orchestrator/runs", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  stopRun: (id: string) =>
    request<{ data: OrchestratorRun }>(`/v1/orchestrator/runs/${encodeURIComponent(id)}/stop`, {
      method: "POST",
    }).then((r) => r.data),
  findings: (opts: {
    run_id?: string; scope_id?: string; severity?: string; validation_state?: string;
    status?: string; framework?: string; q?: string; limit?: number; offset?: number;
  } = {}) =>
    request<{ data: OrchestratorFinding[]; page: { limit: number; offset: number; total: number; returned: number } }>(
      `/v1/orchestrator/findings${qs(opts)}`,
    ),
  finding: (id: string) =>
    request<{ data: OrchestratorFindingDetail }>(`/v1/orchestrator/findings/${encodeURIComponent(id)}`)
      .then((r) => r.data),
  validateFinding: (id: string, force = false) =>
    request<{ data: OrchestratorValidation; exposure_finding_id?: string }>(
      `/v1/orchestrator/findings/${encodeURIComponent(id)}/validate`,
      { method: "POST", body: JSON.stringify({ force }) },
    ),
  validations: (opts: {
    run_id?: string; finding_id?: string; status?: string; verdict?: string;
    limit?: number; offset?: number;
  } = {}) =>
    request<{ data: OrchestratorValidation[]; page: { limit: number; offset: number; total: number; returned: number } }>(
      `/v1/orchestrator/validations${qs(opts)}`,
    ),
  chains: (opts: { run_id?: string; scope_id?: string; status?: string; limit?: number; offset?: number } = {}) =>
    request<{ data: OrchestratorChain[]; page: { limit: number; offset: number; total: number; returned: number } }>(
      `/v1/orchestrator/chains${qs(opts)}`,
    ),
  createOrchestration: (body: OrchestratorOrchestrationCreate) =>
    request<{ data: OrchestratorOrchestration }>("/v1/orchestrator/orchestrations", {
      method: "POST", body: JSON.stringify(body),
    }).then((r) => r.data),
  orchestration: (id: string) =>
    request<{ data: OrchestratorOrchestration }>(`/v1/orchestrator/orchestrations/${encodeURIComponent(id)}`)
      .then((r) => r.data),
  orchestrations: () =>
    request<{ data: OrchestratorOrchestration[] }>("/v1/orchestrator/orchestrations")
      .then((r) => r.data ?? []),
};
