import { request } from "./api";

type OrbverifyAnyMap = Record<string, unknown>;

const base = "/v1/frameworks/orbverify";
const taskPath = (taskID: string, suffix = "") => `${base}/tasks/${encodeURIComponent(taskID)}${suffix}`;

function tasksQuery(params: { limit?: number; offset?: number } = {}) {
  const qs = new URLSearchParams();
  if (params.limit !== undefined) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const encoded = qs.toString();
  return encoded ? `?${encoded}` : "";
}

export type OrbverifyCreateRequest = {
  scope_id: string;
  name?: string;
  goal?: string;
  frameworks?: string[];
  source_task_ids?: string[];
  min_severity?: string;
  concurrency?: number;
  timeout_seconds?: number;
  max_cost_usd?: number;
  include_exposures?: boolean;
  active_checks?: boolean;
  write_back?: boolean;
  options?: Record<string, unknown>;
};

export const orbverifyApi = {
  status: () =>
    request<{
      data: {
        configured: boolean;
        reachable: boolean;
        error?: string;
        model?: string;
        frameworks?: string[];
      };
    }>(`${base}/status`).then((r) => r.data),
  options: () => request<{ data: OrbverifyAnyMap }>(`${base}/options`).then((r) => r.data ?? {}),
  tasks: (params: { limit?: number; offset?: number } = {}) =>
    request<{ data: OrbverifyAnyMap[]; total?: number }>(`${base}/tasks${tasksQuery(params)}`).then((r) => r.data ?? []),
  createTask: (body: OrbverifyCreateRequest) =>
    request<{ data: { task: OrbverifyAnyMap; job: OrbverifyAnyMap } }>(`${base}/tasks`, {
      method: "POST",
      body: JSON.stringify(body),
    }).then((r) => r.data),
  detail: (taskID: string) => request<{ data: OrbverifyAnyMap }>(taskPath(taskID)).then((r) => r.data ?? {}),
  deleteTask: (taskID: string) => request<null>(taskPath(taskID), { method: "DELETE" }),
  stop: (taskID: string) => request<{ data: OrbverifyAnyMap }>(taskPath(taskID, "/stop"), { method: "POST" }).then((r) => r.data),
  resume: (taskID: string) => request<{ data: OrbverifyAnyMap }>(taskPath(taskID, "/resume"), { method: "POST" }).then((r) => r.data),
  retry: (taskID: string) => request<{ data: OrbverifyAnyMap }>(taskPath(taskID, "/retry"), { method: "POST" }).then((r) => r.data),
  syncTask: (taskID: string) => request<{ data: OrbverifyAnyMap }>(taskPath(taskID, "/sync"), { method: "POST" }).then((r) => r.data),
  promote: (taskID: string) =>
    request<{ data: { promoted: number; task_id: string } }>(taskPath(taskID, "/promote"), { method: "POST" }).then((r) => r.data),
  finding: (taskID: string, findingID: string) =>
    request<{ data: OrbverifyAnyMap }>(taskPath(taskID, `/findings/${encodeURIComponent(findingID)}`)).then((r) => r.data ?? {}),
  adjudicate: (taskID: string, findingID: string, body: { verdict: string; note?: string }) =>
    request<{ data: OrbverifyAnyMap }>(taskPath(taskID, `/findings/${encodeURIComponent(findingID)}/adjudicate`), {
      method: "POST",
      body: JSON.stringify(body),
    }).then((r) => r.data ?? {}),
};
