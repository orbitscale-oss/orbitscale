import type { ConsoleEvent } from "@/components/framework-sessions";

export type DeepauditEventRow = Record<string, unknown>;
export type DeepauditEventPage = { data: DeepauditEventRow[]; total?: number };
export type DeepauditMappedEvent = { session: string; event: ConsoleEvent };

export const DEEPAUDIT_EVENT_PAGE_LIMIT = 1000;

function isMap(value: unknown): value is DeepauditEventRow {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asMap(value: unknown): DeepauditEventRow {
  return isMap(value) ? value : {};
}

function humanizeLabel(value: string): string {
  const text = String(value || "").replaceAll("_", " ").replaceAll("-", " ").trim();
  if (!text) return "Event";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function scalarText(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value) && value.length === 0) return "";
  if (value && typeof value === "object" && Object.keys(value).length === 0) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function firstText(...values: unknown[]): string {
  for (const value of values) {
    const text = scalarText(value);
    if (text.trim() !== "") return text;
  }
  return "";
}

function firstString(...values: unknown[]): string {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value.trim();
    if (typeof value === "number" && Number.isFinite(value)) return String(value);
  }
  return "";
}

function numberValue(...values: unknown[]): number | undefined {
  for (const value of values) {
    if (typeof value === "number" && Number.isFinite(value)) return value;
    if (typeof value === "string" && value.trim() !== "") {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) return parsed;
    }
  }
  return undefined;
}

function stringList(...values: unknown[]): string[] {
  for (const value of values) {
    if (Array.isArray(value)) {
      const items = value.map((item) => scalarText(item).trim()).filter(Boolean);
      if (items.length > 0) return items;
    }
  }
  return [];
}

function joinParts(parts: Array<string | undefined | null>): string {
  return parts.map((part) => (part ?? "").trim()).filter(Boolean).join("\n");
}

function clampEventLimit(value: unknown, fallback = DEEPAUDIT_EVENT_PAGE_LIMIT): number {
  const parsed = typeof value === "number"
    ? value
    : typeof value === "string" && value.trim() !== ""
      ? Number(value)
      : Number.NaN;
  if (!Number.isFinite(parsed)) return fallback;
  const int = Math.trunc(parsed);
  if (int < 1) return 1;
  return Math.min(int, DEEPAUDIT_EVENT_PAGE_LIMIT);
}

export function clampDeepauditEventLimit(value: unknown, fallback = DEEPAUDIT_EVENT_PAGE_LIMIT): number {
  return clampEventLimit(value, fallback);
}

function eventRowIdentity(row: DeepauditEventRow, fallback: number): string {
  if (row.id !== undefined && row.id !== null && String(row.id).trim() !== "") {
    return `id:${String(row.id)}`;
  }
  if (row.sequence !== undefined && row.sequence !== null && String(row.sequence).trim() !== "") {
    return `seq:${String(row.sequence)}:${scalarText(row)}`;
  }
  return `idx:${fallback}`;
}

function eventRowSequence(row: DeepauditEventRow): number | undefined {
  const value = numberValue(row.sequence);
  return value === undefined ? undefined : Math.trunc(value);
}

/**
 * Fetch every DeepAudit event page using the upstream after_sequence cursor.
 * Each request stays at or below the upstream 1000 row ceiling. A one-sequence
 * overlap is intentional so duplicate legacy sequence rows at a page boundary
 * are not dropped, and rows are deduplicated by id.
 */
export async function fetchAllDeepauditEvents(
  fetchPage: (opts: { after_sequence: number; limit: number }) => Promise<DeepauditEventPage>,
  pageLimit = DEEPAUDIT_EVENT_PAGE_LIMIT,
): Promise<DeepauditEventPage> {
  const limit = clampEventLimit(pageLimit);
  const rows: DeepauditEventRow[] = [];
  const seen = new Set<string>();
  let afterSequence = 0;
  let total: number | undefined;

  while (true) {
    const page = await fetchPage({ after_sequence: afterSequence, limit });
    if (typeof page.total === "number" && Number.isFinite(page.total)) total = page.total;
    const pageRows = Array.isArray(page.data) ? page.data : [];
    if (pageRows.length === 0) break;

    let added = 0;
    for (let index = 0; index < pageRows.length; index++) {
      const row = pageRows[index];
      const key = eventRowIdentity(row, rows.length + index);
      if (seen.has(key)) continue;
      seen.add(key);
      rows.push(row);
      added++;
    }
    if (added === 0) break;

    let lastSequence: number | undefined;
    for (const row of pageRows) {
      const sequence = eventRowSequence(row);
      if (sequence === undefined) continue;
      if (lastSequence === undefined || sequence > lastSequence) lastSequence = sequence;
    }
    if (lastSequence === undefined) break;
    if (pageRows.length < limit) break;
    const nextAfter = lastSequence > 0 ? lastSequence - 1 : 0;
    if (nextAfter === afterSequence) break;
    afterSequence = nextAfter;
  }

  return total === undefined ? { data: rows } : { data: rows, total };
}

export function deepauditEvent(row: DeepauditEventRow, index: number): DeepauditMappedEvent {
  const payload = asMap(row.payload);
  const metadata = asMap(row.metadata ?? row.event_metadata);
  const artifact = asMap(payload.artifact ?? row.artifact);
  const rawType = String(row.event_type ?? row.type ?? row.kind ?? "event").toLowerCase();
  const phase = firstString(row.phase, payload.phase, metadata.phase);
  const agentRole = firstString(row.agent_role, payload.agent_role, metadata.agent_role);
  const agentId = firstString(row.agent_id, payload.agent_id, metadata.agent_id);
  const session = phase || agentRole || "task";
  const agentName = agentId || agentRole || undefined;
  const tool = firstString(row.tool_name, row.tool, payload.tool_name, payload.name, metadata.tool_name);
  const message = firstText(row.message, payload.message, metadata.message);
  const eventType = String(row.event_type ?? row.type ?? row.kind ?? "event");
  const payloadStatus = firstString(payload.status, row.status, metadata.status).toLowerCase();
  const isPayloadError = Boolean(row.is_error ?? payload.is_error ?? metadata.is_error)
    || payloadStatus === "failed"
    || payloadStatus === "error";
  const durationMs = numberValue(row.tool_duration_ms, payload.duration_ms, metadata.duration_ms);
  const timestamp = firstText(row.timestamp, row.created_at, row.at, row.time);
  const key = String(row.id ?? (row.sequence !== undefined && row.sequence !== null
    ? `seq-${String(row.sequence)}-${index}`
    : `evt-${index}`));

  let kind = "text";
  let label = humanizeLabel(eventType);
  let text = "";
  let isError = isPayloadError;
  if (tool) label = "Tool call";

  if (rawType === "thinking" || rawType === "reasoning" || rawType === "planning" || rawType === "decision") {
    kind = "thinking";
    const channel = firstString(payload.channel, metadata.channel).toLowerCase();
    if (rawType === "thinking" && channel === "reasoning") label = "Reasoning";
    else if (rawType === "thinking") label = "Thinking";
    else if (rawType === "planning") label = "Planning";
    else if (rawType === "decision") label = "Decision";
    else label = "Reasoning";
    text = firstText(payload.content, metadata.content, row.message, message);
  } else if (rawType === "tool_call" || rawType === "function_call" || rawType === "tool_batch_start") {
    if (rawType === "tool_batch_start") {
      kind = "text";
      label = "Tool batch";
      const count = numberValue(payload.count, row.count);
      text = count !== undefined ? `${count} tool ${count === 1 ? "call" : "calls"}` : message;
    } else {
      kind = "tool_use";
      label = "Tool call";
      const input = firstText(
        row.tool_input,
        payload.arguments,
        payload.input,
        payload.tool_input,
        metadata.arguments,
        metadata.tool_input,
      );
      text = input || (message && message !== tool ? message : "");
    }
  } else if (rawType === "tool_result" || rawType === "function_call_output" || rawType === "tool_error") {
    kind = rawType === "tool_error" ? "error" : "tool_result";
    isError = isError || rawType === "tool_error";
    label = isError ? "Tool error" : "Tool result";
    const output = firstText(
      row.tool_output,
      payload.output,
      payload.preview,
      payload.result,
      payload.content,
      metadata.tool_output,
      metadata.output,
    );
    const fallbackMessage = message && message !== tool ? message : "";
    text = output || fallbackMessage;
    if (text && fallbackMessage && !text.includes(fallbackMessage)) {
      // Tool result rows can carry both the tool name and a separate error note.
      if (isError && !text.includes(message)) text = joinParts([text, fallbackMessage]);
    }
  } else if (rawType === "warning") {
    kind = "warning";
    label = "Warning";
    text = firstText(message, payload.message, payload.content, metadata.content);
  } else if (rawType === "error" || rawType === "task_error" || rawType === "agent_error"
    || rawType === "sandbox_error") {
    kind = "error";
    isError = true;
    if (rawType === "agent_error") label = "Agent error";
    else if (rawType === "task_error") label = "Task error";
    else if (rawType === "sandbox_error") label = "Sandbox error";
    else label = "Error";
    text = firstText(message, payload.error, payload.message, payload.content, row.tool_output, payload.output, metadata.error);
  } else if (rawType === "agent_start") {
    kind = "agent";
    label = "Agent start";
    text = firstText(message, payload.name, agentRole);
  } else if (rawType === "agent_complete") {
    kind = "result";
    label = "Agent complete";
    text = joinParts([message, firstString(payload.status)].filter((item, at, list) => list.indexOf(item) === at));
  } else if (rawType === "task_complete") {
    kind = "result";
    label = "Task complete";
    const status = firstString(payload.status);
    const parts = [message];
    if (status && !message.toLowerCase().includes(status.toLowerCase())) parts.push(`Status: ${status}`);
    const coverage = asMap(payload.coverage);
    if (coverage.slices_total !== undefined) {
      parts.push(`Slices: ${String(coverage.slices_completed ?? 0)}/${String(coverage.slices_total)}`);
    }
    text = joinParts(parts);
  } else if (rawType === "task_start") {
    kind = "text";
    label = "Task start";
    text = firstText(message, payload.message, phase);
  } else if (rawType === "task_cancel") {
    kind = "result";
    label = "Task cancelled";
    text = firstText(message, payload.message, payload.status);
  } else if (rawType === "phase_start" || rawType === "phase_complete") {
    kind = rawType === "phase_complete" ? "result" : "text";
    label = rawType === "phase_complete" ? "Phase complete" : "Phase start";
    text = firstText(message, phase, payload.message);
  } else if (rawType === "progress") {
    kind = "text";
    label = "Progress";
    text = firstText(message, payload.message, payload.content);
  } else if (rawType === "artifact_submitted" || rawType === "slice_complete"
    || rawType === "slice_update" || rawType.startsWith("finding_")
    || rawType === "note_recorded" || rawType === "artifact") {
    kind = "artifact";
    const artifactType = firstString(payload.artifact_type, artifact.artifact_type, metadata.artifact_type);
    if (rawType === "artifact_submitted") {
      label = artifactType ? `Artifact: ${humanizeLabel(artifactType)}` : "Artifact submitted";
    } else if (rawType === "slice_complete") {
      label = "Slice complete";
    } else if (rawType === "slice_update") {
      label = "Slice update";
    } else if (rawType === "finding_new") {
      label = "Finding submitted";
    } else if (rawType === "finding_update") {
      label = "Finding updated";
    } else if (rawType === "finding_verified") {
      label = "Finding verified";
    } else if (rawType === "finding_false_positive") {
      label = "Finding false positive";
    } else if (rawType === "note_recorded") {
      label = "Note recorded";
    } else if (artifactType) {
      label = `Artifact: ${humanizeLabel(artifactType)}`;
    }

    if (rawType === "slice_update") {
      const title = firstText(payload.title, artifact.title, message);
      const priority = firstString(payload.priority, artifact.priority);
      const sliceId = firstString(payload.slice_id, artifact.slice_id);
      const files = stringList(payload.target_files, artifact.target_files);
      const header = [priority ? `[${priority}]` : "", title].filter(Boolean).join(" ");
      const meta = [sliceId ? `Slice: ${sliceId}` : "", files.length ? `Files: ${files.join(", ")}` : ""]
        .filter(Boolean)
        .join("\n");
      text = joinParts([header, meta]);
    } else {
      const title = firstText(artifact.title, payload.title, payload.finding_title);
      const severity = firstString(artifact.severity, payload.severity);
      const filePath = firstString(artifact.file_path, payload.file_path);
      const line = firstString(artifact.line_start, payload.line_start);
      const summary = firstText(
        artifact.summary,
        artifact.description,
        artifact.rationale,
        payload.summary,
        payload.description,
        payload.content,
        rawType === "artifact_submitted" ? "" : message,
      );
      const header = title
        ? joinParts([severity ? `[${severity}]` : "", title])
        : "";
      const location = filePath ? `${filePath}${line ? `:${line}` : ""}` : "";
      const artifactFallback = !summary && !header && (Object.keys(artifact).length > 0 || Object.keys(payload).length > 0)
        ? firstText(artifact, payload)
        : "";
      text = joinParts([header, location, summary, artifactFallback]);
      if (!text && message && message !== "submit_artifact") text = message;
    }
  } else if (rawType === "rag_query" || rawType === "rag_result"
    || rawType === "sandbox_start" || rawType === "sandbox_exec" || rawType === "sandbox_result") {
    kind = rawType.includes("result") ? "result" : "tool_use";
    label = humanizeLabel(rawType);
    text = firstText(payload.query, payload.content, payload.output, payload.result, message);
  } else {
    kind = isError ? "error" : rawType.includes("complete") || rawType.includes("result") ? "result" : "text";
    label = humanizeLabel(eventType);
    text = firstText(
      payload.content,
      payload.message,
      payload.output,
      payload.preview,
      payload.details,
      row.message,
      message,
    );
    if (!text && Object.keys(payload).length > 0) text = scalarText(payload);
  }

  if (!text) text = label;
  const timed = kind === "tool_use" || kind === "tool_result" || kind === "error"
    || rawType.includes("sandbox") || rawType.includes("tool");
  return {
    session,
    event: {
      key,
      ts: timestamp || undefined,
      kind,
      label,
      tool: tool || undefined,
      text,
      isError,
      agentName,
      durationMs: timed ? durationMs : undefined,
    },
  };
}

const SAST_SYNTAX_WARNING_RE = /^(semgrep|bandit|gosec|cppcheck|phpstan)\s*:\s*(?:syntax error|parse error|lexical error|could not parse)/i;
const WORKSPACE_FILE_RE = /\/workspace\/([^\s:]+)/;

export function collapseDeepauditNoise(rows: DeepauditEventRow[]): DeepauditEventRow[] {
  type Bucket = {
    tool: string;
    phase: string;
    count: number;
    files: string[];
    fileSet: Set<string>;
    firstRow: DeepauditEventRow;
    insertAt: number;
  };
  const out: DeepauditEventRow[] = [];
  const buckets = new Map<string, Bucket>();
  for (const row of rows) {
    const kind = firstString(row.event_type, row.type, row.kind).toLowerCase();
    const msg = firstString(row.message, row.label);
    const match = kind === "warning" ? msg.match(SAST_SYNTAX_WARNING_RE) : null;
    if (!match) {
      out.push(row);
      continue;
    }
    const tool = match[1].toLowerCase();
    const phase = firstString(row.phase, row.agent_role, "baseline");
    const key = `${phase}|${tool}`;
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { tool, phase, count: 0, files: [], fileSet: new Set<string>(), firstRow: row, insertAt: out.length };
      buckets.set(key, bucket);
      out.push(row);
    }
    bucket.count += 1;
    const fm = msg.match(WORKSPACE_FILE_RE);
    if (fm?.[1] && !bucket.fileSet.has(fm[1])) {
      bucket.fileSet.add(fm[1]);
      if (bucket.files.length < 3) bucket.files.push(fm[1]);
    }
  }
  for (const bucket of buckets.values()) {
    if (bucket.count <= 1) continue;
    const fileNote = bucket.fileSet.size > 0
      ? ` across ${bucket.fileSet.size} file${bucket.fileSet.size === 1 ? "" : "s"}${bucket.files.length > 0 ? ` (e.g. ${bucket.files.join(", ")})` : ""}`
      : "";
    out[bucket.insertAt] = {
      ...bucket.firstRow,
      id: `${String(bucket.firstRow.id ?? bucket.tool)}-collapsed`,
      event_type: "sast_notice",
      message: `${bucket.tool}: skipped ${bucket.count} partial-parse syntax warning(s)${fileNote} — baseline scan continued normally.`,
    };
  }
  return out;
}
