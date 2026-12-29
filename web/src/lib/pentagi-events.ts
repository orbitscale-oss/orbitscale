import type { ConsoleEvent } from "@/components/framework-sessions";
import type { JsonRecord } from "@/components/json-record";

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;

const ACTIVE_STATES = new Set(["running", "in_progress", "active", "working"]);
const FAILED_STATES = new Set(["failed", "error", "crashed", "timed_out", "timeout", "budget_exceeded", "stopped", "cancelled", "canceled"]);
const DONE_STATES = new Set(["finished", "completed", "done", "success"]);
const QUEUED_STATES = new Set(["created", "queued", "pending", "waiting", "unclaimed"]);

export function stripAnsi(value: string): string {
  return value.replace(ANSI_RE, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function textOf(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return stripAnsi(value);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return stripAnsi(JSON.stringify(value, null, 2));
  } catch {
    return String(value);
  }
}

export function isActiveRunState(status: string): boolean {
  return ACTIVE_STATES.has(status.toLowerCase());
}

export function isQueuedRunState(status: string): boolean {
  return QUEUED_STATES.has(status.toLowerCase());
}

function runPriority(status: string): number {
  const lower = status.toLowerCase();
  if (ACTIVE_STATES.has(lower)) return 0;
  if (FAILED_STATES.has(lower)) return 1;
  if (DONE_STATES.has(lower)) return 2;
  if (QUEUED_STATES.has(lower)) return 3;
  return 2;
}

function numericId(row: JsonRecord, fallback: number): number {
  const n = Number(row.id);
  return Number.isFinite(n) ? n : fallback;
}

export function sortPentagiRuns(runs: JsonRecord[]): JsonRecord[] {
  return runs
    .map((row, index) => ({ row, index }))
    .sort((a, b) => {
      const pa = runPriority(String(a.row.status ?? ""));
      const pb = runPriority(String(b.row.status ?? ""));
      if (pa !== pb) return pa - pb;
      return numericId(a.row, a.index) - numericId(b.row, b.index);
    })
    .map((item) => item.row);
}

function parseArgsObject(raw: unknown): Record<string, unknown> | null {
  if (!raw) return null;
  if (typeof raw === "object" && !Array.isArray(raw)) return raw as Record<string, unknown>;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function formatToolCallArgs(toolName: string, rawArgs: unknown): string {
  const parsed = parseArgsObject(rawArgs);
  if (!parsed) return textOf(rawArgs).trim();

  const lower = toolName.toLowerCase();
  if (lower === "terminal" || typeof parsed.input === "string") {
    const cmd = stripAnsi(String(parsed.input ?? "")).trim();
    const cwd = typeof parsed.cwd === "string" ? parsed.cwd.trim() : "";
    if (cmd) {
      return cwd && !cmd.startsWith(`cd ${cwd}`) ? `# ${cwd}\n$ ${cmd}` : `$ ${cmd}`;
    }
  }

  const lines: string[] = [];
  for (const key of ["url", "action", "query", "path", "file", "command", "question", "task", "message", "summary", "result"]) {
    const value = parsed[key];
    if (value === undefined || value === null || value === "") continue;
    const formatted = textOf(value).trim();
    if (!formatted) continue;
    lines.push(`${key}: ${formatted}`);
  }
  if (lines.length > 0) return lines.join("\n");
  return textOf(parsed).trim();
}

function rowTimestampMs(row: JsonRecord): number {
  const raw = String(row.created_at ?? row.at ?? row.timestamp ?? row.updated_at ?? "");
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : 0;
}

function kindOrder(kind: string): number {
  switch (kind) {
    case "agent": return 0;
    case "message": return 1;
    case "assistant": return 1;
    case "toolcall": return 2;
    case "search": return 3;
    case "terminal": return 4;
    default: return 5;
  }
}

function rowSubtaskKey(row: JsonRecord): string {
  const raw = row.subtask_id ?? row.run_id;
  if (raw === undefined || raw === null || raw === "") return "";
  return String(raw);
}

export function buildPentagiEvents(
  rawRows: JsonRecord[],
  options?: { subtask?: JsonRecord },
): ConsoleEvent[] {
  const rows = [...rawRows].sort((a, b) => {
    const ta = String(a.created_at ?? a.at ?? a.timestamp ?? "");
    const tb = String(b.created_at ?? b.at ?? b.timestamp ?? "");
    const cmp = ta.localeCompare(tb);
    if (cmp !== 0) return cmp;
    const ko = kindOrder(String(a.kind ?? "")) - kindOrder(String(b.kind ?? ""));
    if (ko !== 0) return ko;
    return numericId(a, 0) - numericId(b, 0);
  });

  // Track toolcall timestamps per subtask so we avoid triple-duplicating completed
  // terminal commands across msglogs + toolcalls + raw PTY termlogs.
  const toolcallTimesBySubtask = new Map<string, number[]>();
  const latestFinishedToolcallBySubtask = new Map<string, number>();
  for (const row of rows) {
    if (String(row.kind ?? "") !== "toolcall") continue;
    const sub = rowSubtaskKey(row);
    const ms = rowTimestampMs(row);
    const list = toolcallTimesBySubtask.get(sub) ?? [];
    list.push(ms);
    toolcallTimesBySubtask.set(sub, list);
    const st = String(row.status ?? "").toLowerCase();
    if (st === "finished" || st === "completed" || st === "done" || st === "failed" || st === "error") {
      const prev = latestFinishedToolcallBySubtask.get(sub) ?? 0;
      if (ms > prev) latestFinishedToolcallBySubtask.set(sub, ms);
    }
  }

  const hasNearbyToolcall = (sub: string, ms: number) => {
    const times = toolcallTimesBySubtask.get(sub);
    if (!times || times.length === 0) return false;
    if (ms === 0) return true;
    return times.some((t) => Math.abs(t - ms) <= 5_000);
  };

  const out: ConsoleEvent[] = [];

  for (let index = 0; index < rows.length; index++) {
    const row = rows[index];
    const kind = String(row.kind ?? "event");
    const sub = rowSubtaskKey(row);
    const ms = rowTimestampMs(row);
    const ts = String(row.created_at ?? row.at ?? row.timestamp ?? row.updated_at ?? "");
    const baseKey = `${kind}-${String(row.id ?? index)}`;

    if (kind === "terminal") {
      // Skip PTY echoes already covered by finished structured toolcalls; keep
      // live streaming output after the last finished toolcall or standalone streams.
      const latestFinished = latestFinishedToolcallBySubtask.get(sub);
      if (latestFinished !== undefined && ms > 0 && ms <= latestFinished + 5_000) {
        continue;
      }
      const stream = String(row.type ?? "stdout");
      const text = textOf(row.text ?? row.message ?? row.output ?? "").trim();
      if (!text) continue;
      out.push({
        key: baseKey,
        ts,
        kind: stream.toLowerCase() === "stdin" ? "tool_use" : "tool_result",
        label: stream.toLowerCase() === "stdin" ? "Terminal input" : "Terminal output",
        tool: stream,
        text,
        isError: ["stderr", "error", "failed"].includes(stream.toLowerCase()),
      });
      continue;
    }

    if (kind === "toolcall") {
      const toolName = textOf(row.name ?? row.function ?? row.tool ?? "tool").trim() || "tool";
      const status = String(row.status ?? "").toLowerCase();
      const isError = status === "failed" || status === "error";
      const durSec = Number(row.duration_seconds);
      const durationMs = Number.isFinite(durSec) && durSec >= 0 ? Math.round(durSec * 1000) : undefined;
      const argsText = formatToolCallArgs(toolName, row.args ?? row.arguments ?? row.input);
      const resultText = textOf(row.result ?? row.output ?? "").trim();

      out.push({
        key: `${baseKey}-call`,
        ts,
        kind: "tool_use",
        label: status === "running" ? "Running tool" : "Tool call",
        tool: toolName,
        durationMs,
        isError,
        text: argsText || toolName,
      });
      if (resultText) {
        out.push({
          key: `${baseKey}-res`,
          ts,
          kind: "tool_result",
          label: "Tool output",
          tool: toolName,
          isError,
          text: resultText,
        });
      }
      continue;
    }

    if (kind === "message" || kind === "assistant") {
      const msgType = String(row.type ?? row.role ?? kind).toLowerCase();
      const thinking = textOf(row.thinking ?? "").trim();
      if (thinking) {
        out.push({
          key: `${baseKey}-think`,
          ts,
          kind: "thinking",
          label: "Thinking",
          text: thinking,
        });
      }
      const message = textOf(row.message ?? row.content ?? row.text ?? "").trim();
      const result = textOf(row.result ?? "").trim();
      const pairedTool = (msgType === "terminal" || msgType === "browser" || msgType === "file" || msgType === "code")
        && hasNearbyToolcall(sub, ms);
      const body = pairedTool ? message : [message, result].filter(Boolean).join("\n\n");
      if (!body) continue;

      const eventKind = msgType === "user"
        ? "user"
        : msgType === "report" || msgType === "done"
          ? "result"
          : "text";
      const label = kind === "assistant"
        ? "Assistant"
        : msgType === "report"
          ? "Report"
          : msgType === "done"
            ? "Result"
            : msgType === "advice"
              ? "Advice"
              : msgType === "ask"
                ? "Question"
                : msgType === "terminal"
                  ? "Step"
                  : "Message";

      out.push({
        key: baseKey,
        ts,
        kind: eventKind,
        label,
        text: body,
      });
      continue;
    }

    if (kind === "search") {
      const engine = textOf(row.engine ?? "web").trim() || "web";
      const query = textOf(row.query ?? row.message ?? row.content ?? "").trim();
      const result = textOf(row.result ?? "").trim();
      const failed = /failed|error/i.test(result) && result.length < 240;
      const body = [query ? `Query: ${query}` : "", result].filter(Boolean).join("\n\n");
      if (!body) continue;
      out.push({
        key: baseKey,
        ts,
        kind: failed ? "warning" : "thinking",
        label: "Search",
        tool: engine,
        isError: failed,
        text: body,
      });
      continue;
    }

    if (kind === "agent") {
      const initiator = textOf(row.initiator ?? "agent").trim() || "agent";
      const executor = textOf(row.executor ?? "agent").trim() || "agent";
      const taskText = textOf(row.task ?? row.input ?? "").trim();
      const resultText = textOf(row.result ?? row.output ?? row.message ?? "").trim();
      const body = [taskText ? `Task: ${taskText}` : "", resultText].filter(Boolean).join("\n\n");
      if (!body) continue;
      out.push({
        key: baseKey,
        ts,
        kind: "agent",
        label: "Agent handoff",
        tool: `${initiator} → ${executor}`,
        text: body,
      });
      continue;
    }

    const fallbackText = textOf(row.message ?? row.content ?? row.text ?? "").trim();
    if (fallbackText) {
      out.push({
        key: baseKey,
        ts,
        kind: "text",
        label: kind.replaceAll("_", " "),
        text: fallbackText,
      });
    }
  }

  if (options?.subtask) {
    const sub = options.subtask;
    const subID = String(sub.id ?? "run");
    const subStatus = String(sub.status ?? "").toLowerCase();
    const description = textOf(sub.description ?? sub.context ?? "").trim();
    const result = textOf(sub.result ?? "").trim();
    const createdAt = String(sub.created_at ?? "");
    const updatedAt = String(sub.updated_at ?? "");

    if (out.length === 0 && description) {
      out.push({
        key: `subtask-${subID}-brief`,
        ts: createdAt,
        kind: "agent",
        label: isQueuedRunState(subStatus) ? "Queued objective" : "Assigned objective",
        text: description,
      });
    }
    if (result) {
      out.push({
        key: `subtask-${subID}-result`,
        ts: updatedAt || createdAt,
        kind: "result",
        label: "Subtask deliverable",
        text: result,
      });
    }
  }

  return out;
}
