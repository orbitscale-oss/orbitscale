import type { ConsoleEvent } from "@/components/framework-sessions";

type TaskAnyMap = Record<string, unknown>;

const TASK_ACTIVE_STATUSES = new Set(["queued", "pending", "running", "active", "in_progress", "scanning", "working"]);
const TASK_TERMINAL_STATUSES = new Set([
  "completed", "complete", "done", "success", "failed", "error", "stopped", "cancelled", "canceled",
  "timed_out", "timeout", "partial", "interrupted",
]);

function isRecord(value: unknown): value is TaskAnyMap {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function taskAsObject(value: unknown): TaskAnyMap {
  return isRecord(value) ? value : {};
}

export function taskAsRows(value: unknown): TaskAnyMap[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is TaskAnyMap => Boolean(item) && typeof item === "object");
}

export function taskIsActive(status: string): boolean {
  return TASK_ACTIVE_STATUSES.has(status.toLowerCase());
}

export function taskIsTerminal(status: string): boolean {
  return TASK_TERMINAL_STATUSES.has(status.toLowerCase());
}

export function humanizeTaskKind(value: string): string {
  const text = value.replaceAll("_", " ").replaceAll("-", " ").trim();
  if (!text) return "event";
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function parseConsoleEntries(logs: unknown, keyPrefix = "log"): ConsoleEvent[] {
  const rows = taskAsRows(logs);
  const out: ConsoleEvent[] = [];
  for (const row of rows) {
    const content = String(row.content ?? "");
    if (!content) continue;
    const lines = content.replace(/\x1b\[[0-9;]*m/g, "").replaceAll("\r", "").split("\n");
    for (let index = 0; index < lines.length; index++) {
      const raw = lines[index].trim();
      if (!raw) continue;
      let ts = "";
      let body = raw;
      const match = raw.match(/^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]?\s*(.*)$/);
      if (match) {
        ts = match[1];
        body = match[2];
      }
      const isError = /\b(ERROR|FATAL|CRITICAL|Traceback|Exception|FAILED|failed)\b/.test(body);
      out.push({
        key: `${keyPrefix}-${String(row.name ?? "console")}-${index}`,
        ts: ts || undefined,
        kind: isError ? "error" : "text",
        label: isError ? "Error" : "Log",
        text: body,
        isError,
      });
    }
  }
  return out;
}
