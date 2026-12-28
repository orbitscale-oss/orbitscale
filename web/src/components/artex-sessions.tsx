import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { artexApi } from "@/lib/api";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

function parseIntentObjective(payload: unknown): string {
  const raw = String(payload ?? "").trim();
  if (!raw) return "";
  try {
    const parsed = asJsonObject(JSON.parse(raw));
    for (const key of ["summary", "objective", "title", "goal", "description"]) {
      const value = parsed[key];
      if (typeof value === "string" && value.trim()) return value.trim();
    }
  } catch {
    // Older intents store plain text payloads.
  }
  return raw;
}

function toEvent(row: JsonRecord, index: number): ConsoleEvent {
  const kind = String(row.kind ?? "text");
  const isError = Boolean(row.is_error) || kind === "error";
  const summary = String(row.summary ?? row.message ?? row.text ?? "");
  const detail = String(row.detail ?? "");
  const seq = row.seq !== undefined && row.seq !== null ? String(row.seq) : undefined;
  return {
    key: seq ?? `${String(row.id ?? index)}-${index}`,
    seq,
    hasDetail: Boolean(seq) && kind !== "round",
    ts: String(row.ts ?? row.at ?? row.created_at ?? ""),
    kind: kind === "round" ? "text" : kind,
    label: kind === "round" ? "Round" : kind.replaceAll("_", " "),
    tool: row.tool ? String(row.tool) : undefined,
    text: detail || summary || kind,
    isError,
  };
}

export function ArtexSessions({ taskId, taskStatus, taskPaused }: { taskId: string; taskStatus: string; taskPaused: boolean }) {
  const [selection, setSelection] = useState<{ taskId: string; key: string } | null>(null);
  const terminal = ["completed", "done", "failed", "cancelled", "stopped", "timeout", "timed_out"].includes(taskStatus.toLowerCase());
  const running = taskStatus.toLowerCase() === "running" && !taskPaused;
  const detail = useQuery({
    queryKey: ["artex-task-detail", taskId],
    queryFn: () => artexApi.detail(taskId),
    enabled: Boolean(taskId),
    retry: false,
    refetchInterval: terminal ? false : 5000,
  });
  const data = asJsonObject(detail.data);

  const main = useMemo(() => {
    const raw = asJsonObject(data.sessions);
    const currentValue = Number(raw.current ?? 0);
    const current = Number.isFinite(currentValue) && currentValue >= 0 ? Math.trunc(currentValue) : 0;
    const seen = new Set<number>();
    const seqs: number[] = [];
    for (const row of asJsonRows(raw.sessions)) {
      const value = Number(row.seq ?? 0);
      if (!Number.isFinite(value) || value < 0) continue;
      const seq = Math.trunc(value);
      if (!seen.has(seq)) {
        seen.add(seq);
        seqs.push(seq);
      }
    }
    if (!seen.has(current)) seqs.push(current);
    seqs.sort((a, b) => b - a);
    return { current, seqs: [current, ...seqs.filter((seq) => seq !== current)] };
  }, [data.sessions]);

  const intents = useMemo(() => {
    const raw = data.intents;
    return Array.isArray(raw) ? asJsonRows(raw) : asJsonRows(asJsonObject(raw).items);
  }, [data.intents]);

  const sessions = useMemo<ConsoleSession[]>(() => {
    const mainSessions: ConsoleSession[] = main.seqs.map((seq) => ({
      key: `main:${seq}`,
      role: "root",
      title: `Main Agent · Session #${seq + 1}`,
      subtitle: seq === main.current ? "Current session" : "Earlier context",
      status: taskStatus,
      live: running && seq === main.current,
    }));
    const planner: ConsoleSession = {
      key: "plan",
      role: "all",
      title: "Planner",
      subtitle: running ? "Planning and dispatching" : "Task plan",
      status: taskStatus,
      live: running,
    };
    const workers: ConsoleSession[] = intents.map((intent, index) => {
      const id = String(intent.id ?? index);
      const state = String(intent.state ?? "open");
      return {
        key: `intent:${id}`,
        role: "worker",
        title: `Worker #${id}`,
        objective: parseIntentObjective(intent.payload),
        status: state,
        live: state === "running",
      };
    });
    workers.sort((a, b) => Number(b.key.slice(7)) - Number(a.key.slice(7)));
    return [...mainSessions, planner, ...workers];
  }, [intents, main, running, taskStatus]);

  const selectedKey = selection?.taskId === taskId && sessions.some((session) => session.key === selection.key)
    ? selection.key
    : null;
  const defaultKey = sessions.some((session) => session.key === `main:${main.current}`)
    ? `main:${main.current}`
    : (sessions[0]?.key ?? `main:${main.current}`);
  const activeKey = selectedKey ?? defaultKey;
  const active = sessions.find((session) => session.key === activeKey) ?? sessions[0];
  const history = useQuery({
    queryKey: ["artex-session-history", taskId, activeKey],
    queryFn: () => artexApi.history(taskId, activeKey, { limit: 500 }),
    enabled: Boolean(taskId) && Boolean(activeKey),
    retry: false,
    refetchInterval: terminal ? false : 5000,
  });

  const events = useMemo<ConsoleEvent[]>(() => {
    const rows = asJsonRows(asJsonObject(history.data).items).slice().sort((a, b) => Number(a.seq ?? 0) - Number(b.seq ?? 0));
    return rows
      .filter((row) => String(row.kind ?? "").trim().toLowerCase() !== "usage")
      .map(toEvent);
  }, [history.data]);

  const fetchDetail = useMemo(() => async (event: ConsoleEvent) => {
    if (!event.seq) return "";
    const row = await artexApi.activityDetail(taskId, event.seq);
    return String(row.detail ?? "");
  }, [taskId]);

  return (
    <FrameworkSessions
      sessions={sessions}
      activeKey={active?.key ?? activeKey}
      onSelect={(key) => setSelection({ taskId, key })}
      events={events}
      taskStatus={taskStatus}
      taskPaused={taskPaused}
      streaming={(detail.isFetching || history.isFetching) && running}
      onRefresh={() => {
        void detail.refetch();
        void history.refetch();
      }}
      refreshing={detail.isFetching || history.isFetching}
      footerNote={terminal ? "This task is finished." : "ARTEX activity loads the selected session history."}
      fetchDetail={fetchDetail}
      error={history.isError ? "Could not load session activity." : undefined}
    />
  );
}
