import { memo, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle, Brain, CheckCircle2, ChevronDown, ChevronRight, CircleDot, Clock3, Loader2, MessageSquare, RefreshCw,
  Send, Terminal, UserRound, Wrench,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { StatusChip } from "@/components/pages/status-chip";
import { ConsoleRichText } from "@/components/pretty-text";

export type ConsoleSession = {
  key: string;
  role: "root" | "worker" | "all";
  title: string;
  subtitle?: string;
  objective?: string;
  status: string;
  live?: boolean;
  count?: number;
  collapsedGroup?: string;
};

export type ConsoleEvent = {
  key: string;
  ts?: string;
  kind: string;
  label?: string;
  tool?: string;
  text: string;
  isError?: boolean;
  agentName?: string;
  durationMs?: number;
  seq?: string;
  hasDetail?: boolean;
};

type SessionsComposer = {
  placeholder: string;
  ariaLabel: string;
  disabled?: boolean;
  hint?: string;
  onSend: (message: string) => Promise<void>;
};

function statusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "completed":
    case "done":
    case "finished":
    case "success": return "done";
    case "running":
    case "in_progress":
    case "active":
    case "working": return "running";
    case "crashed":
    case "failed":
    case "error":
    case "timed_out":
    case "timeout":
    case "budget_exceeded": return "failed";
    case "paused": return "paused";
    case "cancelled":
    case "canceled":
    case "stopped": return "stopped";
    case "queued":
    case "pending":
    case "created":
    case "unclaimed": return "queued";
    case "concluded": return "done";
    default: return status ? status.replaceAll("_", " ") : "unknown";
  }
}

function statusTone(status: string): "success" | "warning" | "danger" | "neutral" | "info" {
  switch (statusLabel(status)) {
    case "running": return "info";
    case "paused":
    case "queued": return "warning";
    case "done": return "success";
    case "failed":
    case "stopped": return "danger";
    default: return "neutral";
  }
}

function SessionGlyph({ role }: { role: ConsoleSession["role"] }) {
  if (role === "root") return <UserRound className="size-3.5" />;
  if (role === "all") return <Brain className="size-3.5" />;
  return <Terminal className="size-3.5" />;
}

function formatEventTime(value?: string): string {
  if (!value) return "";
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? `${value.replace(" ", "T")}Z`
    : value;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

function kindMeta(kind: string): { label: string; icon: React.ReactNode; tone: string } {
  switch (kind) {
    case "thinking": return { label: "Thinking", icon: <Brain className="size-3.5" />, tone: "text-muted" };
    case "text": return { label: "Message", icon: <MessageSquare className="size-3.5" />, tone: "text-foreground" };
    case "result": return { label: "Summary", icon: <CheckCircle2 className="size-3.5" />, tone: "text-foreground" };
    case "tool_use": return { label: "Tool call", icon: <Wrench className="size-3.5" />, tone: "text-foreground" };
    case "tool_result": return { label: "Tool result", icon: <Terminal className="size-3.5" />, tone: "text-muted" };
    case "user": return { label: "Message", icon: <UserRound className="size-3.5" />, tone: "text-foreground" };
    case "warning": return { label: "Warning", icon: <AlertTriangle className="size-3.5" />, tone: "text-high" };
    case "artifact": return { label: "Artifact", icon: <CheckCircle2 className="size-3.5" />, tone: "text-foreground" };
    case "agent": return { label: "Agent", icon: <UserRound className="size-3.5" />, tone: "text-muted" };
    case "error": return { label: "Error", icon: <AlertTriangle className="size-3.5" />, tone: "text-critical" };
    default: return { label: kind.replaceAll("_", " "), icon: <CircleDot className="size-3.5" />, tone: "text-muted" };
  }
}

function clampedPreview(text: string, maxLines: number): string {
  const slice = text.length > 420 ? text.slice(0, 420) : text;
  const lines = slice.split(/\r?\n/);
  const head = lines.slice(0, maxLines).join("\n");
  return head.length < text.length ? `${head.trimEnd()}…` : head;
}

function EventText({ event, fetchDetail }: { event: ConsoleEvent; fetchDetail?: (event: ConsoleEvent) => Promise<string> }) {
  const [expanded, setExpanded] = useState(false);
  const [detail, setDetail] = useState("");
  const [loading, setLoading] = useState(false);
  const requested = useRef(false);
  const text = detail || event.text;
  if (!text) return null;
  const clampLines = event.kind === "thinking" ? 3 : 4;
  const trimmed = text.trim();
  const canExpand = text.length > 140 || text.includes("\n") || trimmed.startsWith("{") || trimmed.startsWith("[") || text.includes("…") || Boolean(event.hasDetail && fetchDetail);
  const clamped = canExpand && !expanded;
  const toggle = () => {
    if (expanded) {
      setExpanded(false);
      return;
    }
    setExpanded(true);
    if (!fetchDetail || requested.current) return;
    requested.current = true;
    setLoading(true);
    void fetchDetail(event)
      .then((full) => {
        if (full.trim()) setDetail(full);
      })
      .catch(() => {
        requested.current = false;
      })
      .finally(() => setLoading(false));
  };
  return (
    <div className="min-w-0">
      {clamped ? (
        <div
          className={cn(
            "mt-2 min-w-0 overflow-hidden whitespace-pre-wrap break-words text-[12px] leading-relaxed",
            (trimmed.startsWith("{") || trimmed.startsWith("[")) && "font-mono text-[11px] text-muted",
            event.kind === "thinking" && "text-muted-2",
            event.isError && "text-critical",
          )}
          style={{ maxHeight: `${clampLines * 1.65}em` }}
        >
          {clampedPreview(text, clampLines)}
        </div>
      ) : (
        <div className="mt-2 min-w-0 overflow-hidden">
          <ConsoleRichText
            text={text}
            className={cn(event.kind === "thinking" && "text-muted-2", event.isError && "text-critical")}
          />
        </div>
      )}
      {canExpand && (
        <button type="button" onClick={toggle} disabled={loading} className="mt-1 text-[10.5px] font-medium text-muted hover:text-foreground disabled:opacity-60">
          {loading ? "Loading..." : expanded ? "Show less" : "Show more"}
        </button>
      )}
    </div>
  );
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  if (ms >= 1000) return `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} s`;
  return `${Math.round(ms)} ms`;
}

const EventRow = memo(function EventRow({ event, fetchDetail }: { event: ConsoleEvent; fetchDetail?: (event: ConsoleEvent) => Promise<string> }) {
  const meta = kindMeta(event.kind);
  const label = event.label || meta.label;
  const isUser = event.kind === "user";
  return (
    <div className={cn("flex gap-2.5 border-b border-border/50 px-4 py-2.5 last:border-b-0", isUser && "bg-panel-2/30", event.isError && "bg-critical/[0.04]")}>
      <div className={cn("mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-[6px] border border-border bg-panel-2", event.isError ? "text-critical" : meta.tone)}>
        {event.isError ? <AlertTriangle className="size-3.5" /> : meta.icon}
      </div>
      <div className="min-w-0 flex-1">
        <div className="mb-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
          <span className="text-[10.5px] font-medium text-muted">{label}</span>
          {event.tool && <span className="rounded-[4px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[9.5px] text-foreground">{event.tool}</span>}
          {event.durationMs !== undefined && event.durationMs >= 0 && <span className="font-mono text-[9.5px] tabular-nums text-muted-2">{formatDuration(event.durationMs)}</span>}
          {event.agentName && <span className="font-mono text-[9.5px] text-muted-2">{event.agentName}</span>}
          {event.isError && <span className="text-[10px] font-medium text-critical">failed</span>}
          {event.ts && <time dateTime={event.ts} title={event.ts} className="ml-auto shrink-0 font-mono text-[9.5px] tabular-nums text-muted-2">{formatEventTime(event.ts)}</time>}
        </div>
        <EventText event={event} fetchDetail={fetchDetail} />
      </div>
    </div>
  );
});

function SessionList({
  sessions, activeKey, onSelect, taskRunning, taskStatus, streaming,
}: {
  sessions: ConsoleSession[];
  activeKey: string;
  onSelect: (key: string) => void;
  taskRunning: boolean;
  taskStatus: string;
  streaming: boolean;
}) {
  const roots = sessions.filter((session) => session.role !== "worker");
  const workers = sessions.filter((session) => session.role === "worker");
  const primaryWorkers = workers.filter((session) => !session.collapsedGroup);
  const groupedWorkers = useMemo(() => {
    const groups = new Map<string, ConsoleSession[]>();
    for (const worker of workers) {
      if (!worker.collapsedGroup) continue;
      const list = groups.get(worker.collapsedGroup) ?? [];
      list.push(worker);
      groups.set(worker.collapsedGroup, list);
    }
    return Array.from(groups.entries());
  }, [workers]);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({});
  const toggleGroup = (name: string) => {
    setOpenGroups((prev) => ({ ...prev, [name]: !prev[name] }));
  };
  const renderWorkerButton = (session: ConsoleSession) => {
    const objective = (session.objective || "").replace(/\s+/g, " ").trim();
    const label = statusLabel(session.status);
    return (
      <button
        key={session.key}
        type="button"
        onClick={() => onSelect(session.key)}
        title={session.objective || session.title}
        className={cn(
          "w-full min-w-0 rounded-[7px] border px-2.5 py-2 text-left transition-colors",
          activeKey === session.key ? "border-border-strong bg-panel-2" : "border-transparent hover:bg-panel-2/60",
        )}
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className={cn("shrink-0", session.live ? "text-ok" : label === "done" ? "text-ok" : label === "failed" || label === "stopped" ? "text-critical" : label === "paused" || label === "queued" ? "text-high" : "text-muted-2")}>
            {session.live ? <Loader2 className="size-3.5 animate-spin" /> : <SessionGlyph role={session.role} />}
          </span>
          <span className="truncate text-[12px] font-medium text-foreground">{session.title}</span>
          <span className="ml-auto flex shrink-0 items-center gap-1.5 font-mono text-[9px] text-muted-2">
            {session.count !== undefined && session.count > 0 && (
              <span className="rounded bg-panel-2 px-1 py-0.5 text-[8.5px] tabular-nums text-muted">{session.count}</span>
            )}
            <span>{label}</span>
          </span>
        </div>
        {objective && <div className="mt-0.5 truncate pl-5 text-[10px] leading-snug text-muted-2">{objective}</div>}
      </button>
    );
  };
  return (
    <aside className="flex min-h-0 flex-col border-b border-border bg-panel-2/25 lg:border-b-0 lg:border-r">
      <div className="flex h-12 shrink-0 items-center justify-between border-b border-border px-3">
        <div className="flex w-full items-center justify-between gap-3">
          <span className="shrink-0 text-[11px] font-semibold uppercase tracking-[0.08em] text-muted-2">Sessions</span>
          <span className="flex shrink-0 items-center gap-1.5 text-[10px] text-muted-2" title={taskRunning ? (streaming ? "Live stream connected" : "Connecting to live stream") : taskStatus || "idle"}>
            <span className={cn("size-1.5 rounded-full", taskRunning ? streaming ? "bg-ok animate-pulse" : "bg-high animate-pulse" : "bg-muted-2")} />
            {taskRunning ? (streaming ? "live" : "syncing") : statusLabel(taskStatus) || "idle"}
          </span>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-2">
        <div className="grid grid-cols-[minmax(0,1fr)] gap-1">
          {roots.map((session) => (
            <button
              key={session.key}
              type="button"
              onClick={() => onSelect(session.key)}
              title={session.objective || session.title}
              className={cn(
                "w-full min-w-0 rounded-[7px] border px-2.5 py-2 text-left transition-colors",
                activeKey === session.key ? "border-border-strong bg-panel-2" : "border-transparent hover:bg-panel-2/60",
              )}
            >
              <div className="flex min-w-0 items-center gap-2">
                <span className={cn("shrink-0", session.live ? "text-ok" : "text-muted-2")}><SessionGlyph role={session.role} /></span>
                <span className="truncate text-[12px] font-medium text-foreground">{session.title}</span>
                {session.live && <span className="ml-auto size-1.5 shrink-0 rounded-full bg-ok animate-pulse" />}
                {!session.live && <span className="ml-auto shrink-0 font-mono text-[9px] text-muted-2">{statusLabel(session.status)}</span>}
              </div>
              {session.subtitle && <div className="mt-0.5 truncate pl-5 text-[10px] text-muted-2">{session.subtitle}</div>}
            </button>
          ))}
        </div>
        {primaryWorkers.length > 0 && (
          <>
            <div className="mb-1 mt-3 flex items-center justify-between px-2 text-[10px] font-semibold uppercase tracking-[0.08em] text-muted-2">
              <span>Workers</span>
              <span className="font-mono font-normal normal-case tracking-normal">{primaryWorkers.length}</span>
            </div>
            <div className="grid grid-cols-[minmax(0,1fr)] gap-1">
              {primaryWorkers.map(renderWorkerButton)}
            </div>
          </>
        )}
        {groupedWorkers.map(([groupName, groupSessions]) => {
          const containsActive = groupSessions.some((s) => s.key === activeKey);
          const isOpen = openGroups[groupName] ?? (primaryWorkers.length === 0 || containsActive);
          return (
            <div key={groupName} className="mt-3">
              <button
                type="button"
                onClick={() => toggleGroup(groupName)}
                className="mb-1 flex w-full items-center justify-between rounded-[6px] px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.08em] text-muted-2 transition-colors hover:bg-panel-2/60 hover:text-foreground"
              >
                <span className="flex items-center gap-1">
                  {isOpen ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />}
                  <span>{groupName}</span>
                </span>
                <span className="font-mono font-normal normal-case tracking-normal">{groupSessions.length}</span>
              </button>
              {isOpen && (
                <div className="grid grid-cols-[minmax(0,1fr)] gap-1">
                  {groupSessions.map(renderWorkerButton)}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </aside>
  );
}

export function FrameworkSessions({
  sessions, activeKey, onSelect, events, taskStatus, taskPaused, streaming,
  onRefresh, refreshing, composer, footerNote, fetchDetail, error,
}: {
  sessions: ConsoleSession[];
  activeKey: string;
  onSelect: (key: string) => void;
  events: ConsoleEvent[];
  taskStatus: string;
  taskPaused: boolean;
  streaming: boolean;
  onRefresh?: () => void;
  refreshing?: boolean;
  composer?: SessionsComposer;
  footerNote?: string;
  fetchDetail?: (event: ConsoleEvent) => Promise<string>;
  error?: string;
}) {
  const normalizedStatus = taskStatus.toLowerCase();
  const terminal = ["completed", "done", "failed", "cancelled", "stopped", "interrupted", "timed_out", "timeout", "budget_exceeded", "finished", "error"].includes(normalizedStatus);
  const taskRunning = ["running", "active", "working", "in_progress"].includes(normalizedStatus) && !taskPaused;
  const active = sessions.find((session) => session.key === activeKey) ?? sessions[0];
  const [input, setInput] = useState("");
  const [sendError, setSendError] = useState("");
  const [sending, setSending] = useState(false);
  const [atBottom, setAtBottom] = useState(true);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setInput("");
    setSendError("");
  }, [activeKey]);

  useEffect(() => {
    setAtBottom(true);
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [activeKey]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el && atBottom) el.scrollTop = el.scrollHeight;
  }, [events.length, events[events.length - 1]?.key, atBottom]);

  const submit = async () => {
    const message = input.trim();
    if (!message || !composer || composer.disabled || sending) return;
    setSending(true);
    setSendError("");
    try {
      await composer.onSend(message);
      setInput("");
    } catch (error) {
      setSendError(error instanceof Error ? error.message : "Message failed");
    } finally {
      setSending(false);
    }
  };

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    setAtBottom(el.scrollHeight - el.scrollTop - el.clientHeight < 80);
  };

  const [visibleCount, setVisibleCount] = useState(150);
  useEffect(() => {
    setVisibleCount(150);
  }, [activeKey]);
  const hiddenCount = Math.max(0, events.length - visibleCount);
  const visibleEvents = useMemo(
    () => (hiddenCount > 0 ? events.slice(-visibleCount) : events),
    [events, hiddenCount, visibleCount],
  );

  return (
    <div className="grid h-[calc(100vh-270px)] min-h-[540px] max-h-[860px] overflow-hidden rounded-[12px] border border-border bg-panel">
      <div className="grid h-full min-h-0 grid-cols-1 grid-rows-[170px_minmax(0,1fr)] lg:grid-cols-[250px_minmax(0,1fr)] lg:grid-rows-1">
        <SessionList
          sessions={sessions}
          activeKey={active?.key ?? activeKey}
          onSelect={onSelect}
          taskRunning={taskRunning}
          taskStatus={taskStatus}
          streaming={streaming}
        />

        <section className="flex min-h-0 min-w-0 flex-col">
          <div className="flex h-12 shrink-0 items-center gap-2 overflow-hidden border-b border-border px-4">
            <span className="flex min-w-0 items-center gap-1.5 text-[12px] font-medium text-foreground">
              <SessionGlyph role={active?.role ?? "all"} />
              <span className="truncate">{active?.title ?? "Session"}</span>
            </span>
            {active && <StatusChip tone={statusTone(active.status)}>{statusLabel(active.status)}</StatusChip>}
            <span className="ml-auto flex flex-wrap items-center justify-end gap-2 text-[10px] text-muted-2">
              {events.length > 0 && <span>{events.length} events</span>}
              {onRefresh && (
                <Button variant="ghost" size="icon-sm" onClick={onRefresh} aria-label="Refresh session" disabled={refreshing}>
                  <RefreshCw className={cn("size-3.5", refreshing && "animate-spin")} />
                </Button>
              )}
            </span>
          </div>

          <div ref={scrollRef} onScroll={handleScroll} className="min-h-0 flex-1 overflow-y-auto bg-background/35">
            {error ? (
              <div className="p-4 text-[11.5px] text-critical">{error}</div>
            ) : events.length === 0 ? (
              <div className="flex h-full min-h-[160px] flex-col items-center justify-center gap-1.5 p-6 text-center">
                <Clock3 className="size-4 text-muted-2" />
                <div className="text-[12px] font-medium text-foreground">No activity yet</div>
                <div className="text-[10.5px] text-muted-2">{taskRunning ? "Waiting for the framework to report activity." : "This session is idle."}</div>
              </div>
            ) : (
              <div>
                {hiddenCount > 0 && (
                  <div className="flex justify-center border-b border-border/50 py-2">
                    <Button variant="ghost" size="sm" onClick={() => setVisibleCount((n) => n + 250)}>
                      Show earlier events ({hiddenCount} hidden)
                    </Button>
                  </div>
                )}
                {visibleEvents.map((event) => <EventRow key={event.key} event={event} fetchDetail={fetchDetail} />)}
              </div>
            )}
          </div>

          {composer ? (
            <div className="shrink-0 border-t border-border bg-panel p-3">
              {sendError && <div className="mb-2 text-[11px] text-critical">{sendError}</div>}
              <form
                className="flex items-end gap-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  void submit();
                }}
              >
                <textarea
                  value={input}
                  onChange={(event) => setInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.shiftKey) {
                      event.preventDefault();
                      void submit();
                    }
                  }}
                  rows={1}
                  placeholder={composer.placeholder}
                  aria-label={composer.ariaLabel}
                  disabled={sending || composer.disabled}
                  className="max-h-28 min-h-9 flex-1 resize-none rounded-[8px] border border-border bg-background px-3 py-2 text-[12px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong disabled:opacity-60"
                />
                <Button type="submit" size="sm" className="h-9 shrink-0" disabled={!input.trim() || sending || composer.disabled}>
                  {sending ? <Loader2 className="animate-spin" /> : <Send />}
                  Send
                </Button>
              </form>
              {composer.hint && <div className="mt-1.5 text-[10.5px] text-muted-2">{composer.hint}</div>}
            </div>
          ) : (
            <div className="shrink-0 border-t border-border px-4 py-2.5 text-[10.5px] text-muted-2">
              {footerNote || (terminal ? "This task is finished." : "This session is read-only.")}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
