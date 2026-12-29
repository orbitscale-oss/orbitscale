import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Loader2, Play, RefreshCw, RotateCcw, Square } from "lucide-react";
import { toast } from "sonner";
import { metisApi } from "@/lib/api";
import { useLiveStream } from "@/lib/stream";
import { errorText } from "@/lib/framework-page";
import { humanizeTaskKind, parseConsoleEntries, taskIsActive, taskIsTerminal } from "@/lib/task-chat";
import { Button } from "@/components/ui/button";
import { ErrorPanel } from "@/components/error-panel";
import { Skeleton } from "@/components/ui/skeleton";
import { SimpleReviewTask } from "@/components/review-task-simple";
import type { ConsoleEvent, ConsoleSession } from "@/components/framework-sessions";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

function metisEvent(row: JsonRecord, index: number): { session: string; event: ConsoleEvent } {
  const kindRaw = String(row.kind ?? row.event_kind ?? "event");
  const session = String(row.session ?? "run");
  const tool = String(row.tool ?? row.tool_name ?? "").trim();
  const message = String(row.message ?? row.text ?? "").trim();
  const lower = kindRaw.toLowerCase();
  const isError = Boolean(row.is_error ?? row.isError) || lower.includes("error") || lower.includes("fail");
  const isToolResult = lower === "tool_result" || lower.includes("tool_result") || lower.includes("tool result") || (Boolean(tool) && lower.includes("result"));
  const isToolUse = lower === "tool_use" || lower.includes("tool_use") || lower.includes("tool call") || (Boolean(tool) && (lower === "tool" || lower.includes("call") || lower.includes("use")));
  const isThinking = lower === "thinking" || lower === "reasoning" || lower.includes("thinking") || lower.includes("reasoning") || lower.includes("thought");
  const kind = isThinking ? "thinking"
    : isToolResult ? "tool_result"
      : isToolUse ? "tool_use"
        : lower.includes("error") || lower.includes("fail") ? "error"
          : lower.includes("result") || lower.includes("complete") || lower.includes("run") || lower.includes("artifact") ? "result"
            : "text";
  const fallbackLabel = kind === "thinking" ? "Thinking"
    : kind === "tool_use" ? "Tool call"
      : kind === "tool_result" ? "Tool result"
        : kind === "error" ? "Error"
          : kind === "result" ? "Summary"
            : humanizeTaskKind(kindRaw);
  let label = String(row.label ?? fallbackLabel);
  if (tool && /^tool[:\s]/i.test(label)) label = kind === "tool_result" ? "Tool result" : "Tool call";
  return {
    session,
    event: {
      key: String(row.id ?? `${session}-${index}`),
      ts: String(row.at ?? row.timestamp ?? row.created_at ?? ""),
      kind, label, tool: tool || undefined, text: message || label, isError,
    },
  };
}

export function MetisTaskPage() {
  const { taskId = "" } = useParams();
  const qc = useQueryClient();
  const [activeKey, setActiveKey] = useState("all");
  const [liveConnected, setLiveConnected] = useState(false);
  const detailKey = ["metis-task-simple", taskId];

  const detail = useQuery({
    queryKey: detailKey,
    queryFn: () => metisApi.detail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const data = asJsonObject(query.state.data);
      const status = String(data.status ?? asJsonObject(data.job).status ?? "");
      return taskIsTerminal(status) ? false : 5000;
    },
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const status = String(data.status ?? job.status ?? "unknown");
  const running = taskIsActive(status);
  const terminal = taskIsTerminal(status);
  const usage = asJsonObject(data.usage);
  const findings = asJsonRows(data.findings);

  const live = useLiveStream(
    taskId ? `/v1/frameworks/metis/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length > 0) qc.setQueryData(detailKey, snapshot);
    },
    Boolean(taskId) && running,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const rawEvents = useMemo(() => asJsonRows(data.events), [data.events]);
  const mapped = useMemo(() => {
    if (rawEvents.length > 0) return rawEvents.map(metisEvent);
    return parseConsoleEntries(data.console_logs ?? data.console, "metis").map((event) => ({ session: "run", event }));
  }, [data.console, data.console_logs, rawEvents]);

  const sessions = useMemo<ConsoleSession[]>(() => {
    const keys = Array.from(new Set(mapped.map((item) => item.session).filter(Boolean)));
    return [
      { key: "all", role: "all", title: "Review", subtitle: "All Metis activity", status, live: running },
      ...keys.map((key) => ({
        key, role: "worker" as const, title: humanizeTaskKind(key), objective: `Metis ${key}`,
        status: running ? "running" : status, live: running,
      })),
    ];
  }, [mapped, running, status]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === activeKey)) setActiveKey("all");
  }, [activeKey, sessions]);

  const events = useMemo<ConsoleEvent[]>(() => {
    if (activeKey === "all") return mapped.map((item) => item.event);
    return mapped.filter((item) => item.session === activeKey).map((item) => item.event);
  }, [activeKey, mapped]);

  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: detailKey }),
        qc.invalidateQueries({ queryKey: ["metis-tasks"] }),
      ]);
      toast.success("Metis task updated");
    },
    onError: (error) => toast.error(errorText(error, "Metis action failed")),
  });

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  return (
    <SimpleReviewTask
      taskId={taskId}
      framework="metis"
      title={String(job.name || data.name || `Task #${taskId}`)}
      status={status}
      repository={String(data.repository ?? job.repository ?? "")}
      createdAt={String(job.created_at ?? data.created_at ?? "")}
      error={String(data.last_error ?? job.last_error ?? "")}
      model={String(data.model ?? asJsonObject(job.options).model ?? usage.model ?? "")}
      usage={usage}
      running={running}
      terminal={terminal}
      sessions={sessions}
      activeKey={activeKey}
      onSelect={setActiveKey}
      events={events}
      streaming={live && running}
      onRefresh={() => void detail.refetch()}
      refreshing={detail.isFetching}
      footerNote={terminal ? "This Metis task is finished." : "Metis runs the upstream CLI graph in an isolated workspace."}
      findings={findings}
      emptyDescription={terminal ? "This Metis task finished without confirmed findings." : "Confirmed findings from Metis appear here as the review runs."}
      actions={
        <>
          {running ? (
            <>
              <Button variant="outline" size="sm" onClick={() => action.mutate(() => metisApi.control(taskId, "stop"))} disabled={action.isPending}>
                {action.isPending ? <Loader2 className="animate-spin" /> : <Square />} Stop
              </Button>
              <Button variant="outline" size="sm" onClick={() => action.mutate(() => metisApi.cancelTask(taskId))} disabled={action.isPending}>
                {action.isPending ? <Loader2 className="animate-spin" /> : <Ban />} Cancel
              </Button>
            </>
          ) : (
            <>
              <Button variant="outline" size="sm" onClick={() => action.mutate(() => metisApi.control(taskId, "resume"))} disabled={action.isPending}>
                {action.isPending ? <Loader2 className="animate-spin" /> : <Play />} Resume
              </Button>
              <Button variant="outline" size="sm" onClick={() => action.mutate(() => metisApi.control(taskId, "retry"))} disabled={action.isPending}>
                {action.isPending ? <Loader2 className="animate-spin" /> : <RotateCcw />} Retry
              </Button>
            </>
          )}
          <Button variant="outline" size="sm" onClick={() => action.mutate(() => metisApi.syncTask(taskId))} disabled={action.isPending}>
            <RefreshCw className={action.isPending ? "animate-spin" : ""} /> Sync
          </Button>
        </>
      }
    />
  );
}
