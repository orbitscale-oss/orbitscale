import { useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, RefreshCw, RotateCcw, Square } from "lucide-react";
import { toast } from "sonner";
import { deepauditApi } from "@/lib/api";
import { humanizeTaskKind, taskIsTerminal } from "@/lib/task-chat";
import { collapseDeepauditNoise, deepauditEvent } from "@/lib/deepaudit-events";
import { errorText } from "@/lib/framework-page";
import { Button } from "@/components/ui/button";
import { ErrorPanel } from "@/components/error-panel";
import { Skeleton } from "@/components/ui/skeleton";
import { SimpleReviewTask } from "@/components/review-task-simple";
import type { ConsoleEvent, ConsoleSession } from "@/components/framework-sessions";
import { asJsonObject, asJsonRows } from "@/components/json-record";

const DEEPAUDIT_ACTIVE_STATUSES = new Set([
  "queued", "pending", "initializing", "running", "planning", "indexing",
  "analyzing", "verifying", "reporting", "paused", "active", "in_progress",
  "scanning", "working",
]);

function deepauditTaskActive(status: string): boolean {
  return DEEPAUDIT_ACTIVE_STATUSES.has(status.toLowerCase());
}

export function DeepauditTaskPage() {
  const { taskId = "" } = useParams();
  const qc = useQueryClient();
  const [activeKey, setActiveKey] = useState("all");
  const eventsCacheRef = useRef<{
    taskId: string;
    rows: Record<string, unknown>[];
    seen: Set<string>;
    afterSeq: number;
    hasCursor: boolean;
  }>({
    taskId: "",
    rows: [],
    seen: new Set<string>(),
    afterSeq: 0,
    hasCursor: false,
  });

  const detail = useQuery({
    queryKey: ["deepaudit-task-simple", taskId],
    queryFn: () => deepauditApi.detail(taskId),
    enabled: Boolean(taskId),
    retry: false,
    refetchInterval: (query) => {
      const data = asJsonObject(query.state.data);
      const status = String(asJsonObject(data.job).status ?? asJsonObject(data.task).status ?? "");
      return taskIsTerminal(status) ? false : 6000;
    },
  });
  const eventsQuery = useQuery({
    queryKey: ["deepaudit-task-simple-events", taskId],
    queryFn: async () => {
      const cache = eventsCacheRef.current;
      if (cache.taskId !== taskId) {
        cache.taskId = taskId;
        cache.rows = [];
        cache.seen = new Set<string>();
        cache.afterSeq = 0;
        cache.hasCursor = false;
      }
      const pageLimit = 500;
      const maxPages = cache.hasCursor ? 4 : 2;
      for (let pageIndex = 0; pageIndex < maxPages; pageIndex++) {
        const reqAfter = cache.hasCursor && cache.afterSeq > 0 ? cache.afterSeq - 1 : 0;
        const page = await deepauditApi.events(
          taskId,
          cache.hasCursor ? { after_sequence: reqAfter, limit: pageLimit } : { limit: pageLimit },
        );
        const rows = Array.isArray(page.data) ? page.data : [];
        if (rows.length === 0) break;
        let added = 0;
        let pageMaxSeq: number | undefined;
        for (const row of rows) {
          const seqRaw = Number(row.sequence);
          const hasSeq = Number.isFinite(seqRaw);
          if (hasSeq) {
            const seq = Math.trunc(seqRaw);
            if (pageMaxSeq === undefined || seq > pageMaxSeq) pageMaxSeq = seq;
            if (!cache.hasCursor || seq > cache.afterSeq) {
              cache.afterSeq = seq;
              cache.hasCursor = true;
            }
          }
          const key = row.id !== undefined && row.id !== null && String(row.id).trim() !== ""
            ? `id:${String(row.id)}`
            : hasSeq
              ? `seq:${String(Math.trunc(seqRaw))}:${JSON.stringify(row)}`
              : `raw:${JSON.stringify(row)}`;
          if (!cache.seen.has(key)) {
            cache.seen.add(key);
            cache.rows.push(row);
            added++;
          }
        }
        if (rows.length < pageLimit || added === 0) break;
        if (pageMaxSeq !== undefined) {
          const nextAfter = pageMaxSeq > 0 ? pageMaxSeq - 1 : 0;
          if (cache.hasCursor && nextAfter === reqAfter) break;
        }
      }
      if (cache.rows.length > 5000) {
        cache.rows = cache.rows.slice(-5000);
        const rebuilt = new Set<string>();
        for (const row of cache.rows) {
          const seqRaw = Number(row.sequence);
          const key = row.id !== undefined && row.id !== null && String(row.id).trim() !== ""
            ? `id:${String(row.id)}`
            : Number.isFinite(seqRaw)
              ? `seq:${String(Math.trunc(seqRaw))}:${JSON.stringify(row)}`
              : `raw:${JSON.stringify(row)}`;
          rebuilt.add(key);
        }
        cache.seen = rebuilt;
      }
      return { data: cache.rows.slice() };
    },
    enabled: Boolean(taskId),
    retry: false,
    refetchInterval: () => {
      const data = asJsonObject(detail.data);
      const status = String(asJsonObject(data.job).status ?? asJsonObject(data.task).status ?? "");
      return deepauditTaskActive(status) ? 4000 : false;
    },
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const task = asJsonObject(data.task);
  const status = String(job.status ?? task.status ?? "pending");
  const running = deepauditTaskActive(status);
  const terminal = taskIsTerminal(status);
  const usage = asJsonObject(data.usage);
  const findings = asJsonRows(data.findings);
  const rawEvents = useMemo(
    () => collapseDeepauditNoise(asJsonRows(eventsQuery.data?.data ?? data.events)),
    [eventsQuery.data?.data, data.events],
  );
  const mapped = useMemo(() => rawEvents.map(deepauditEvent), [rawEvents]);

  const sessions = useMemo<ConsoleSession[]>(() => {
    const keys = Array.from(new Set(mapped.map((item) => item.session).filter(Boolean)));
    return [
      { key: "all", role: "all", title: "Audit", subtitle: "All DeepAudit agents", status, live: running },
      ...keys.map((key) => ({
        key, role: "worker" as const, title: humanizeTaskKind(key), objective: `DeepAudit ${key}`,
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
        qc.invalidateQueries({ queryKey: ["deepaudit-task-simple", taskId] }),
        qc.invalidateQueries({ queryKey: ["deepaudit-task-simple-events", taskId] }),
        qc.invalidateQueries({ queryKey: ["deepaudit-tasks"] }),
      ]);
      toast.success("DeepAudit task updated");
    },
    onError: (error) => toast.error(errorText(error, "DeepAudit action failed")),
  });

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  return (
    <SimpleReviewTask
      taskId={taskId}
      framework="deepaudit"
      title={String(job.name || task.name || `Task #${taskId}`)}
      status={status}
      repository={String(job.repository ?? task.repository ?? "")}
      createdAt={String(job.created_at ?? task.created_at ?? "")}
      error={String(job.error ?? job.last_error ?? data.error ?? task.error_message ?? "")}
      model={String(usage.model ?? asJsonObject(job.options).model ?? task.model ?? "")}
      usage={usage}
      running={running}
      terminal={terminal}
      sessions={sessions}
      activeKey={activeKey}
      onSelect={setActiveKey}
      events={events}
      streaming={running && Boolean(eventsQuery.isFetching)}
      onRefresh={() => { void detail.refetch(); void eventsQuery.refetch(); }}
      refreshing={detail.isFetching || eventsQuery.isFetching}
      footerNote={terminal ? "This DeepAudit task is finished." : "DeepAudit runs its multi-agent audit autonomously."}
      findings={findings}
      emptyDescription={terminal ? "This DeepAudit task finished without confirmed findings." : "Confirmed findings from DeepAudit appear here as the audit runs."}
      actions={
        <>
          {running ? (
            <Button variant="outline" size="sm" onClick={() => action.mutate(() => deepauditApi.control(taskId, "stop"))} disabled={action.isPending}>
              {action.isPending ? <Loader2 className="animate-spin" /> : <Square />} Stop
            </Button>
          ) : (
            <Button variant="outline" size="sm" onClick={() => action.mutate(() => deepauditApi.control(taskId, "retry"))} disabled={action.isPending}>
              {action.isPending ? <Loader2 className="animate-spin" /> : <RotateCcw />} Retry
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={() => action.mutate(() => deepauditApi.syncTask(taskId))} disabled={action.isPending}>
            <RefreshCw className={action.isPending ? "animate-spin" : ""} /> Sync
          </Button>
        </>
      }
    />
  );
}
