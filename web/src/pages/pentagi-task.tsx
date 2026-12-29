import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PauseOctagon } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi, pentagiApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { findingDisplayTitle } from "@/lib/framework-finding";
import {
  buildPentagiEvents, isActiveRunState, isQueuedRunState, sortPentagiRuns, textOf,
} from "@/lib/pentagi-events";
import { useLiveStream } from "@/lib/stream";
import { errorText } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { TraceDownloadButton } from "@/components/trace-download-button";
import { TaskMetricGrid } from "@/components/task-metrics";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

const TERMINAL = new Set(["finished", "completed", "done", "failed", "cancelled", "canceled", "stopped", "timeout", "timed_out", "budget_exceeded"]);

function statusLabel(status: string) {
  if (status === "created") return "preparing";
  if (status === "approving") return "approval in progress";
  return status.replaceAll("_", " ");
}

function effectiveStatus(value: JsonRecord) {
  const taskStatus = String(asJsonObject(value.task).status ?? "");
  const jobStatus = String(asJsonObject(value.job).status ?? "");
  if (TERMINAL.has(jobStatus)) return jobStatus;
  if (TERMINAL.has(taskStatus)) return taskStatus;
  return taskStatus || jobStatus;
}

function findingSummaryPreview(finding: JsonRecord): string {
  const data = asJsonObject(finding.data);
  const raw = textOf(
    finding.summary || data.summary || data.description || data.impact || data.reason || finding.evidence || data.key_evidence || "",
  ).replace(/\s+/g, " ").trim();
  if (!raw || raw === "..." || raw === "…") return "";
  return raw.length > 160 ? `${raw.slice(0, 157).trimEnd()}…` : raw;
}

export function PentagiTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedKey, setSelectedKey] = useState("all");
  const userSelectedRef = useRef(false);

  useEffect(() => {
    setSelectedKey("all");
    userSelectedRef.current = false;
  }, [taskId]);

  const handleSelectSession = (key: string) => {
    userSelectedRef.current = true;
    setSelectedKey(key);
  };

  const [liveConnected, setLiveConnected] = useState(false);
  const detail = useQuery({
    queryKey: ["pentagi-task-detail", taskId],
    queryFn: () => pentagiApi.uiDetail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const current = effectiveStatus(asJsonObject(query.state.data));
      return current && TERMINAL.has(current) ? false : 15000;
    },
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });

  const cachedStatus = effectiveStatus(asJsonObject(detail.data));
  const cachedTerminal = Boolean(cachedStatus) && TERMINAL.has(cachedStatus.toLowerCase());
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: cachedTerminal ? false : 60_000,
  });
  const liveEnabled = Boolean(taskId) && Boolean(cachedStatus) && !cachedTerminal;
  const live = useLiveStream(
    taskId ? `/v1/frameworks/pentagi/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(asJsonObject(value).task);
      if (Object.keys(snapshot).length > 0) qc.setQueryData(["pentagi-task-detail", taskId], snapshot);
    },
    liveEnabled,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const control = useMutation({
    mutationFn: (input: { action: "stop" | "input"; text?: string }) => pentagiApi.control(taskId, input.action === "input" ? { action: "input", text: input.text } : { action: "stop" }),
    onSuccess: async (_result, variables) => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["pentagi-task-detail", taskId] }),
        qc.invalidateQueries({ queryKey: ["pentagi-tasks"] }),
      ]);
      if (variables.action === "stop") toast.success("Task stopped");
    },
    onError: (err) => toast.error(errorText(err, "Task control failed")),
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const task = asJsonObject(data.task);
  const displayID = String(job.task_id ?? task.task_id ?? taskId);
  const status = effectiveStatus(data) || "unknown";
  const pending = status === "pending_approval" || status === "approving";
  const terminal = TERMINAL.has(status);
  const running = !terminal && !pending;
  const scopeID = String(job.scope_id ?? task.scope_id ?? "");
  const scope = (scopes.data ?? []).find((item) => item.id === scopeID);
  const findings = asJsonRows(data.findings);
  const errorTextValue = String(data.error ?? job.last_error ?? "");
  const usage = asJsonObject(data.usage);
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model: String(data.model ?? task.model ?? ""),
    tokens: {
      input: Number(usage.input_tokens ?? 0) || 0,
      output: Number(usage.output_tokens ?? 0) || 0,
      cacheRead: Number(usage.cache_read_tokens ?? 0) || 0,
      cacheWrite: Number(usage.cache_write_tokens ?? 0) || 0,
    },
  });

  const tasks = useMemo(() => asJsonRows(data.tasks), [data.tasks]);
  const runs = useMemo(() => sortPentagiRuns(asJsonRows(data.runs)), [data.runs]);
  const activity = useMemo(() => asJsonRows(data.activity), [data.activity]);

  const activityCountBySubtask = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of activity) {
      const sub = row.subtask_id ?? row.run_id;
      if (sub === undefined || sub === null || sub === "") continue;
      // Count structured steps rather than raw PTY echoes so badges match the feed.
      if (String(row.kind ?? "") === "terminal") continue;
      const key = String(sub);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return counts;
  }, [activity]);

  const sessions = useMemo<ConsoleSession[]>(() => {
    const activeCount = runs.filter((r) => isActiveRunState(String(r.status ?? ""))).length;
    const queuedCount = runs.filter((r) => isQueuedRunState(String(r.status ?? ""))).length;
    const flowSubtitle = activeCount > 0
      ? `${activeCount} active${queuedCount > 0 ? ` · ${queuedCount} queued` : ""}`
      : "All activity";

    const root: ConsoleSession = {
      key: "all",
      role: "all",
      title: "Flow",
      subtitle: flowSubtitle,
      status,
      live: running && ["running", "active"].includes(status.toLowerCase()),
    };
    const taskSessions: ConsoleSession[] = tasks.map((row, index) => {
      const id = String(row.id ?? index);
      const state = String(row.status ?? status);
      return {
        key: `task:${id}`,
        role: "root",
        title: String(row.title || `Task #${id}`),
        subtitle: `Task #${id}`,
        objective: textOf(row.input ?? row.result ?? row.title ?? ""),
        status: state,
        live: running && isActiveRunState(state),
      };
    });
    const workers: ConsoleSession[] = runs.map((row, index) => {
      const id = String(row.id ?? index);
      const state = String(row.status ?? "unknown");
      const count = activityCountBySubtask.get(id) ?? 0;
      const queued = isQueuedRunState(state) && count === 0 && !textOf(row.result ?? "").trim();
      return {
        key: `run:${id}`,
        role: "worker",
        title: String(row.title || `Worker #${id}`),
        objective: textOf(row.description ?? row.context ?? row.result ?? ""),
        status: state,
        live: running && isActiveRunState(state),
        count: count > 0 ? count : undefined,
        collapsedGroup: queued ? "Queued" : undefined,
      };
    });
    return [root, ...taskSessions, ...workers];
  }, [activityCountBySubtask, running, runs, status, tasks]);

  // Focus the live active worker on initial open so the operator immediately
  // sees what PentAGI is doing instead of scrolling past queued subtasks.
  useEffect(() => {
    if (userSelectedRef.current) return;
    const liveWorker = sessions.find((s) => s.role === "worker" && s.live);
    if (liveWorker && selectedKey === "all") {
      setSelectedKey(liveWorker.key);
    }
  }, [selectedKey, sessions]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === selectedKey)) {
      userSelectedRef.current = false;
      setSelectedKey("all");
    }
  }, [selectedKey, sessions]);

  const active = sessions.find((session) => session.key === selectedKey) ?? sessions[0];
  const activeKey = active?.key ?? "all";
  const events = useMemo<ConsoleEvent[]>(() => {
    if (activeKey === "all" || active?.role === "all") {
      return buildPentagiEvents(activity);
    }
    if (activeKey.startsWith("task:")) {
      const id = activeKey.slice(5);
      const filtered = activity.filter((row) => String(row.task_id ?? "") === id);
      return buildPentagiEvents(filtered);
    }
    const id = activeKey.slice(4);
    const run = runs.find((row, index) => String(row.id ?? index) === id);
    const filtered = activity.filter((row) => {
      const runID = String(row.subtask_id ?? row.run_id ?? "");
      return runID !== "" && runID === id;
    });
    return buildPentagiEvents(filtered, { subtask: run });
  }, [active?.role, activeKey, activity, runs]);

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  const canMessage = running && active?.role !== "worker";

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={String(job.name || `#${displayID}`)}
        badge={<StatusChip tone={status === "finished" ? "success" : status === "failed" || status === "budget_exceeded" ? "danger" : pending || status === "created" ? "warning" : "neutral"}>{statusLabel(status)}</StatusChip>}
        description={`Task #${displayID} · Scope: ${scope ? (scope.domain || scope.value || scope.id) : scopeID || "-"}${job.created_at ? ` · ${relativeTime(String(job.created_at))}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="pentagi" taskId={displayID} />
            {running && <Button variant="outline" size="sm" onClick={() => control.mutate({ action: "stop" })} disabled={control.isPending}><PauseOctagon /> Stop</Button>}
          </>
        }
      />
      <TaskMetricGrid items={metrics} />
      {errorTextValue ? <ErrorPanel error={new Error(errorTextValue)} /> : null}
      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={handleSelectSession}
        events={events}
        taskStatus={status}
        taskPaused={false}
        streaming={live && !terminal}
        onRefresh={() => void detail.refetch()}
        refreshing={detail.isFetching}
        composer={canMessage ? {
          placeholder: "Message the flow…",
          ariaLabel: "Message PentAGI flow",
          disabled: control.isPending,
          hint: "Sent to the running PentAGI flow as a scoped instruction.",
          onSend: async (message) => { await control.mutateAsync({ action: "input", text: message }); },
        } : undefined}
        footerNote={terminal ? "This flow is finished." : pending ? "Flow is waiting for approval." : undefined}
      />
      <Card>
        <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{findings.length}</span></CardTitle></CardHeader>
        <CardContent className={findings.length === 0 ? "" : "p-0"}>
          {findings.length === 0 ? (
            <EmptyState title={terminal ? "No findings recorded" : "No findings yet"} description={terminal ? "This flow finished without confirmed findings." : "Confirmed findings from PentAGI appear here as the flow runs."} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[100px]">Severity</TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead className="hidden md:table-cell">Digest</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.map((finding, index) => {
                  const findingKey = String(finding.external_id ?? asJsonObject(finding.data).id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? asJsonObject(finding.data).severity ?? "info");
                  const title = findingDisplayTitle(finding, "PentAGI finding");
                  const digest = findingSummaryPreview(finding);
                  const href = `/ops/frameworks/pentagi/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
                  return (
                    <TableRow key={findingKey} className="cursor-pointer" onClick={() => navigate(href)}>
                      <TableCell><StatusChip tone={severity === "critical" || severity === "high" ? "danger" : severity === "medium" ? "warning" : "info"}>{severity}</StatusChip></TableCell>
                      <TableCell className="max-w-[420px] truncate font-medium text-foreground">{title}</TableCell>
                      <TableCell className="hidden max-w-[460px] truncate text-[12px] text-muted md:table-cell">{digest || "-"}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
