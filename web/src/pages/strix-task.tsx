import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play, Square } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi, strixApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { useLiveStream } from "@/lib/stream";
import { PageHeader } from "@/components/page-header";
import { TraceDownloadButton } from "@/components/trace-download-button";
import { TaskMetricGrid } from "@/components/task-metrics";
import { StrixSessions } from "@/components/strix-sessions";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows } from "@/components/json-record";

const FINAL_TASK_STATUSES = ["completed", "failed", "cancelled", "stopped", "interrupted", "timed_out", "token_budget_exceeded"];
const LOCKED_TASK_STATUSES = [...FINAL_TASK_STATUSES, "cancelling", "timing_out"];

function sevTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  switch (severity.toLowerCase()) {
    case "critical": return "danger";
    case "high":
    case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

export function StrixTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const [liveConnected, setLiveConnected] = useState(false);
  const detail = useQuery({
    queryKey: ["strix-task-detail", taskId],
    queryFn: () => strixApi.uiDetail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const data = asJsonObject(query.state.data);
      const task = asJsonObject(data.task);
      const job = asJsonObject(data.job);
      const status = String(task.status ?? job.status ?? "unknown");
      return FINAL_TASK_STATUSES.includes(status) ? false : 8000;
    },
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });

  const cachedData = asJsonObject(detail.data);
  const cachedStatus = String(asJsonObject(cachedData.task).status ?? asJsonObject(cachedData.job).status ?? "");
  const cachedTerminal = Boolean(cachedStatus) && FINAL_TASK_STATUSES.includes(cachedStatus.toLowerCase());
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: cachedTerminal ? false : 60_000,
  });
  const liveEnabled = Boolean(taskId) && Boolean(cachedStatus) && !cachedTerminal;
  const live = useLiveStream(
    taskId ? `/v1/frameworks/strix/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length === 0) return;
      qc.setQueryData(["strix-task-detail", taskId], (current) => ({
        ...asJsonObject(current),
        ...snapshot,
      }));
      const snapshotTask = asJsonObject(snapshot.task);
      const snapshotJob = asJsonObject(snapshot.job);
      const snapshotStatus = String(snapshotTask.status ?? snapshotJob.status ?? "").toLowerCase();
      if (FINAL_TASK_STATUSES.includes(snapshotStatus)) {
        void qc.invalidateQueries({ queryKey: ["strix-task-detail", taskId] });
      }
    },
    liveEnabled,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const control = useMutation({
    mutationFn: (action: "pause" | "resume" | "cancel") => strixApi.control(taskId, action),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["strix-task-detail", taskId] }),
        qc.invalidateQueries({ queryKey: ["strix-tasks"] }),
      ]);
      toast.success("Task updated");
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : "Task control failed"),
  });

  const events = useMemo(() => asJsonRows(cachedData.events), [cachedData.events]);
  const agents = useMemo(() => asJsonRows(cachedData.agents), [cachedData.agents]);

  if (detail.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  }
  if (detail.error) {
    return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;
  }

  const data = cachedData;
  const task = asJsonObject(data.task);
  const job = asJsonObject(data.job);
  const taskStatus = String(task.status ?? job.status ?? "unknown").toLowerCase();
  const paused = taskStatus === "paused" || Boolean(task.paused);
  const locked = LOCKED_TASK_STATUSES.includes(taskStatus);
  const terminal = FINAL_TASK_STATUSES.includes(taskStatus);
  const scopeID = String(task.scope_id ?? job.scope_id ?? "");
  const scope = (scopes.data ?? []).find((item) => item.id === scopeID);
  const scopeName = scope?.domain ?? (scopeID || "no scope");
  const createdAt = String(task.created_at ?? job.created_at ?? "");
  const errorText = String(data.detail_error ?? job.last_error ?? task.last_error ?? "");
  const findings = asJsonRows(data.findings);
  const usage = asJsonObject(data.usage);
  const usageSummary = asJsonObject(data.usage_summary);
  const tokenInput = Number(usage.input_tokens ?? usageSummary.input_tokens ?? 0) || 0;
  const tokenOutput = Number(usage.output_tokens ?? usageSummary.output_tokens ?? 0) || 0;
  const tokenCacheRead = Number(usage.cache_read_tokens ?? usageSummary.cache_read_tokens ?? 0) || 0;
  const tokenCacheWrite = Number(usage.cache_write_tokens ?? usageSummary.cache_write_tokens ?? 0) || 0;
  const model = String(data.model ?? usage.model ?? "");
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model,
    tokens: { input: tokenInput, output: tokenOutput, cacheRead: tokenCacheRead, cacheWrite: tokenCacheWrite },
  });

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={String(task.name ?? job.name ?? `Task #${taskId}`)}
        badge={<StatusChip tone={taskStatus === "completed" ? "success" : ["failed", "timed_out", "cancelled"].includes(taskStatus) ? "danger" : paused ? "warning" : "neutral"}>
              {taskStatus}
            </StatusChip>}
        description={`Task #${taskId} · ${scopeName}${createdAt ? ` · ${relativeTime(createdAt)}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="strix" taskId={taskId} />
            {!locked && (
              <>
                <Button variant="outline" size="sm" onClick={() => control.mutate(paused ? "resume" : "pause")} disabled={control.isPending}>
                  {paused ? <Play /> : <Pause />} {paused ? "Resume" : "Pause"}
                </Button>
                <Button variant="outline" size="sm" onClick={() => control.mutate("cancel")} disabled={control.isPending}>
                  <Square /> Stop
                </Button>
              </>
            )}
          </>
        }
      />

      <TaskMetricGrid items={metrics} />

      {Boolean(errorText) && <ErrorPanel error={new Error(errorText)} />}

      <StrixSessions
        taskId={taskId}
        taskStatus={taskStatus}
        taskPaused={paused}
        events={events}
        agents={agents}
        streaming={live && !terminal}
        onRefresh={() => void detail.refetch()}
        refreshing={detail.isFetching}
      />

      {findings.length === 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings</CardTitle></CardHeader>
          <CardContent>
            <EmptyState
              title={terminal ? "No findings recorded" : "No findings yet"}
              description={terminal
                ? "This task finished without confirmed findings."
                : "Confirmed findings from Strix appear here as the task runs. The live sessions above show progress in real time."}
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings</CardTitle></CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.map((finding, index) => {
                  const findingKey = String(finding.external_id ?? asJsonObject(finding.data).id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? asJsonObject(finding.data).severity ?? "info");
                  const title = String(finding.name ?? finding.title ?? finding.vuln_class ?? "Strix finding");
                  const href = `/ops/frameworks/strix/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
                  return (
                    <TableRow
                      key={findingKey}
                      role="link"
                      tabIndex={0}
                      aria-label={`Open ${title}`}
                      className="cursor-pointer focus-visible:bg-panel-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#008efa]/40"
                      onClick={() => navigate(href)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          navigate(href);
                        }
                      }}
                    >
                      <TableCell><StatusChip tone={sevTone(severity)}>{severity}</StatusChip></TableCell>
                      <TableCell className="max-w-[720px]">
                        <div className="truncate font-medium text-foreground">{title}</div>
                        {finding.summary ? <div className="mt-0.5 line-clamp-2 text-[11.5px] text-muted-2">{String(finding.summary)}</div> : null}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
