import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi, shannonApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { buildTaskMetrics, formatTaskTokenCount } from "@/lib/task-metrics";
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
import { asJsonObject, asJsonRows, asText } from "@/components/json-record";

const TERMINAL = new Set(["completed", "failed", "timed_out", "timeout", "budget_exceeded", "cancelled", "canceled", "stopped", "partial"]);

function logEvents(text: string): ConsoleEvent[] {
  const lines = String(text || "").replace(/\x1b\[[0-9;]*m/g, "").replaceAll("\r", "").split("\n");
  const out: ConsoleEvent[] = [];
  for (let index = 0; index < lines.length; index++) {
    const raw = lines[index].trim();
    if (!raw) continue;
    const stamp = raw.match(/^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\]?\s*(.*)$/);
    const body = stamp ? stamp[2] : raw;
    const isError = /\b(ERROR|FATAL|CRITICAL|Traceback|Exception|FAILED)\b/.test(body);
    out.push({ key: `log-${index}`, ts: stamp?.[1], kind: "text", label: "Log", text: body, isError });
    if (out.length >= 2500) break;
  }
  return out;
}

export function ShannonTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedKey, setSelectedKey] = useState("all");
  const [liveConnected, setLiveConnected] = useState(false);

  const detail = useQuery({
    queryKey: ["shannon-task", taskId],
    queryFn: () => shannonApi.detail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const detailData = asJsonObject(query.state.data);
      const status = asJsonObject(asJsonObject(detailData.detail).status).status;
      const current = String(status ?? asJsonObject(detailData.job).status ?? "");
      return ["running", "queued"].includes(current) ? 8000 : false;
    },
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const data = asJsonObject(detail.data);
  const bundle = asJsonObject(data.detail);
  const job = asJsonObject(data.job);
  const task = asJsonObject(bundle.task);
  const status = asJsonObject(bundle.status);
  const actionsAvailable = data.actions_available !== false;
  const currentStatus = String(status.status ?? task.status ?? job.status ?? "unknown");
  const running = Boolean(status.running) || ["running", "queued"].includes(currentStatus);
  const terminal = TERMINAL.has(currentStatus.toLowerCase());
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: terminal ? false : 60_000,
  });
  const failure = String(status.failure_message ?? job.last_error ?? "");
  const scopeID = String(job.scope_id ?? task.scope_id ?? "");
  const scope = (scopes.data ?? []).find((item) => item.id === scopeID);
  const fallbackTarget = (() => { const raw = String(task.target_url ?? job.target_url ?? ""); try { return raw ? new URL(raw).hostname : ""; } catch { return raw; } })();
  const scopeText = scope?.domain ?? (fallbackTarget || scopeID || "-");
  const createdAt = task.created_at ?? job.created_at;
  const findings = asJsonRows(data.findings).length ? asJsonRows(data.findings) : asJsonRows(bundle.findings);
  const runs = useMemo(() => {
    const base = asJsonRows(bundle.runs);
    const intents = asJsonRows(bundle.intents);
    return [...base, ...intents.filter((intent) => !base.some((run) => String(run.key) === String(intent.key) && String(run.phase) === String(intent.phase)))];
  }, [bundle.intents, bundle.runs]);

  const sessions = useMemo<ConsoleSession[]>(() => {
    const root: ConsoleSession = { key: "all", role: "all", title: "Workflow", subtitle: "All agents", status: currentStatus, live: running };
    const workers: ConsoleSession[] = runs.map((run, index) => {
      const key = String(run.key ?? run.label ?? run.phase ?? `run-${index}`);
      const bits = [asText(run.phase ?? run.label), Number(run.turns ?? 0) > 0 ? `${Number(run.turns)} turns` : "", Number(run.total_tokens ?? 0) > 0 ? `${formatTaskTokenCount(Number(run.total_tokens))} tokens` : ""].filter(Boolean).join(" · ");
      const state = String(run.status ?? "unknown");
      return { key: `run:${key}`, role: "worker", title: String(run.label || key), objective: String(run.error || bits || "Agent run"), status: state, live: running && state.toLowerCase() === "running" };
    });
    return [root, ...workers];
  }, [currentStatus, runs, running]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === selectedKey)) setSelectedKey("all");
  }, [selectedKey, sessions]);

  const active = sessions.find((session) => session.key === selectedKey) ?? sessions[0];
  const activeKey = active?.key ?? "all";
  const activeRun = activeKey.startsWith("run:")
    ? runs.find((run, index) => `run:${String(run.key ?? run.label ?? run.phase ?? `run-${index}`)}` === activeKey)
    : undefined;
  const logAgent = active?.role === "worker" && activeRun ? String(activeRun.key ?? "") : "";

  const logs = useQuery({
    queryKey: ["shannon-task-logs", taskId, logAgent],
    queryFn: () => shannonApi.logs(taskId, logAgent),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: running && !liveConnected ? 4000 : false,
  });

  const cachedStatus = String(asJsonObject(asJsonObject(asJsonObject(detail.data).detail).status).status ?? asJsonObject(asJsonObject(detail.data).job).status ?? "");
  const live = useLiveStream(
    taskId ? `/v1/frameworks/shannon/tasks/${encodeURIComponent(taskId)}/stream${logAgent ? `?agent=${encodeURIComponent(logAgent)}` : ""}` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length === 0) return;
      qc.setQueryData(["shannon-task", taskId], snapshot);
      const snapLogs = asJsonObject(snapshot.logs);
      if (Object.keys(snapLogs).length > 0) qc.setQueryData(["shannon-task-logs", taskId, logAgent], snapLogs);
    },
    Boolean(taskId) && Boolean(cachedStatus) && !TERMINAL.has(cachedStatus.toLowerCase()),
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const events = useMemo<ConsoleEvent[]>(() => {
    if (activeKey === "all") return logEvents(String(logs.data?.combined ?? "") || String(bundle.activity ?? ""));
    if (active?.role === "worker") return logs.error ? [] : logEvents(String(logs.data?.agent_log ?? ""));
    return [];
  }, [active?.role, activeKey, bundle.activity, logs.data?.agent_log, logs.data?.combined, logs.error]);

  const control = useMutation({
    mutationFn: (action: "cancel") => shannonApi.control(taskId, action),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["shannon-task", taskId] }),
        qc.invalidateQueries({ queryKey: ["shannon-tasks"] }),
      ]);
      toast.success("Shannon task updated");
    },
    onError: async (error) => {
      await qc.invalidateQueries({ queryKey: ["shannon-task", taskId] });
      toast.error(errorText(error, "Task control failed"));
    },
  });

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  const usageRow = asJsonObject(data.usage);
  const statusUsage = asJsonObject(status.usage);
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model: String(data.model ?? task.model ?? job.model ?? ""),
    tokens: {
      input: Number(usageRow.input_tokens ?? statusUsage.input_tokens ?? 0) || 0,
      output: Number(usageRow.output_tokens ?? statusUsage.output_tokens ?? 0) || 0,
      cacheRead: Number(usageRow.cache_read_tokens ?? statusUsage.cache_read_tokens ?? 0) || 0,
      cacheWrite: Number(usageRow.cache_write_tokens ?? statusUsage.cache_write_tokens ?? 0) || 0,
    },
  });

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={String(task.name ?? job.name ?? taskId)}
        badge={<StatusChip tone={currentStatus === "completed" ? "success" : ["failed", "timed_out", "budget_exceeded"].includes(currentStatus) ? "danger" : currentStatus === "partial" ? "warning" : "neutral"}>{currentStatus}</StatusChip>}
        description={`Task #${taskId} · Scope: ${scopeText}${createdAt ? ` · ${relativeTime(String(createdAt))}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="shannon" taskId={taskId} />
            {!terminal && (
              <Button variant="outline" size="sm" onClick={() => control.mutate("cancel")} disabled={!actionsAvailable || control.isPending}>
                <Ban /> Stop
              </Button>
            )}
          </>
        }
      />
      <TaskMetricGrid items={metrics} />
      {failure && <ErrorPanel error={new Error(failure)} />}
      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={setSelectedKey}
        events={events}
        taskStatus={currentStatus}
        taskPaused={false}
        streaming={live && !terminal}
        onRefresh={() => { void detail.refetch(); void logs.refetch(); }}
        refreshing={detail.isFetching || logs.isFetching}
        footerNote={terminal ? "This workflow is finished." : "Shannon runs autonomously. Live logs stream while the workflow is active."}
      />
      <Card>
        <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{findings.length}</span></CardTitle></CardHeader>
        <CardContent className={findings.length === 0 ? "" : "p-0"}>
          {findings.length === 0 ? (
            <EmptyState title={terminal ? "No findings recorded" : "No findings yet"} description={terminal ? "This workflow finished without confirmed findings." : "Confirmed findings from Shannon appear here as the workflow runs."} />
          ) : (
            <Table>
              <TableHeader><TableRow><TableHead>Severity</TableHead><TableHead>Finding</TableHead></TableRow></TableHeader>
              <TableBody>
                {findings.map((finding, index) => {
                  const findingKey = String(finding.external_id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? "info");
                  const title = String(finding.title ?? finding.name ?? "Shannon finding");
                  const href = `/ops/frameworks/shannon/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
                  return (
                    <TableRow key={findingKey} className="cursor-pointer" onClick={() => navigate(href)}>
                      <TableCell><StatusChip tone={severity === "critical" || severity === "high" ? "danger" : severity === "medium" ? "warning" : "info"}>{severity}</StatusChip></TableCell>
                      <TableCell className="max-w-[620px] truncate text-foreground">{title}</TableCell>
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
