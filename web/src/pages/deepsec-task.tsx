import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Loader2, Play, RotateCcw, Square } from "lucide-react";
import { toast } from "sonner";
import { artexApi, deepsecApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { useLiveStream } from "@/lib/stream";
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

const ACTIVE = ["queued", "running"];
const TERMINAL = ["completed", "failed", "stopped", "cancelled", "canceled", "timed_out", "timeout"];

function severityTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  switch (severity.toLowerCase()) {
    case "critical": return "danger";
    case "high":
    case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

function toEvent(row: JsonRecord, index: number): ConsoleEvent {
  const kind = String(row.kind ?? "text");
  const message = String(row.message ?? row.label ?? "");
  const isError = Boolean(row.is_error) || kind === "error";
  return {
    key: String(row.id ?? `deepsec-${index}`),
    ts: String(row.at ?? ""),
    kind: isError ? "error" : kind,
    label: String(row.label ?? kind.replaceAll("_", " ")),
    tool: row.tool ? String(row.tool) : undefined,
    text: message || String(row.label ?? ""),
    isError,
  };
}

export function DeepsecTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedKey, setSelectedKey] = useState("");
  const [downloadingPath, setDownloadingPath] = useState("");
  const [liveConnected, setLiveConnected] = useState(false);

  const detail = useQuery({
    queryKey: ["deepsec-task-detail", taskId],
    queryFn: () => deepsecApi.detail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const status = String(asJsonObject(asJsonObject(query.state.data).job).status ?? "");
      return ACTIVE.includes(status) ? 5000 : false;
    },
  });

  const cachedData = asJsonObject(detail.data);
  const cachedStatus = String(asJsonObject(cachedData.job).status ?? "");
  const cachedTerminal = Boolean(cachedStatus) && TERMINAL.includes(cachedStatus.toLowerCase());
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: cachedTerminal ? false : 60_000,
  });
  const liveEnabled = Boolean(taskId) && ACTIVE.includes(cachedStatus);
  const live = useLiveStream(
    taskId ? `/v1/frameworks/deepsec/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length > 0) qc.setQueryData(["deepsec-task-detail", taskId], snapshot);
    },
    liveEnabled,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const stop = useMutation({
    mutationFn: () => deepsecApi.stop(taskId),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["deepsec-task-detail", taskId] }),
        qc.invalidateQueries({ queryKey: ["deepsec-tasks"] }),
      ]);
      toast.success("DeepSec scan stopped");
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : "Stop failed"),
  });

  const control = useMutation({
    mutationFn: (action: "resume" | "retry" | "export") => {
      if (action === "resume") return deepsecApi.resume(taskId);
      if (action === "retry") return deepsecApi.retry(taskId);
      return deepsecApi.exportTask(taskId, { format: "json" });
    },
    onSuccess: async (_result, action) => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["deepsec-task-detail", taskId] }),
        qc.invalidateQueries({ queryKey: ["deepsec-tasks"] }),
      ]);
      toast.success(action === "export" ? "DeepSec export started" : action === "retry" ? "DeepSec task retried" : "DeepSec task resumed");
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : "DeepSec action failed"),
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const status = String(job.status ?? "queued");
  const phase = String(job.phase ?? "queued");
  const running = ACTIVE.includes(status);
  const terminal = TERMINAL.includes(status.toLowerCase());
  const findings = useMemo(() => asJsonRows(data.findings), [data.findings]);
  const runs = useMemo(() => asJsonRows(data.runs), [data.runs]);
  const rawEvents = useMemo(() => asJsonRows(data.events), [data.events]);
  const usage = asJsonObject(data.usage);
  const model = String(data.model ?? "");
  const reports = asJsonRows(data.reports);
  const artifacts = asJsonRows(data.artifacts);
  const reportQuery = useQuery({
    queryKey: ["deepsec-task-report", taskId, reports.length],
    queryFn: () => deepsecApi.report(taskId),
    enabled: Boolean(taskId) && reports.length > 0,
    retry: false,
  });

  const sessions = useMemo<ConsoleSession[]>(() => {
    const scanRun = runs.filter((run) => String(run.type ?? "") === "scan").at(-1);
    const processRun = runs.filter((run) => String(run.type ?? "") === "process").at(-1);
    const runStatus = (run: JsonRecord | undefined, fallback: string) => {
      if (run) return String(run.phase ?? "") === "done" ? "completed" : String(run.phase ?? "") === "error" ? "failed" : fallback;
      return fallback;
    };
    const scanStatus = phase === "scan" && running ? "running"
      : status === "failed" && phase === "scan" ? "failed"
        : runStatus(scanRun, scanRun ? "completed" : "queued");
    const processStatus = phase === "process" && running ? "running"
      : status === "failed" && phase === "process" ? "failed"
        : runStatus(processRun, processRun ? "completed" : "queued");
    return [
      {
        key: "scan",
        role: "worker",
        title: "Scan",
        objective: "DeepSec init: scaffold, threat model, coverage, generated matchers, and scan",
        status: scanStatus,
        live: scanStatus === "running",
      },
      {
        key: "process",
        role: "worker",
        title: "Review",
        objective: "AI investigation of candidate files",
        status: processStatus,
        live: processStatus === "running",
      },
    ];
  }, [phase, running, runs, status]);

  useEffect(() => {
    if (selectedKey && !sessions.some((session) => session.key === selectedKey)) setSelectedKey("");
  }, [selectedKey, sessions]);

  const activeSession = sessions.find((session) => session.key === selectedKey)
    ?? sessions.find((session) => session.live)
    ?? sessions[0];
  const activeKey = activeSession?.key ?? "scan";

  const events = useMemo<ConsoleEvent[]>(() => {
    return rawEvents
      .map((row, index) => ({ row, index }))
      .filter(({ row }) => String(row.session ?? "scan") === activeKey)
      .map(({ row, index }) => toEvent(row, index));
  }, [activeKey, rawEvents]);

  if (detail.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  }
  if (detail.error) {
    return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;
  }

  const tokenInput = Number(usage.input_tokens ?? 0) || 0;
  const tokenOutput = Number(usage.output_tokens ?? 0) || 0;
  const tokenCacheRead = Number(usage.cache_read_tokens ?? 0) || 0;
  const tokenCacheWrite = Number(usage.cache_write_tokens ?? 0) || 0;
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model,
    tokens: { input: tokenInput, output: tokenOutput, cacheRead: tokenCacheRead, cacheWrite: tokenCacheWrite },
  });
  const reportData = asJsonObject(reportQuery.data);
  const reportContent = String(reportData.content ?? "");
  const reportName = String(reportData.name ?? "");

  const downloadOne = async (path: string) => {
    if (!path || downloadingPath) return;
    setDownloadingPath(path);
    try {
      await deepsecApi.downloadArtifact(taskId, path);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Artifact download failed");
    } finally {
      setDownloadingPath("");
    }
  };

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={String(job.name || `Task #${taskId}`)}
        badge={<StatusChip tone={status === "completed" ? "success" : status === "failed" ? "danger" : status === "stopped" ? "warning" : "neutral"}>
              {status}
            </StatusChip>}
        description={`Task #${taskId} · ${String(job.repository ?? "repository")}${job.created_at ? ` · ${relativeTime(String(job.created_at))}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="deepsec" taskId={taskId} />
            {running ? (
              <Button variant="outline" size="sm" onClick={() => stop.mutate()} disabled={stop.isPending}>
                {stop.isPending ? <Loader2 className="animate-spin" /> : <Square />} Stop
              </Button>
            ) : (
              <>
                <Button variant="outline" size="sm" onClick={() => control.mutate("resume")} disabled={control.isPending}>
                  {control.isPending ? <Loader2 className="animate-spin" /> : <Play />} Resume
                </Button>
                <Button variant="outline" size="sm" onClick={() => control.mutate("retry")} disabled={control.isPending}>
                  {control.isPending ? <Loader2 className="animate-spin" /> : <RotateCcw />} Retry
                </Button>
              </>
            )}
            <Button variant="outline" size="sm" onClick={() => control.mutate("export")} disabled={control.isPending || running}>
              {control.isPending ? <Loader2 className="animate-spin" /> : <Download />} Export JSON
            </Button>
          </>
        }
      />

      <TaskMetricGrid items={metrics} />

      {job.last_error ? <ErrorPanel error={new Error(String(job.last_error))} /> : null}

      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={setSelectedKey}
        events={events}
        taskStatus={status}
        taskPaused={false}
        streaming={live && !terminal}
        onRefresh={() => void detail.refetch()}
        refreshing={detail.isFetching}
        footerNote={terminal ? "This scan is finished." : "DeepSec runs its full init workflow with read-only source inspection."}
      />

      {reports.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-[13px]">Report <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{reportName || `${reports.length} file${reports.length === 1 ? "" : "s"}`}</span></CardTitle>
          </CardHeader>
          <CardContent>
            {reportQuery.error ? (
              <ErrorPanel error={reportQuery.error} />
            ) : reportContent ? (
              <pre className="max-h-[46vh] overflow-auto whitespace-pre-wrap break-words rounded-[8px] border border-border bg-panel-2 p-3 font-mono text-[11px] leading-relaxed text-muted">{reportContent}</pre>
            ) : (
              <p className="text-[12px] text-muted-2">{reportQuery.isLoading ? "Loading report…" : "No report content recorded."}</p>
            )}
          </CardContent>
        </Card>
      )}

      {artifacts.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-[13px]">Artifacts <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{artifacts.length}</span></CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Kind</TableHead>
                  <TableHead>Modified</TableHead>
                  <TableHead className="text-right">Download</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {artifacts.map((artifact, index) => {
                  const path = String(artifact.path ?? "");
                  return (
                    <TableRow key={path || String(index)}>
                      <TableCell className="max-w-[520px]">
                        <div className="truncate font-medium text-foreground">{String(artifact.name ?? path)}</div>
                        <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-2">{path}</div>
                      </TableCell>
                      <TableCell className="font-mono text-[10.5px] text-muted-2">{String(artifact.kind ?? "artifact")}</TableCell>
                      <TableCell className="text-muted-2">{artifact.modified_at ? relativeTime(String(artifact.modified_at)) : "-"}</TableCell>
                      <TableCell className="text-right">
                        <Button variant="ghost" size="sm" onClick={() => void downloadOne(path)} disabled={!path || Boolean(downloadingPath)}>
                          {downloadingPath === path ? <Loader2 className="animate-spin" /> : <Download />} Download
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {findings.length === 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{findings.length}</span></CardTitle></CardHeader>
          <CardContent>
            <EmptyState
              title={terminal ? "No findings recorded" : "No findings yet"}
              description={terminal ? "DeepSec finished without finding a code-confirmed vulnerability." : "Confirmed DeepSec findings appear here as files are reviewed."}
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{findings.length}</span></CardTitle></CardHeader>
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
                  const findingKey = String(finding.external_id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? "info");
                  const title = String(finding.title ?? finding.name ?? finding.vuln_class ?? "DeepSec finding");
                  const href = `/ops/frameworks/deepsec/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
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
                      <TableCell><StatusChip tone={severityTone(severity)}>{severity}</StatusChip></TableCell>
                      <TableCell className="max-w-[720px]">
                        <div className="truncate font-medium text-foreground">{title}</div>
                        {finding.file_path ? (
                          <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-2">
                            {String(finding.file_path)}{Array.isArray(finding.line_numbers) && finding.line_numbers.length ? `:${finding.line_numbers.join(",")}` : ""}
                          </div>
                        ) : null}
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
