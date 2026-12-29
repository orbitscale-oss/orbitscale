import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { isTerminalFrameworkStatus } from "@/lib/framework-usage";
import { errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { TraceDownloadButton } from "@/components/trace-download-button";
import { EmptyState } from "@/components/empty-state";
import { ErrorPanel } from "@/components/error-panel";
import { ArtexSessions } from "@/components/artex-sessions";
import { TaskMetricGrid } from "@/components/task-metrics";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows } from "@/components/json-record";

function severityTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  switch (severity.toLowerCase()) {
    case "critical": return "danger";
    case "high":
    case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

export function FrameworkTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const detail = useQuery({
    queryKey: ["artex-task-detail", taskId],
    queryFn: () => artexApi.uiDetail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      const data = asJsonObject(query.state.data);
      const status = String(asJsonObject(data.task).status ?? asJsonObject(data.job).status ?? "");
      return status && isTerminalFrameworkStatus(status) ? false : 8000;
    },
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const detailData = asJsonObject(detail.data);
  const detailStatus = String(asJsonObject(detailData.task).status ?? asJsonObject(detailData.job).status ?? "");
  const isDetailTerminal = Boolean(detailStatus) && isTerminalFrameworkStatus(detailStatus);
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: isDetailTerminal ? false : 60_000,
  });

  const control = useMutation({
    mutationFn: (action: "pause" | "resume") => artexApi.control(taskId, action),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["artex-task-detail", taskId] }),
        qc.invalidateQueries({ queryKey: ["artex-tasks"] }),
      ]);
      toast.success("Task updated");
    },
    onError: (err) => toast.error(errorText(err, "Task control failed")),
  });

  if (detail.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  }
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  const data = asJsonObject(detail.data);
  const task = asJsonObject(data.task);
  const job = asJsonObject(data.job);
  const llm = asJsonObject(data.llm);
  const llmRow = asJsonObject(llm.mainagent ?? llm.planner ?? llm.worker);
  const model = String(data.model ?? llmRow.model ?? "");
  const displayID = String(job.task_id ?? task.task_id ?? taskId);
  const displayName = String(task.name ?? job.name ?? "").trim();
  const taskStatus = String(task.status ?? job.status ?? "unknown");
  const scopeID = String(job.scope_id ?? task.scope_id ?? "");
  const scope = (scopes.data ?? []).find((item) => item.id === scopeID);
  const createdAt = String(task.created_at ?? job.created_at ?? "");
  const paused = taskStatus === "paused";
  const terminal = isTerminalFrameworkStatus(taskStatus);
  const findings = asJsonRows(data.findings);
  const errorTextValue = String(data.error ?? data.task_error ?? "");
  const tokenTotal = asJsonObject(asJsonObject(data.tokens).total ?? data.tokens);
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model,
    tokens: {
      input: Number(tokenTotal.input_tokens ?? 0) || 0,
      output: Number(tokenTotal.output_tokens ?? 0) || 0,
      cacheRead: Number(tokenTotal.cache_read_tokens ?? 0) || 0,
      cacheWrite: Number(tokenTotal.cache_write_tokens ?? 0) || 0,
    },
  });

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={displayName || `Task #${displayID}`}
        badge={<StatusChip tone={taskStatus === "completed" || taskStatus === "done" ? "success" : taskStatus === "failed" || taskStatus === "timeout" ? "danger" : paused ? "warning" : "neutral"}>{taskStatus}</StatusChip>}
        description={`Task #${displayID} · ${scope ? scopeLabel(scope) : scopeID || "no scope"}${createdAt ? ` · ${relativeTime(createdAt)}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="artex" taskId={displayID} />
            {!terminal && (
              <Button variant="outline" size="sm" onClick={() => control.mutate(paused ? "resume" : "pause")} disabled={control.isPending}>
                {paused ? <Play /> : <Pause />} {paused ? "Resume" : "Pause"}
              </Button>
            )}
          </>
        }
      />

      <TaskMetricGrid items={metrics} />

      {errorTextValue ? <ErrorPanel error={new Error(errorTextValue)} /> : null}

      <ArtexSessions taskId={displayID} taskStatus={taskStatus} taskPaused={paused} />

      <Card>
        <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">{findings.length}</span></CardTitle></CardHeader>
        <CardContent className={findings.length === 0 ? "" : "p-0"}>
          {findings.length === 0 ? (
            <EmptyState
              title={terminal ? "No findings recorded" : "No findings yet"}
              description={terminal ? "This task finished without confirmed findings." : "Confirmed findings from ARTEX appear here as the task runs."}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.map((finding, index) => {
                  const findingKey = String(finding.external_id ?? finding.finding_id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? asJsonObject(finding.data).severity ?? "unknown");
                  const title = String(finding.name ?? finding.title ?? finding.vuln_class ?? "Finding");
                  const href = `/ops/artex/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
                  return (
                    <TableRow key={findingKey} className="cursor-pointer" onClick={() => navigate(href)}>
                      <TableCell><StatusChip tone={severityTone(severity)}>{severity}</StatusChip></TableCell>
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
