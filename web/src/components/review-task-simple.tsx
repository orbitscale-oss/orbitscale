import type { ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { artexApi } from "@/lib/api";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { findingDisplayTitle } from "@/lib/framework-finding";
import { relativeTime } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { TaskMetricGrid } from "@/components/task-metrics";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { StatusChip } from "@/components/pages/status-chip";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, type JsonRecord } from "@/components/json-record";

function statusTone(status: string): "success" | "danger" | "warning" | "neutral" | "info" {
  switch (status.toLowerCase()) {
    case "completed":
    case "complete":
    case "done":
    case "success": return "success";
    case "failed":
    case "error":
    case "timed_out":
    case "timeout": return "danger";
    case "stopped":
    case "cancelled":
    case "canceled":
    case "paused": return "warning";
    case "running":
    case "active":
    case "queued":
    case "pending": return "info";
    default: return "neutral";
  }
}

function severityTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  switch (severity.toLowerCase()) {
    case "critical": return "danger";
    case "high":
    case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

type SimpleReviewTaskProps = {
  taskId: string;
  framework: "deepaudit" | "metis" | "orbverify";
  title: string;
  status: string;
  repository?: string;
  createdAt?: string;
  actions?: ReactNode;
  error?: string;
  model?: string;
  usage?: JsonRecord;
  running: boolean;
  terminal: boolean;
  sessions: ConsoleSession[];
  activeKey: string;
  onSelect: (key: string) => void;
  events: ConsoleEvent[];
  streaming: boolean;
  onRefresh: () => void;
  refreshing: boolean;
  footerNote: string;
  findings: JsonRecord[];
  emptyDescription?: string;
};

export function SimpleReviewTask({
  taskId, framework, title, status, repository, createdAt, actions, error, model, usage,
  terminal, sessions, activeKey, onSelect, events, streaming, onRefresh, refreshing,
  footerNote, findings, emptyDescription,
}: SimpleReviewTaskProps) {
  const navigate = useNavigate();
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: terminal ? false : 60_000,
  });
  const usageMap = asJsonObject(usage);
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model,
    tokens: {
      input: Number(usageMap.input_tokens ?? 0) || 0,
      output: Number(usageMap.output_tokens ?? 0) || 0,
      cacheRead: Number(usageMap.cache_read_tokens ?? 0) || 0,
      cacheWrite: Number(usageMap.cache_write_tokens ?? 0) || 0,
    },
  });

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={title || `Task #${taskId}`}
        badge={<StatusChip tone={statusTone(status)}>{status}</StatusChip>}
        description={`Task #${taskId}${repository ? ` · ${repository}` : ""}${createdAt ? ` · ${relativeTime(createdAt)}` : ""}`}
        actions={actions}
      />

      <TaskMetricGrid items={metrics} />

      {error ? <ErrorPanel error={new Error(error)} /> : null}

      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={onSelect}
        events={events}
        taskStatus={status}
        taskPaused={false}
        streaming={streaming}
        onRefresh={onRefresh}
        refreshing={refreshing}
        footerNote={footerNote}
      />

      {findings.length === 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings <span className="ml-1.5 font-mono text-[10px] font-normal text-muted-2">0</span></CardTitle></CardHeader>
          <CardContent>
            <EmptyState
              title={terminal ? "No findings recorded" : "No findings yet"}
              description={emptyDescription || (terminal
                ? "This task finished without confirmed findings."
                : "Confirmed findings appear here as the task runs. The live session above shows progress in real time.")}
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
                  const key = String(finding.external_id ?? finding.finding_id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? "info");
                  const findingTitle = findingDisplayTitle(finding, "Finding");
                  const filePath = String(finding.file_path ?? finding.filePath ?? "");
                  const lineStart = finding.line_start ?? finding.line_number;
                  const lines = Array.isArray(finding.line_numbers) && finding.line_numbers.length
                    ? `:${finding.line_numbers.join(",")}`
                    : lineStart ? `:${String(lineStart)}` : "";
                  const href = `/ops/frameworks/${framework}/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(key)}`;
                  return (
                    <TableRow
                      key={key}
                      role="link"
                      tabIndex={0}
                      aria-label={`Open ${findingTitle}`}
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
                        <div className="truncate font-medium text-foreground">{findingTitle}</div>
                        {filePath ? (
                          <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-2">{filePath}{lines}</div>
                        ) : finding.verdict || finding.status ? (
                          <div className="mt-0.5 text-[10.5px] text-muted-2">{String(finding.verdict ?? finding.status)}</div>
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
