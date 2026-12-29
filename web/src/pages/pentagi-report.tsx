import { useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, pentagiApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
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

function scopeLabel(scope?: { domain?: string; value?: string; id: string }) {
  if (!scope) return "-";
  return scope.domain || scope.value || scope.id;
}

export function PentagiReportPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const detail = useQuery({
    queryKey: ["pentagi-task-detail", taskId],
    queryFn: () => pentagiApi.detail(taskId),
    enabled: Boolean(taskId),
    retry: false,
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-28 w-full" /><Skeleton className="h-80 w-full" /></div>;
  if (detail.error) {
    return (
      <div className="space-y-5">
                <ErrorPanel error={detail.error} />
      </div>
    );
  }

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const flow = asJsonObject(data.task);
  const findings = asJsonRows(data.findings);
  const displayID = String(job.task_id ?? flow.task_id ?? taskId);
  const status = String(flow.status ?? job.status ?? "unknown");
  const scopeID = String(job.scope_id ?? flow.scope_id ?? "");
  const scope = (scopes.data ?? []).find((item) => item.id === scopeID);
  const createdAt = String(job.created_at ?? flow.created_at ?? "");

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="PentAGI"
        title={String(job.name || `PentAGI ${displayID}`)}
      />

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[12px] text-muted">
        <StatusChip tone={status === "finished" ? "success" : status === "failed" ? "danger" : "neutral"}>{status.replaceAll("_", " ")}</StatusChip>
        <span>Task: <span className="font-mono text-foreground">#{displayID}</span></span>
        <span>Scope: <span className="font-mono text-foreground">{scope ? scopeLabel(scope) : scopeID || "-"}</span></span>
        <span>Created: {createdAt ? relativeTime(createdAt) : "-"}</span>
      </div>

      {findings.length === 0 ? (
        <EmptyState title="No findings" description="No confirmed PentAGI findings were imported for this task." />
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
                  const title = String(finding.name ?? finding.title ?? "PentAGI finding");
                  const href = `/ops/frameworks/pentagi/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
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
                        <div className="font-medium text-foreground">{title}</div>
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
