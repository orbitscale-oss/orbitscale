import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { cairnApi } from "@/lib/api";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";

function evidenceText(value: unknown) {
  if (value === undefined || value === null || value === "") return "-";
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

export function CairnFindingPage() {
  const { taskId = "", findingId = "" } = useParams();
  const detail = useQuery({
    queryKey: ["cairn-task", taskId],
    queryFn: () => cairnApi.detail(taskId),
    enabled: Boolean(taskId && findingId),
    retry: false,
  });
  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-28 w-full" /><Skeleton className="h-96 w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  const findings = detail.data?.findings ?? [];
  const finding = findings.find((row) => row.external_id === findingId)
    ?? findings.find((row) => String(row.id ?? "") === findingId || row.source_fact_id === findingId);
  if (!finding) {
    return (
      <div className="space-y-5">
        <EmptyState title="Fact not found" description="Import the project again, then reopen the confirmed fact." />
      </div>
    );
  }
  const sourceFact = (detail.data?.project?.facts ?? []).find((fact) => fact.id === finding.source_fact_id);

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title={finding.title}
      />
      <div className="flex flex-wrap items-center gap-2">
        <StatusChip tone={finding.severity === "critical" ? "danger" : finding.severity === "high" ? "warning" : "info"}>
          {finding.severity}
        </StatusChip>
      </div>
      <Card>
        <CardHeader><CardTitle className="text-[12px]">Summary</CardTitle></CardHeader>
        <CardContent>
          <p className="whitespace-pre-wrap break-words text-[12px] leading-relaxed text-foreground">{finding.summary || "-"}</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle className="text-[12px]">Evidence</CardTitle></CardHeader>
        <CardContent>
          <pre className="max-h-[560px] overflow-auto whitespace-pre-wrap break-words rounded-[8px] border border-border bg-panel-2 p-3 font-mono text-[11px] leading-relaxed text-muted">
            {evidenceText(sourceFact?.description ?? finding.data)}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
