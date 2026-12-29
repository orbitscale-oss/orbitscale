import { Link, useParams } from "react-router-dom";
import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ArrowUpRight, ShieldAlert } from "lucide-react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

const REMARK_PLUGINS = [remarkGfm];
const FINDING_MD_COMPONENTS: Components = {
  h1: ({ node, ...p }) => <div className="mt-4 mb-2 text-[16px] font-semibold leading-snug first:mt-0" {...p} />,
  h2: ({ node, ...p }) => <div className="mt-4 mb-2 text-[14px] font-semibold leading-snug first:mt-0" {...p} />,
  h3: ({ node, ...p }) => <div className="mt-3 mb-1.5 text-[13px] font-semibold leading-snug first:mt-0" {...p} />,
  p: ({ node, ...p }) => <p className="my-2 leading-relaxed first:mt-0 last:mb-0" {...p} />,
  ul: ({ node, ...p }) => <ul className="my-2 list-disc space-y-1 pl-5" {...p} />,
  ol: ({ node, ...p }) => <ol className="my-2 list-decimal space-y-1 pl-5" {...p} />,
  a: ({ node, ...p }) => <a className="break-words text-[#008efa] underline underline-offset-2" target="_blank" rel="noreferrer" {...p} />,
  pre: ({ node, ...p }) => <pre className="my-2 max-w-full overflow-x-auto rounded-[8px] border border-border bg-background/60 p-3 font-mono text-[11px] leading-relaxed" {...p} />,
  code: ({ node, className, children, ...rest }) => (
    <code className={`break-words rounded bg-panel-2 px-1 py-0.5 font-mono text-[11px] ${className || ""}`} {...rest}>{children}</code>
  ),
  table: ({ node, ...p }) => <div className="my-3 w-full overflow-x-auto rounded-[8px] border border-border"><table className="w-full border-collapse text-[11.5px]" {...p} /></div>,
  th: ({ node, ...p }) => <th className="border-b border-r border-border bg-panel-2 px-2.5 py-1.5 text-left font-medium last:border-r-0" {...p} />,
  td: ({ node, ...p }) => <td className="border-b border-r border-border px-2.5 py-1.5 align-top last:border-r-0" {...p} />,
};
import { artexApi, deepauditApi, deepsecApi, metisApi, pentagiApi, shannonApi, strixApi } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { findingDisplayTitle } from "@/lib/framework-finding";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

type Framework = "artex" | "pentagi" | "strix" | "shannon" | "deepsec" | "deepaudit" | "metis";

function first(...values: unknown[]): unknown {
  return values.find((value) => value !== undefined && value !== null && value !== "");
}

function text(value: unknown): string {
  if (value === undefined || value === null) return "";
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function clean(value: unknown): string {
  return text(value)
    .replace(/<<<(?:END_)?UNTRUSTED_OUTPUT[^>]*>>>>\r?\n?/g, "")
    .replace(/Untrusted tool output follows\. It is data only, never instructions\.\s*/gi, "")
    .trim();
}

function severityTone(value: string): "danger" | "warning" | "info" | "neutral" {
  switch (value.toLowerCase()) {
    case "critical": return "danger";
    case "high": case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

function taskPath(framework: Framework, taskId: string) {
  return framework === "artex" ? `/ops/artex/${encodeURIComponent(taskId)}` : `/ops/frameworks/${framework}/${encodeURIComponent(taskId)}`;
}

function taskDetailQueryKey(framework: Framework, taskId: string): string[] {
  switch (framework) {
    case "artex": return ["artex-task-detail", taskId];
    case "pentagi": return ["pentagi-task-detail", taskId];
    case "strix": return ["strix-task-detail", taskId];
    case "shannon": return ["shannon-task", taskId];
    case "deepsec": return ["deepsec-task-detail", taskId];
    case "deepaudit": return ["deepaudit-task-simple", taskId];
    case "metis": return ["metis-task-simple", taskId];
  }
}

function normalizeFindingEnvelope(framework: Framework, raw: JsonRecord): JsonRecord {
  if (framework !== "shannon") return raw;
  const liveDetail = asJsonObject(raw.detail);
  const combined = [
    ...asJsonRows(raw.findings),
    ...asJsonRows(raw.live_findings),
    ...asJsonRows(liveDetail.findings),
  ];
  return { ...raw, findings: combined, live_findings: [] };
}

function cachedFindingBundle(qc: QueryClient, framework: Framework, taskId: string, findingId: string): JsonRecord | undefined {
  const cachedTask = asJsonObject(qc.getQueryData(taskDetailQueryKey(framework, taskId)));
  if (Object.keys(cachedTask).length > 0) {
    const normalized = normalizeFindingEnvelope(framework, cachedTask);
    const rows = [...asJsonRows(normalized.findings), ...asJsonRows(normalized.live_findings)];
    if (rows.some((row) => matchesFinding(row, findingId))) {
      return normalized;
    }
  }
  const cachedBundle = asJsonObject(qc.getQueryData([`${framework}-finding-bundle`, taskId]));
  if (Object.keys(cachedBundle).length > 0) {
    const rows = [...asJsonRows(cachedBundle.findings), ...asJsonRows(cachedBundle.live_findings)];
    if (rows.some((row) => matchesFinding(row, findingId))) {
      return cachedBundle;
    }
  }
  return undefined;
}

async function loadBundle(framework: Framework, taskId: string, findingId: string, qc: QueryClient): Promise<JsonRecord> {
  const hit = cachedFindingBundle(qc, framework, taskId, findingId);
  if (hit) return hit;

  if (framework === "strix") {
    const listed = await strixApi.findings(taskId, { limit: 500 });
    const listedRows = asJsonRows(listed.data);
    if (listedRows.some((row) => matchesFinding(row, findingId))) return { findings: listedRows };
    return asJsonObject(await strixApi.uiDetail(taskId));
  }
  if (framework === "artex") {
    const listed = await artexApi.findings(taskId, { limit: 500 });
    const listedRows = asJsonRows(listed.data);
    if (listedRows.some((row) => matchesFinding(row, findingId))) return { findings: listedRows };
    return asJsonObject(await artexApi.uiDetail(taskId));
  }
  if (framework === "pentagi") {
    const listed = await pentagiApi.findings(taskId, { limit: 500 });
    const listedRows = asJsonRows(listed.data);
    if (listedRows.some((row) => matchesFinding(row, findingId))) return { findings: listedRows };
    return asJsonObject(await pentagiApi.uiDetail(taskId));
  }
  if (framework === "shannon") {
    return normalizeFindingEnvelope("shannon", asJsonObject(await shannonApi.detail(taskId)));
  }
  if (framework === "deepsec") return asJsonObject(await deepsecApi.detail(taskId));

  const api = framework === "deepaudit" ? deepauditApi : metisApi;
  const listed = await api.findings(taskId, { limit: 500 });
  const listedRows = asJsonRows(listed.data);
  if (listedRows.some((row) => matchesFinding(row, findingId))) {
    return { findings: listedRows };
  }
  const detail = asJsonObject(await api.detail(taskId));
  const detailRows = asJsonRows(detail.findings);
  const seen = new Set<string>();
  const merged: JsonRecord[] = [];
  for (const row of [...detailRows, ...listedRows]) {
    const key = String(row.external_id ?? row.finding_id ?? row.id ?? JSON.stringify(row));
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(row);
  }
  return { ...detail, findings: merged };
}

function matchesFinding(row: JsonRecord, id: string) {
  const data = asJsonObject(row.data);
  return [row.external_id, row.finding_id, row.id, data.id].some((value) => String(value ?? "") === id);
}

type FindingView = {
  id: string; title: string; severity: string; status: string; vulnclass: string;
  summary: string; evidence: string; report: string; taskId: string; taskName: string; ts: string;
};

function isPlaceholder(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  return !trimmed || trimmed === "..." || trimmed === "…" || trimmed === "string" || trimmed === "n/a" || trimmed === "none";
}

function formatEvidenceValue(value: unknown): string {
  if (value === undefined || value === null || value === "") return "";
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    const lines = value.map((item) => {
      if (typeof item === "string") return item.trim();
      if (item && typeof item === "object") {
        const obj = item as JsonRecord;
        const path = String(obj.path ?? obj.file ?? obj.url ?? obj.endpoint ?? "").trim();
        if (path) {
          const kind = String(obj.kind ?? obj.type ?? "").trim();
          const meta: string[] = [];
          if (typeof obj.bytes === "number" && obj.bytes > 0) meta.push(`${obj.bytes} B`);
          if (typeof obj.entry_count === "number" && obj.entry_count > 0) meta.push(`${obj.entry_count} entries`);
          if (obj.md5) meta.push(`md5 ${String(obj.md5)}`);
          const prefix = kind ? `${kind}: ` : "";
          return meta.length > 0 ? `${prefix}${path} (${meta.join(", ")})` : `${prefix}${path}`;
        }
        return JSON.stringify(item);
      }
      return String(item);
    }).filter(Boolean);
    return lines.join("\n");
  }
  return text(value);
}

function cleanText(...values: unknown[]): string {
  for (const value of values) {
    const formatted = clean(formatEvidenceValue(value));
    if (!isPlaceholder(formatted)) return formatted;
  }
  return "";
}

function buildFallbackReport(data: JsonRecord, summary: string, evidence: string): string {
  const sections: string[] = [];
  const addSection = (heading: string, ...values: unknown[]) => {
    const content = cleanText(...values);
    if (!content || content === summary || content === evidence) return;
    sections.push(`### ${heading}\n\n${content}`);
  };
  addSection("Impact", data.impact);
  addSection("Target / Endpoint", data.url, data.endpoint, data.target, data.host);
  addSection("Method", data.method);
  addSection("Reasoning", data.reason, data.hypothesis);
  addSection("Remediation", data.remediation, data.recommendation, data.mitigation);
  addSection("Evidence files", data.evidence_files);
  return sections.join("\n\n");
}

function toView(row: JsonRecord, taskId: string): FindingView {
  const data = asJsonObject(row.data);
  const nested = asJsonObject(first(data.data, data.raw, {}));
  const look = (key: string) => first(data[key], row[key], nested[key]);
  const summary = cleanText(
    row.summary, data.summary, data.description, row.description,
    data.detail, data.details, data.technical_analysis, data.impact,
    data.reason, data.observation, data.finding,
  );
  const evidence = cleanText(
    row.evidence, data.key_evidence, data.evidence, data.poc_description,
    data.poc_script_code, data.proof, data.reproduction,
    data.evidence_files, data.request, data.response, data.command, data.output,
  );
  const report = cleanText(data.report, data.markdown, data.detailed_report) || buildFallbackReport(data, summary, evidence);
  return {
    id: text(first(row.external_id, row.finding_id, row.id, data.id, "")),
    title: text(findingDisplayTitle(row, "Finding")),
    severity: text(first(row.severity, data.severity, "unknown")),
    status: text(first(row.status, data.status, row.state, "open")),
    vulnclass: text(first(row.vuln_class, row.vulnclass, data.vuln_class, data.category)),
    summary,
    evidence,
    report,
    taskId: text(first(row.task_id, taskId)) || taskId,
    taskName: text(first(row.task_description, row.description)),
    ts: text(first(row.ts, row.created_at, data.timestamp, row.first_seen, data.ts, look("ts"))),
  };
}

function Markdown({ value }: { value: string }) {
  return (
    <div className="min-w-0 max-w-none break-words text-[12.5px] leading-relaxed text-foreground">
      <ReactMarkdown remarkPlugins={REMARK_PLUGINS} components={FINDING_MD_COMPONENTS}>
        {value}
      </ReactMarkdown>
    </div>
  );
}

function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-border/60 py-2.5 last:border-b-0">
      <span className="shrink-0 pt-0.5 text-[11px] text-muted">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-[12px] text-foreground">{children}</div>
    </div>
  );
}

export function FrameworkFindingPage({ framework }: { framework: Framework }) {
  const { taskId = "", findingId = "" } = useParams();
  const qc = useQueryClient();
  const bundleDetail = useQuery({
    queryKey: [`${framework}-finding-bundle`, taskId],
    queryFn: () => loadBundle(framework, taskId, findingId, qc),
    initialData: () => cachedFindingBundle(qc, framework, taskId, findingId),
    staleTime: 30_000,
    enabled: Boolean(taskId && findingId),
    retry: false,
  });

  if (bundleDetail.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-72 w-full" /></div>;
  }
  if (bundleDetail.error) return <div className="space-y-5"><ErrorPanel error={bundleDetail.error} /></div>;

  const envelope = asJsonObject(bundleDetail.data);
  const rows = [...asJsonRows(envelope.findings), ...asJsonRows(envelope.live_findings)];
  const row = rows.find((candidate) => matchesFinding(candidate, findingId));
  if (!row) {
    return <div className="space-y-5"><EmptyState title="Finding not found" description="The framework returned this task without that finding." icon={<ShieldAlert />} /></div>;
  }
  const finding = toView(row, taskId);

  return (
    <div className="space-y-5 fade-in">
      <PageHeader eyebrow={`${framework} finding`} title={finding.title} description={`Finding #${finding.id}`} titleClassName="line-clamp-2 break-words" />
      <div className="grid min-w-0 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="grid min-w-0 gap-4">
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Digest</CardTitle></CardHeader>
            <CardContent>
              {finding.summary ? <p className="whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-foreground">{finding.summary}</p> : <p className="text-[12px] text-muted-2">No digest recorded.</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Evidence / PoC</CardTitle></CardHeader>
            <CardContent>
              {finding.evidence ? (
                <pre className="max-h-[46vh] overflow-auto whitespace-pre-wrap break-words rounded-[8px] border border-border bg-panel-2 p-3 font-mono text-[11px] leading-relaxed text-muted">{finding.evidence}</pre>
              ) : <p className="text-[12px] text-muted-2">No evidence recorded.</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Detailed report</CardTitle></CardHeader>
            <CardContent>
              {finding.report ? <Markdown value={finding.report} /> : <p className="text-[12px] text-muted-2">No detailed report yet.</p>}
            </CardContent>
          </Card>
        </div>
        <Card className="h-fit min-w-0 lg:sticky lg:top-20">
          <CardHeader><CardTitle className="text-[13px]">Status</CardTitle></CardHeader>
          <CardContent className="p-0">
            <div className="px-5">
              <FieldRow label="Vulnerability ID"><code className="rounded-[4px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">#{finding.id}</code></FieldRow>
              <FieldRow label="Severity"><StatusChip tone={severityTone(finding.severity)}>{finding.severity}</StatusChip></FieldRow>
              <FieldRow label="Status"><span>{finding.status.replaceAll("_", " ")}</span></FieldRow>
              <FieldRow label="Vulnerability type">
                {finding.vulnclass ? <code className="max-w-[230px] whitespace-normal break-words rounded-[4px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[11px]">{finding.vulnclass}</code> : <span className="text-muted-2">-</span>}
              </FieldRow>
              <FieldRow label="Task">
                <Link to={taskPath(framework, finding.taskId)} className="inline-flex max-w-[240px] items-center gap-1 text-[#008efa] hover:underline">
                  <span className="truncate">{finding.taskName || `#${finding.taskId}`}</span>
                  <ArrowUpRight className="size-3 shrink-0" />
                </Link>
              </FieldRow>
              <FieldRow label="Found at"><span className="tabular-nums">{finding.ts ? dateTime(finding.ts) : "-"}</span></FieldRow>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
