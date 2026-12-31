import { Link, useParams } from "react-router-dom";
import { useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowUpRight, ShieldAlert } from "lucide-react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { artexApi, deepauditApi, deepsecApi, metisApi, pentagiApi, shannonApi, strixApi } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { cleanProseText, findingDisplayTitle, formatEvidenceArray, parseEvidence, type ParsedEvidence } from "@/lib/framework-finding";
import { CopyButton } from "@/components/copy-button";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip, statusLabel, statusTone } from "@/components/pages/status-chip";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

const REMARK_PLUGINS = [remarkGfm];
const FINDING_MD_COMPONENTS: Components = {
  h1: ({ node, ...p }) => <div className="mt-4 mb-2 text-[16px] font-semibold leading-snug first:mt-0" {...p} />,
  h2: ({ node, ...p }) => <div className="mt-4 mb-2 text-[14px] font-semibold leading-snug first:mt-0" {...p} />,
  h3: ({ node, ...p }) => <div className="mt-3 mb-1.5 text-[13px] font-semibold leading-snug first:mt-0" {...p} />,
  h4: ({ node, ...p }) => <div className="mt-3 mb-1.5 text-[12.5px] font-semibold leading-snug first:mt-0" {...p} />,
  p: ({ node, ...p }) => <p className="my-2 leading-relaxed first:mt-0 last:mb-0" {...p} />,
  ul: ({ node, ...p }) => <ul className="my-2 list-disc space-y-1 pl-5" {...p} />,
  ol: ({ node, ...p }) => <ol className="my-2 list-decimal space-y-1 pl-5" {...p} />,
  a: ({ node, ...p }) => <a className="break-words text-[#008efa] underline underline-offset-2" target="_blank" rel="noopener noreferrer" {...p} />,
  pre: ({ node, ...p }) => <pre className="my-2 max-w-full overflow-x-auto rounded-[8px] border border-border bg-background/60 p-3 font-mono text-[11px] leading-relaxed" {...p} />,
  code: ({ node, className, children, ...rest }) => (
    <code className={`break-words rounded bg-panel-2 px-1 py-0.5 font-mono text-[11px] ${className || ""}`} {...rest}>{children}</code>
  ),
  table: ({ node, ...p }) => <div className="my-3 w-full overflow-x-auto rounded-[8px] border border-border"><table className="w-full border-collapse text-[11.5px]" {...p} /></div>,
  th: ({ node, ...p }) => <th className="border-b border-r border-border bg-panel-2 px-2.5 py-1.5 text-left font-medium last:border-r-0" {...p} />,
  td: ({ node, ...p }) => <td className="border-b border-r border-border px-2.5 py-1.5 align-top last:border-r-0" {...p} />,
};

type Framework = "artex" | "pentagi" | "strix" | "shannon" | "deepsec" | "deepaudit" | "metis";

function first(...values: unknown[]): unknown {
  return values.find((value) => value !== undefined && value !== null && value !== "");
}

function text(value: unknown): string {
  if (value === undefined || value === null) return "";
  return typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function severityTone(value: string): "danger" | "warning" | "info" | "neutral" {
  switch (value.toLowerCase()) {
    case "critical": return "danger";
    case "high": case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

function isShortStatusToken(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= 32 && /^[a-z0-9 _-]+$/i.test(trimmed);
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

type FindingAsset = { id: string; type: string; label: string };

type FindingView = {
  id: string;
  title: string;
  severity: string;
  status: string;
  reportState: string;
  reportStale: boolean;
  vulnclass: string;
  summary: string;
  evidence: ParsedEvidence;
  counterevidence: string;
  confidence: string;
  report: string;
  verification: string;
  verificationNote: string;
  assets: FindingAsset[];
  taskId: string;
  taskName: string;
  ts: string;
};

function firstParsedEvidence(...values: unknown[]): ParsedEvidence {
  for (const value of values) {
    const parsed = parseEvidence(value);
    if (parsed.text || parsed.extras.length > 0) return parsed;
  }
  return { text: "", by: "", extras: [] };
}

function buildFallbackReport(row: JsonRecord, data: JsonRecord, summary: string, evidenceText: string): string {
  const sections: string[] = [];
  const addSection = (heading: string, ...values: unknown[]) => {
    const content = cleanProseText(...values);
    if (!content || content === summary || content === evidenceText) return;
    sections.push(`### ${heading}\n\n${content}`);
  };
  addSection("Impact", data.impact, row.impact);
  addSection("Target / Endpoint", data.url, data.endpoint, data.target, data.host, row.location, data.location, row.file_path, data.file_path);
  addSection("Method", data.method, row.method);
  addSection("Reasoning", data.reason, data.hypothesis);
  addSection("Remediation", data.remediation, row.remediation, data.recommendation, row.recommendation, data.suggestion, row.suggestion, data.mitigation);
  if (Array.isArray(data.evidence_files)) {
    const files = formatEvidenceArray(data.evidence_files);
    if (files && files !== summary && files !== evidenceText) {
      sections.push(`### Evidence files\n\n${files}`);
    }
  }
  return sections.join("\n\n");
}

function toView(row: JsonRecord, taskId: string): FindingView {
  const data = asJsonObject(row.data);
  const nested = asJsonObject(first(data.data, data.raw, {}));
  const look = (key: string) => first(data[key], row[key], nested[key]);
  const summary = cleanProseText(
    row.summary, data.summary, data.description, row.description,
    data.detail, data.details, data.technical_analysis, data.impact,
    data.reason, data.observation, data.finding,
  );
  const evidence = firstParsedEvidence(
    row.evidence, data.key_evidence, data.evidence, data.poc_description,
    data.poc_script_code, data.proof, data.reproduction,
    data.evidence_files, data.request, data.response, data.command, data.output,
  );
  const report = cleanProseText(data.report, data.markdown, data.detailed_report)
    || buildFallbackReport(row, data, summary, evidence.text);
  const rawAssets = asJsonRows(first(data.assets, row.assets));
  const assets: FindingAsset[] = rawAssets.map((asset) => ({
    id: text(asset.id),
    type: text(first(asset.type, asset.asset_type)),
    label: text(first(asset.label, asset.url, asset.value, asset.target)) || "asset",
  }));
  const confidence = cleanProseText(
    data.confidence_rationale, row.confidence_rationale,
    data.confidence, row.confidence, data.rationale,
  );
  const rawVerification = cleanProseText(
    data.verification_status, row.verification_status,
    data.verification, row.verification,
  );
  const verification = rawVerification === confidence ? "" : rawVerification;

  return {
    id: text(first(row.external_id, row.finding_id, row.id, data.id, "")),
    title: text(findingDisplayTitle(row, "Finding")),
    severity: text(first(row.severity, data.severity, "unknown")),
    status: text(first(row.status, data.status, row.state, "open")),
    reportState: cleanProseText(look("report_state")),
    reportStale: Boolean(look("report_stale")),
    vulnclass: cleanProseText(
      row.vuln_class, row.vulnclass, row.vulnerability_type, row.category,
      data.vuln_class, data.vulnclass, data.vulnerability_type, data.category, data.finding_class,
    ),
    summary,
    evidence,
    counterevidence: cleanProseText(data.counterevidence, data.counter_evidence, row.counterevidence),
    confidence,
    report,
    verification,
    verificationNote: cleanProseText(data.verification_note, row.verification_note),
    assets,
    taskId: text(first(row.task_id, taskId)) || taskId,
    taskName: text(first(row.task_description, row.task_name)),
    ts: text(first(row.ts, row.created_at, data.timestamp, row.last_seen, data.last_seen, row.first_seen, data.ts, look("ts"))),
  };
}

function Markdown({ value }: { value: string }) {
  return (
    <div className="min-w-0 max-w-none break-words text-[12.5px] leading-relaxed text-foreground [&_pre_code]:bg-transparent [&_pre_code]:p-0 [&_pre_code]:whitespace-pre">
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
      <div className="flex min-w-0 flex-1 flex-col items-end gap-1 text-right text-[12px] text-foreground">{children}</div>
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
  const copyableEvidence = [
    finding.evidence.text,
    ...finding.evidence.extras.map((extra) => `${extra.label}: ${extra.value}`),
  ].filter(Boolean).join("\n\n");

  return (
    <div className="space-y-5 fade-in">
      <PageHeader
        eyebrow={`${framework} finding`}
        title={finding.title}
        description={`Finding #${finding.id}`}
        titleClassName="min-w-0 max-w-full line-clamp-2 [overflow-wrap:anywhere]"
        actions={
          <Button variant="outline" size="sm" asChild>
            <Link to={taskPath(framework, finding.taskId)}>
              <ArrowLeft className="size-3.5" /> Back to task
            </Link>
          </Button>
        }
      />
      <div className="grid min-w-0 grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="flex min-w-0 flex-col gap-4">
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Digest</CardTitle></CardHeader>
            <CardContent>
              {finding.summary ? (
                <p className="whitespace-pre-wrap break-words text-[13px] leading-relaxed text-foreground">{finding.summary}</p>
              ) : (
                <p className="text-[12px] text-muted-2">No digest recorded.</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="items-center">
              <div className="flex min-w-0 items-center gap-2">
                <CardTitle className="shrink-0 text-[13px]">Evidence / PoC</CardTitle>
                {finding.evidence.by && (
                  <span
                    title={finding.evidence.by}
                    className="min-w-0 truncate rounded-[5px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[10px] text-muted"
                  >
                    {finding.evidence.by}
                  </span>
                )}
              </div>
              {copyableEvidence && <CopyButton value={copyableEvidence} label="Copy" />}
            </CardHeader>
            <CardContent className="space-y-3">
              {finding.evidence.text ? (
                <pre className="max-h-[60vh] max-w-full overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded-[8px] border border-border bg-panel-2 p-3.5 font-mono text-[11.5px] leading-[1.6] text-foreground/90">
                  {finding.evidence.text}
                </pre>
              ) : finding.evidence.extras.length === 0 ? (
                <p className="text-[12px] text-muted-2">No evidence recorded.</p>
              ) : null}
              {finding.evidence.extras.length > 0 && (
                <div className="space-y-2">
                  {finding.evidence.extras.map((extra, index) => (
                    <div key={`${extra.label}-${index}`} className="rounded-[8px] border border-border bg-panel-2/60 p-3">
                      <div className="mb-1 font-mono text-[10px] uppercase tracking-[0.08em] text-muted-2">{extra.label}</div>
                      <pre className="max-w-full overflow-x-auto whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-[11px] leading-relaxed text-muted">
                        {extra.value}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          {finding.counterevidence && (
            <Card>
              <CardHeader><CardTitle className="text-[13px]">Counterevidence</CardTitle></CardHeader>
              <CardContent>
                <p className="whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-foreground">{finding.counterevidence}</p>
              </CardContent>
            </Card>
          )}

          {finding.confidence && (
            <Card>
              <CardHeader><CardTitle className="text-[13px]">Confidence rationale</CardTitle></CardHeader>
              <CardContent>
                <p className="whitespace-pre-wrap break-words text-[12.5px] leading-relaxed text-foreground">{finding.confidence}</p>
              </CardContent>
            </Card>
          )}

          {(finding.report || finding.reportStale) && (
            <Card>
              <CardHeader className="items-center">
                <CardTitle className="text-[13px]">Detailed report</CardTitle>
                {finding.report && <CopyButton value={finding.report} label="Copy" />}
              </CardHeader>
              <CardContent>
                {finding.reportStale && (
                  <p className="mb-3 rounded-[8px] border border-high/25 bg-high/[0.08] px-3 py-2 text-[11.5px] text-high">
                    Traffic evidence has changed; the detailed report is pending an update.
                  </p>
                )}
                {finding.report ? (
                  <Markdown value={finding.report} />
                ) : (
                  <p className="text-[12px] text-muted-2">No detailed report yet.</p>
                )}
              </CardContent>
            </Card>
          )}
        </div>

        <Card className="h-fit min-w-0 lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)] lg:overflow-y-auto">
          <CardHeader><CardTitle className="text-[13px]">Status</CardTitle></CardHeader>
          <CardContent className="p-0">
            <div className="px-5">
              <FieldRow label="Vulnerability ID">
                <code className="max-w-full break-all rounded-[4px] border border-border bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">#{finding.id}</code>
              </FieldRow>
              <FieldRow label="Severity">
                <StatusChip tone={severityTone(finding.severity)}>{finding.severity}</StatusChip>
              </FieldRow>
              <FieldRow label="Status">
                <StatusChip tone={statusTone(finding.status)}>{statusLabel(finding.status)}</StatusChip>
              </FieldRow>
              {finding.reportState && (
                <FieldRow label="Report stage">
                  <StatusChip tone={statusTone(finding.reportState)} className="max-w-full truncate" title={statusLabel(finding.reportState)}>
                    {statusLabel(finding.reportState)}
                  </StatusChip>
                </FieldRow>
              )}
              {finding.verification && (
                <FieldRow label="Verification">
                  {isShortStatusToken(finding.verification) ? (
                    <StatusChip tone={statusTone(finding.verification)} className="max-w-full truncate" title={statusLabel(finding.verification)}>
                      {statusLabel(finding.verification)}
                    </StatusChip>
                  ) : (
                    <span className="max-w-full whitespace-pre-wrap [overflow-wrap:anywhere] text-right text-[11.5px] text-foreground">
                      {finding.verification}
                    </span>
                  )}
                  {finding.verification.toLowerCase() !== "verified" && finding.verificationNote && (
                    <span className="max-w-full whitespace-pre-wrap [overflow-wrap:anywhere] text-right text-[10.5px] text-muted-2">
                      {finding.verificationNote}
                    </span>
                  )}
                </FieldRow>
              )}
              <FieldRow label="Vulnerability type">
                {finding.vulnclass ? (
                  <code className="max-w-full whitespace-normal [overflow-wrap:anywhere] rounded-[4px] border border-border bg-panel-2 px-1.5 py-0.5 text-right font-mono text-[11px]">
                    {finding.vulnclass}
                  </code>
                ) : (
                  <span className="text-muted-2">-</span>
                )}
              </FieldRow>
              <FieldRow label="Task">
                <Link
                  to={taskPath(framework, finding.taskId)}
                  className="inline-flex max-w-full items-center gap-1 text-[#008efa] hover:underline"
                  title={finding.taskName || `#${finding.taskId}`}
                >
                  <span className="truncate">{finding.taskName || `#${finding.taskId}`}</span>
                  <ArrowUpRight className="size-3 shrink-0" />
                </Link>
              </FieldRow>
              <FieldRow label="Found at">
                <span className="tabular-nums">{finding.ts ? dateTime(finding.ts) : "-"}</span>
              </FieldRow>
            </div>
            {finding.assets.length > 0 && (
              <div className="border-t border-border/60 px-5 py-3.5">
                <div className="mb-2 text-[11px] text-muted">Affected assets ({finding.assets.length})</div>
                <div className="flex max-h-72 flex-col gap-1.5 overflow-y-auto">
                  {finding.assets.map((asset, index) => (
                    <div
                      key={`${asset.id}-${asset.label}-${index}`}
                      className="min-w-0 rounded-[6px] border border-border bg-panel-2 px-2.5 py-1.5"
                    >
                      {asset.type && (
                        <div className="mb-0.5 font-mono text-[9.5px] uppercase tracking-[0.08em] text-muted-2">
                          {asset.type}
                        </div>
                      )}
                      <div className="break-all font-mono text-[11px] leading-snug text-foreground/90">
                        {asset.label}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
