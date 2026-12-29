import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle, ArrowLeft, CheckCircle2, Code2, ExternalLink, FileCode2,
  HelpCircle, Loader2, ShieldAlert, XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { orbverifyApi } from "@/lib/orbverify-api";
import { errorText } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { ConsoleRichText } from "@/components/pretty-text";
import { asJsonObject, asJsonRows, asText } from "@/components/json-record";
import { cn } from "@/lib/utils";

function verdictTone(verdict: string): "success" | "info" | "danger" | "neutral" | "warning" {
  switch (verdict.toLowerCase()) {
    case "confirmed": return "success";
    case "likely": return "info";
    case "false_positive": return "danger";
    case "inconclusive": return "warning";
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

function sourceTaskHref(framework: string, taskID: string): string {
  const fw = framework.toLowerCase();
  const id = encodeURIComponent(taskID);
  if (!id) return "";
  if (fw === "artex") return `/ops/artex/${id}`;
  if (["strix", "pentagi", "shannon", "cairn", "deepsec", "deepaudit", "metis", "orbverify"].includes(fw)) {
    return `/ops/frameworks/${fw}/${id}`;
  }
  return "";
}

function Section({ title, text }: { title: string; text?: string }) {
  if (!text || !text.trim()) return null;
  return (
    <Card>
      <CardHeader><CardTitle className="text-[13px]">{title}</CardTitle></CardHeader>
      <CardContent><ConsoleRichText text={text} /></CardContent>
    </Card>
  );
}

export function OrbverifyFindingPage() {
  const { taskId = "", findingId = "" } = useParams();
  const qc = useQueryClient();
  const [noteDraft, setNoteDraft] = useState("");
  const queryKey = ["orbverify-finding", taskId, findingId];

  const findingQuery = useQuery({
    queryKey,
    queryFn: () => orbverifyApi.finding(taskId, findingId),
    enabled: Boolean(taskId && findingId),
    retry: false,
  });

  const adjudicate = useMutation({
    mutationFn: ({ verdict, note }: { verdict: string; note: string }) =>
      orbverifyApi.adjudicate(taskId, findingId, { verdict, note }),
    onSuccess: async (updated) => {
      qc.setQueryData(queryKey, updated);
      await qc.invalidateQueries({ queryKey: ["orbverify-task", taskId] });
      toast.success(updated.human_verdict ? `Verdict set to ${String(updated.human_verdict)} and synced to Findings` : "Override cleared");
    },
    onError: (error) => toast.error(errorText(error, "Adjudication failed")),
  });

  if (findingQuery.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[420px] w-full" /></div>;
  }
  if (findingQuery.error) return <div className="space-y-5"><ErrorPanel error={findingQuery.error} /></div>;

  const f = asJsonObject(findingQuery.data);
  const aiVerdict = asText(f.verdict, "inconclusive");
  const humanVerdict = asText(f.human_verdict);
  const effectiveVerdict = humanVerdict || aiVerdict;
  const severity = asText(f.severity, "info");
  const evidenceTier = asText(f.evidence_tier, "summary_only");
  const downgradedReason = asText(f.downgraded_reason);
  const exposureID = asText(f.exposure_finding_id);
  const sources = asJsonRows(f.sources);
  const rubric = asJsonRows(f.rubric);
  const evidenceRefs = asJsonRows(asJsonObject(f.evidence).evidence_refs);
  const location = asText(f.file_path)
    ? `${asText(f.repository) ? `${asText(f.repository)}/` : ""}${asText(f.file_path)}${asText(f.symbol) ? ` (${asText(f.symbol)})` : ""}`
    : asText(f.url) || asText(f.asset) || asText(f.target) || asText(f.route);

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        eyebrow="Orbitscale Verify finding"
        title={asText(f.title, "Verified finding")}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusChip tone={verdictTone(effectiveVerdict)}>{effectiveVerdict}</StatusChip>
            <StatusChip tone={severityTone(severity)}>{severity}</StatusChip>
            <StatusChip tone={evidenceTier === "live_repro" ? "success" : evidenceTier === "source_verified" ? "info" : "neutral"}>
              {evidenceTier.replace("_", " ")}
            </StatusChip>
          </div>
        }
        description={`Task #${taskId}${location ? ` · ${location}` : ""} · confidence ${Number(f.confidence ?? 0)}%`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {exposureID ? (
              <Button variant="outline" size="sm" asChild>
                <Link to={`/findings/${encodeURIComponent(exposureID)}`}>Open canonical Finding <ExternalLink className="size-3.5" /></Link>
              </Button>
            ) : null}
            <Button variant="outline" size="sm" asChild>
              <Link to={`/ops/frameworks/orbverify/${encodeURIComponent(taskId)}`}><ArrowLeft className="size-3.5" /> Back to task</Link>
            </Button>
          </div>
        }
      />

      {downgradedReason ? (
        <div className="flex items-start gap-2.5 rounded-xl border border-medium/40 bg-medium/[0.08] px-4 py-3 text-[12px] text-medium">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <div>
            <div className="font-medium">Evidence gate downgraded verdict</div>
            <div className="mt-0.5 text-[11.5px] opacity-90">{downgradedReason}</div>
          </div>
        </div>
      ) : null}

      <Card>
        <CardContent className="grid gap-3 pt-5 text-[12px] sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <div className="micro text-muted-2">Effective verdict</div>
            <div className="mt-1 font-mono text-foreground">
              {effectiveVerdict}{humanVerdict ? ` (AI: ${aiVerdict})` : ""}
            </div>
          </div>
          <div>
            <div className="micro text-muted-2">Confidence</div>
            <div className="mt-1 font-mono text-foreground">{Number(f.confidence ?? 0)}%</div>
          </div>
          <div>
            <div className="micro text-muted-2">Evidence gate</div>
            <div className="mt-1 font-mono text-foreground">
              {evidenceTier} ({Number(f.citations_verified ?? 0)}/{Number(f.citations_total ?? 0)} refs)
            </div>
          </div>
          <div>
            <div className="micro text-muted-2">Class / ID</div>
            <div className="mt-1 truncate font-mono text-foreground">{asText(f.cve) || asText(f.cwe) || asText(f.vuln_class) || "-"}</div>
          </div>
          <div>
            <div className="micro text-muted-2">Location</div>
            <div className="mt-1 truncate font-mono text-foreground" title={location}>{location || "-"}</div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle className="text-[13px]">Operator adjudication</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            {(["confirmed", "likely", "false_positive", "inconclusive"] as const).map((v) => {
              const active = effectiveVerdict === v && Boolean(humanVerdict);
              return (
                <Button
                  key={v}
                  size="sm"
                  variant={active ? "default" : "outline"}
                  disabled={adjudicate.isPending}
                  onClick={() => adjudicate.mutate({ verdict: v, note: noteDraft || asText(f.human_note) })}
                >
                  {adjudicate.isPending ? <Loader2 className="animate-spin" /> : null}
                  {v.replace("_", " ")}
                </Button>
              );
            })}
            {humanVerdict ? (
              <Button size="sm" variant="ghost" disabled={adjudicate.isPending} onClick={() => adjudicate.mutate({ verdict: "", note: "" })}>
                Clear override
              </Button>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={noteDraft}
              onChange={(e) => setNoteDraft(e.target.value)}
              placeholder={asText(f.human_note) || "Optional adjudication note (persisted & synced to canonical Findings)…"}
              className="h-8 max-w-xl text-[12px]"
            />
            {asText(f.human_note) ? <span className="text-[11px] text-muted-2">Saved note: {asText(f.human_note)}</span> : null}
          </div>
        </CardContent>
      </Card>

      {rubric.length > 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Verification rubric</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {rubric.map((chk, idx) => {
              const st = asText(chk.status, "unverifiable");
              const Icon = st === "pass" ? CheckCircle2 : st === "fail" ? XCircle : HelpCircle;
              const tone = st === "pass" ? "text-ok" : st === "fail" ? "text-critical" : "text-medium";
              return (
                <div key={idx} className="flex items-start gap-2.5 rounded-lg border border-border bg-panel-2/40 px-3 py-2.5 text-[12px]">
                  <Icon className={cn("mt-0.5 size-4 shrink-0", tone)} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-foreground">{asText(chk.check) || asText(chk.id)}</span>
                      <span className={cn("font-mono text-[10px]", tone)}>{st}</span>
                      {asText(chk.evidence_ref) ? <span className="font-mono text-[10px] text-muted-2">{asText(chk.evidence_ref)}</span> : null}
                    </div>
                    {asText(chk.notes) ? <p className="mt-1 text-[11.5px] text-muted">{asText(chk.notes)}</p> : null}
                  </div>
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : null}

      {evidenceRefs.length > 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Grounded evidence citations ({evidenceRefs.length})</CardTitle></CardHeader>
          <CardContent className="space-y-2.5">
            {evidenceRefs.map((ref, idx) => {
              const verified = Boolean(ref.verified);
              const file = asText(ref.file_path);
              const line = Number(ref.line ?? 0);
              const excerpt = asText(ref.excerpt);
              const reason = asText(ref.reason);
              return (
                <div key={idx} className="space-y-1.5 rounded-lg border border-border bg-panel-2/40 p-3 text-[11.5px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono">
                      <FileCode2 className="size-3.5 text-muted" />
                      <span className="text-foreground">{file || asText(ref.source, "citation")}</span>
                      {line > 0 ? <span className="text-muted-2">:{line}</span> : null}
                      {asText(ref.kind) ? <span className="rounded bg-panel px-1.5 py-0.5 text-[10px] text-muted">{asText(ref.kind)}</span> : null}
                    </div>
                    <span className={cn(
                      "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]",
                      verified ? "border-ok/40 bg-ok/10 text-ok" : "border-medium/40 bg-medium/10 text-medium",
                    )}>
                      {verified ? <CheckCircle2 className="size-2.5" /> : <AlertTriangle className="size-2.5" />}
                      {verified ? "verified" : reason || "unverified"}
                    </span>
                  </div>
                  {excerpt ? (
                    <pre className="overflow-x-auto rounded bg-background/80 p-2 font-mono text-[11px] leading-relaxed text-foreground/90 whitespace-pre-wrap">
                      {excerpt}
                    </pre>
                  ) : null}
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : null}

      <Section title="Summary" text={asText(f.summary)} />
      <Section title="Attacker path" text={asText(f.attacker_path)} />
      <Section title="Falsification checks" text={asText(f.falsification)} />
      <Section title="Missing evidence" text={asText(f.missing_evidence)} />
      <Section title="Remediation" text={asText(f.remediation)} />
      <Section title="Report" text={asText(f.report_markdown)} />
      <Section title="PoC / reproduction" text={asText(f.poc_markdown)} />

      {sources.length > 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Source provenance</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {sources.map((source, index) => {
              const fw = asText(source.framework, "-");
              const tid = asText(source.task_id);
              const href = sourceTaskHref(fw, tid);
              return (
                <div key={index} className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-border bg-panel-2/40 px-3 py-2 text-[11.5px]">
                  <div className="flex flex-wrap items-center gap-2">
                    {fw === "orbverify" ? <ShieldAlert className="size-3.5 text-muted" /> : <Code2 className="size-3.5 text-muted" />}
                    <span className="font-mono text-foreground">{fw}</span>
                    <span className="font-mono text-muted-2">{tid}</span>
                    <span className="font-mono text-[10.5px] text-muted-2">{asText(source.source_finding_id)}</span>
                  </div>
                  {href ? (
                    <Link to={href} className="inline-flex items-center gap-1 text-[11px] text-[#38a8ff] hover:underline">
                      Open task <ExternalLink className="size-3" />
                    </Link>
                  ) : null}
                </div>
              );
            })}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
