import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle, ArrowLeft, CheckCircle2, ExternalLink, Loader2, Play, RefreshCw,
  RotateCcw, ShieldAlert, ShieldCheck, Square, Trash2, UploadCloud,
} from "lucide-react";
import { toast } from "sonner";
import { orbverifyApi } from "@/lib/orbverify-api";
import { useLiveStream } from "@/lib/stream";
import { compact, relativeTime } from "@/lib/format";
import { errorText } from "@/lib/framework-page";
import { humanizeTaskKind, taskIsActive, taskIsTerminal } from "@/lib/task-chat";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { StatusChip, statusLabel, statusTone } from "@/components/pages/status-chip";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { asJsonObject, asJsonRows, asStringList, asText, type JsonRecord } from "@/components/json-record";
import { cn } from "@/lib/utils";

const VERDICT_TABS = [
  { id: "all", label: "All" },
  { id: "confirmed", label: "Confirmed" },
  { id: "likely", label: "Likely" },
  { id: "false_positive", label: "False Positive" },
  { id: "inconclusive", label: "Inconclusive" },
] as const;

type VerdictFilter = (typeof VERDICT_TABS)[number]["id"];

function verdictTone(verdict: string): "success" | "info" | "danger" | "warning" | "neutral" {
  switch (verdict.toLowerCase()) {
    case "confirmed": return "success";
    case "likely": return "info";
    case "false_positive": return "danger";
    case "inconclusive": return "warning";
    default: return "neutral";
  }
}

function tierBadge(tier: string): { label: string; className: string } {
  switch (tier) {
    case "live_repro":
      return { label: "Live repro", className: "border-ok/40 bg-ok/10 text-ok" };
    case "source_verified":
      return { label: "Source verified", className: "border-[#008efa]/40 bg-[#008efa]/10 text-[#38a8ff]" };
    case "trace_verified":
      return { label: "Trace verified", className: "border-medium/40 bg-medium/10 text-medium" };
    default:
      return { label: "Summary only", className: "border-border bg-panel-2 text-muted-2" };
  }
}

function orbverifyEvent(row: JsonRecord, index: number): { session: string; event: ConsoleEvent } {
  const kindRaw = String(row.kind ?? "event");
  const lower = kindRaw.toLowerCase();
  const isError = Boolean(row.is_error) || lower === "error";
  const worker = String(row.worker ?? "");
  const session = String(row.session ?? "verify");
  const tool = String(row.tool ?? "");
  const message = String(row.message ?? "");
  const label = String(row.label ?? humanizeTaskKind(kindRaw));
  const kind = lower.includes("error")
    ? "error"
    : lower.includes("tool")
      ? "tool_use"
      : lower.includes("result") || lower.includes("complete") || label.toLowerCase().includes("verdict")
        ? "result"
        : "text";
  return {
    session: worker || session,
    event: {
      key: String(row.event_id ?? row.id ?? `evt-${index}`),
      ts: String(row.at ?? row.created_at ?? ""),
      kind,
      label,
      tool: tool || worker || undefined,
      text: message || label,
      isError,
    },
  };
}

export function OrbverifyTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [activeKey, setActiveKey] = useState("all");
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>("all");
  const [liveConnected, setLiveConnected] = useState(false);
  const detailKey = ["orbverify-task", taskId];

  const detail = useQuery({
    queryKey: detailKey,
    queryFn: () => orbverifyApi.detail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (query) => {
      if (liveConnected) return false;
      const data = asJsonObject(query.state.data);
      const status = String(data.status ?? asJsonObject(data.job).status ?? "");
      return taskIsTerminal(status) ? false : 4000;
    },
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const status = String(data.status ?? job.status ?? "unknown");
  const phase = String(data.phase ?? job.phase ?? "");
  const running = taskIsActive(status);
  const terminal = taskIsTerminal(status);
  const usage = asJsonObject(data.usage);
  const summary = asJsonObject(job.summary ?? data.summary);
  const findings = useMemo(() => asJsonRows(data.findings), [data.findings]);
  const rawEvents = useMemo(() => asJsonRows(data.events), [data.events]);

  const live = useLiveStream(
    taskId ? `/v1/frameworks/orbverify/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length > 0) qc.setQueryData(detailKey, snapshot);
    },
    Boolean(taskId) && running,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const mapped = useMemo(() => rawEvents.map(orbverifyEvent), [rawEvents]);
  const sessions = useMemo<ConsoleSession[]>(() => {
    const keys = Array.from(new Set(mapped.map((item) => item.session).filter(Boolean)));
    return [
      { key: "all", role: "all", title: "All activity", subtitle: "Full verification log", status, live: running },
      ...keys.map((key) => ({
        key,
        role: "worker" as const,
        title: key === "verify" ? "pipeline" : humanizeTaskKind(key),
        objective: `Orbitscale Verify · ${key}`,
        status: running ? "running" : status,
        live: running,
      })),
    ];
  }, [mapped, running, status]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === activeKey)) setActiveKey("all");
  }, [activeKey, sessions]);

  const events = useMemo<ConsoleEvent[]>(() => {
    if (activeKey === "all") return mapped.map((item) => item.event);
    return mapped.filter((item) => item.session === activeKey).map((item) => item.event);
  }, [activeKey, mapped]);

  const counts = useMemo(() => {
    const c = { confirmed: 0, likely: 0, false_positive: 0, inconclusive: 0, downgraded: 0 };
    for (const f of findings) {
      const eff = String(f.human_verdict || f.verdict || "inconclusive").toLowerCase();
      if (eff === "confirmed") c.confirmed++;
      else if (eff === "likely") c.likely++;
      else if (eff === "false_positive") c.false_positive++;
      else c.inconclusive++;
      if (f.downgraded_reason) c.downgraded++;
    }
    return c;
  }, [findings]);

  const filteredFindings = useMemo(() => {
    if (verdictFilter === "all") return findings;
    return findings.filter((f) => String(f.human_verdict || f.verdict || "inconclusive").toLowerCase() === verdictFilter);
  }, [findings, verdictFilter]);

  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: detailKey }),
        qc.invalidateQueries({ queryKey: ["orbverify-tasks"] }),
      ]);
      toast.success("Verification task updated");
    },
    onError: (error) => toast.error(errorText(error, "Verification action failed")),
  });

  const promote = useMutation({
    mutationFn: () => orbverifyApi.promote(taskId),
    onSuccess: async (res) => {
      await qc.invalidateQueries({ queryKey: detailKey });
      toast.success(`Promoted ${res.promoted} verified finding(s) to canonical Findings`);
    },
    onError: (error) => toast.error(errorText(error, "Promote failed")),
  });

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[520px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;

  const frameworkList = asStringList(job.frameworks);
  const sourceList = frameworkList.length ? frameworkList.join(", ") : "all framework scans";
  const totalTokens = Number(usage.total_tokens ?? asJsonObject(summary.usage).total_tokens ?? 0);
  const costUSD = Number(usage.cost_usd ?? asJsonObject(summary.usage).cost_usd ?? 0);
  const turns = Number(usage.turns ?? asJsonObject(summary.usage).turns ?? 0);
  const fpRate = findings.length > 0 ? Math.round((counts.false_positive / findings.length) * 100) : 0;
  const reposMounted = Number(summary.repos_mounted ?? 0);
  const tracesHydrated = Number(summary.traces_hydrated ?? 0);
  const activeChecksRun = Number(summary.active_checks_run ?? 0);
  const workersReused = Number(summary.workers_reused ?? 0);
  const taskErr = String(job.last_error ?? data.last_error ?? "");

  return (
    <div className="space-y-5 fade-in">
      <PageHeader
        eyebrow="Orbitscale Verify"
        title={String(job.name || `Task #${taskId}`)}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusChip tone={statusTone(status)} dot>{statusLabel(status)}</StatusChip>
            {phase && phase !== status ? <Badge variant="muted" className="normal-case tracking-normal text-[10.5px]">{phase}</Badge> : null}
          </div>
        }
        description={`Sources: ${sourceList}${job.created_at ? ` · started ${relativeTime(String(job.created_at))}` : ""}${data.model ? ` · ${String(data.model)}` : ""}`}
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <Button variant="outline" size="sm" asChild>
              <Link to="/ops/frameworks/orbverify"><ArrowLeft /> All tasks</Link>
            </Button>
            {findings.length > 0 ? (
              <Button variant="outline" size="sm" onClick={() => promote.mutate()} disabled={promote.isPending}>
                {promote.isPending ? <Loader2 className="animate-spin" /> : <UploadCloud />} Promote to Findings
              </Button>
            ) : null}
            {running ? (
              <Button variant="outline" size="sm" onClick={() => action.mutate(() => orbverifyApi.stop(taskId))} disabled={action.isPending}>
                {action.isPending ? <Loader2 className="animate-spin" /> : <Square />} Stop
              </Button>
            ) : (
              <>
                <Button variant="outline" size="sm" onClick={() => action.mutate(() => orbverifyApi.resume(taskId))} disabled={action.isPending} title="Reuse cached checkpoints for unchanged candidates">
                  {action.isPending ? <Loader2 className="animate-spin" /> : <Play />} Resume
                </Button>
                <Button variant="outline" size="sm" onClick={() => action.mutate(() => orbverifyApi.retry(taskId))} disabled={action.isPending} title="Re-verify all candidates from scratch">
                  {action.isPending ? <Loader2 className="animate-spin" /> : <RotateCcw />} Retry
                </Button>
              </>
            )}
            <Button variant="outline" size="sm" onClick={() => action.mutate(() => orbverifyApi.syncTask(taskId))} disabled={action.isPending}>
              <RefreshCw className={action.isPending ? "animate-spin" : ""} /> Sync
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                if (window.confirm("Delete this verification task?")) {
                  action.mutate(async () => {
                    await orbverifyApi.deleteTask(taskId);
                    navigate("/ops/frameworks/orbverify");
                  });
                }
              }}
              disabled={action.isPending}
            >
              <Trash2 />
            </Button>
          </div>
        }
      />

      {taskErr ? <ErrorPanel error={new Error(taskErr)} /> : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">Confirmed</div>
          <div className="mt-1.5 font-mono text-[22px] font-medium leading-none text-ok tabular-nums">{counts.confirmed}</div>
        </Card>
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">Likely</div>
          <div className="mt-1.5 font-mono text-[22px] font-medium leading-none text-[#38a8ff] tabular-nums">{counts.likely}</div>
        </Card>
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">False positive</div>
          <div className="mt-1.5 font-mono text-[22px] font-medium leading-none text-critical tabular-nums">{counts.false_positive}</div>
        </Card>
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">Inconclusive</div>
          <div className="mt-1.5 font-mono text-[22px] font-medium leading-none text-medium tabular-nums">{counts.inconclusive}</div>
        </Card>
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">FP reduction</div>
          <div className="mt-1.5 font-mono text-[22px] font-medium leading-none text-foreground tabular-nums">{fpRate}%</div>
        </Card>
        <Card className="p-3.5">
          <div className="text-[11px] text-muted">Cost / tokens</div>
          <div className="mt-1.5 font-mono text-[18px] font-medium leading-none text-foreground tabular-nums">
            {costUSD > 0 ? `$${costUSD.toFixed(3)}` : "$0.000"}
          </div>
          <div className="mt-1 font-mono text-[10px] text-muted-2 tabular-nums">
            {compact(totalTokens)} tok{turns > 0 ? ` · ${turns} turns` : ""}
          </div>
        </Card>
      </div>

      {(reposMounted > 0 || tracesHydrated > 0 || activeChecksRun > 0 || workersReused > 0 || counts.downgraded > 0) ? (
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted">
          <span className="rounded-full border border-border bg-panel px-2.5 py-1 font-mono">{reposMounted} repo(s) mounted</span>
          <span className="rounded-full border border-border bg-panel px-2.5 py-1 font-mono">{tracesHydrated} trace transcript(s) hydrated</span>
          <span className="rounded-full border border-border bg-panel px-2.5 py-1 font-mono">{activeChecksRun} active check(s)</span>
          {workersReused > 0 ? <span className="rounded-full border border-ok/35 bg-ok/10 px-2.5 py-1 font-mono text-ok">{workersReused} cached checkpoint(s) reused</span> : null}
          {counts.downgraded > 0 ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-medium/40 bg-medium/10 px-2.5 py-1 font-mono text-medium">
              <AlertTriangle className="size-3" /> {counts.downgraded} auto-downgraded by evidence gate
            </span>
          ) : null}
        </div>
      ) : null}

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-[14px]">Verified findings ({filteredFindings.length})</CardTitle>
          </div>
          <div className="inline-flex flex-wrap items-center rounded-[10px] border border-border bg-panel p-1">
            {VERDICT_TABS.map((tab) => {
              const n = tab.id === "all" ? findings.length : counts[tab.id];
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setVerdictFilter(tab.id)}
                  className={cn(
                    "h-7 rounded-[8px] px-2.5 text-[11.5px] transition-colors",
                    verdictFilter === tab.id ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground",
                  )}
                >
                  {tab.label} <span className="ml-1 font-mono text-[10px] text-muted-2">{n}</span>
                </button>
              );
            })}
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {filteredFindings.length === 0 ? (
            <div className="p-6">
              <EmptyState
                icon={running ? <ShieldCheck /> : <ShieldAlert />}
                title={findings.length === 0 ? (running ? "Verification in progress" : "No findings verified") : "No findings match this verdict"}
                description={findings.length === 0
                  ? (running ? "Verdicts, grounded citations, and PoCs appear here once verification finishes." : "This task finished without findings.")
                  : "Pick another verdict filter above."}
              />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Verdict</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead>Evidence</TableHead>
                  <TableHead>Conf</TableHead>
                  <TableHead className="text-right">Canonical</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredFindings.map((f) => {
                  const fid = asText(f.external_id) || asText(f.id);
                  const aiVerdict = asText(f.verdict, "inconclusive");
                  const humanVerdict = asText(f.human_verdict);
                  const eff = humanVerdict || aiVerdict;
                  const tier = tierBadge(asText(f.evidence_tier, "summary_only"));
                  const verified = Number(f.citations_verified ?? 0);
                  const total = Number(f.citations_total ?? 0);
                  const loc = asText(f.file_path)
                    ? `${asText(f.repository) ? `${asText(f.repository)}/` : ""}${asText(f.file_path)}`
                    : asText(f.url) || asText(f.asset) || asText(f.route);
                  const exposureID = asText(f.exposure_finding_id);
                  const sources = Array.from(new Set(asJsonRows(f.sources).map((s) => asText(s.framework)).filter(Boolean)));
                  return (
                    <TableRow
                      key={fid}
                      className="cursor-pointer hover:bg-panel"
                      onClick={() => navigate(`/ops/frameworks/orbverify/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(fid)}`)}
                    >
                      <TableCell>
                        <div className="flex flex-col items-start gap-1">
                          <StatusChip tone={verdictTone(eff)}>{eff}</StatusChip>
                          {humanVerdict ? (
                            <span className="font-mono text-[9.5px] text-muted-2">override (AI: {aiVerdict})</span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={asText(f.severity, "info")} className="normal-case tracking-normal text-[10.5px] px-2 py-0.5" />
                      </TableCell>
                      <TableCell className="max-w-[440px]">
                        <div className="truncate text-[12.5px] font-medium text-foreground">{asText(f.title, "Verified finding")}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-muted-2">
                          {loc ? <span className="truncate font-mono max-w-[300px]" title={loc}>{loc}</span> : null}
                          {sources.map((s) => (
                            <span key={s} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[9.5px] text-muted">{s}</span>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col items-start gap-1">
                          <span className={cn("inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px]", tier.className)}>
                            {asText(f.evidence_tier) !== "summary_only" ? <CheckCircle2 className="size-2.5" /> : null}
                            {tier.label}
                          </span>
                          {total > 0 ? (
                            <span className="font-mono text-[10px] text-muted-2 tabular-nums">{verified}/{total} refs verified</span>
                          ) : null}
                          {f.downgraded_reason ? (
                            <span className="inline-flex items-center gap-1 font-mono text-[9.5px] text-medium" title={asText(f.downgraded_reason)}>
                              <AlertTriangle className="size-2.5" /> gate downgraded
                            </span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-[11.5px] text-foreground tabular-nums">
                        {Number(f.confidence ?? 0)}%
                      </TableCell>
                      <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                        {exposureID ? (
                          <Button variant="ghost" size="sm" asChild>
                            <Link to={`/findings/${encodeURIComponent(exposureID)}`}>
                              Finding <ExternalLink className="size-3" />
                            </Link>
                          </Button>
                        ) : (
                          <span className="text-[10.5px] text-muted-2">-</span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={setActiveKey}
        events={events}
        taskStatus={status}
        taskPaused={false}
        streaming={live && running}
        onRefresh={() => void detail.refetch()}
        refreshing={detail.isFetching}
        footerNote={terminal ? "This verification task is finished." : "Triage, evidence hydration, live worker tool calls, and verdicts stream here."}
      />
    </div>
  );
}
