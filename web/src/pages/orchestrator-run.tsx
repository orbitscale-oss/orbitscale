import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Square } from "lucide-react";
import { toast } from "sonner";
import { api, orchestratorApi } from "@/lib/api";
import { relativeTime, truncate } from "@/lib/format";
import {
  humanizeOrchestratorValue, orchestratorChainTone, orchestratorFrameworkLabel,
  orchestratorRunTone, orchestratorStageLabel, orchestratorValidationTone, orchestratorVerdictTone,
} from "@/lib/orchestrator";
import { errorText, scopeLabel } from "@/lib/framework-page";
import type { OrchestratorChain, OrchestratorFinding, OrchestratorRunEvent, OrchestratorStep, OrchestratorValidation } from "@/lib/types";
import { useLiveStream } from "@/lib/stream";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip, SeverityChip } from "@/components/pages/status-chip";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject } from "@/components/json-record";

const ACTIVE = new Set(["queued", "running"]);
const TERMINAL = new Set(["completed", "failed", "cancelled", "stopped"]);

function stepEvent(step: OrchestratorStep): ConsoleEvent {
  const stats = Object.entries(step.stats ?? {}).slice(0, 4).map(([key, value]) => `${key.replaceAll("_", " ")} ${Array.isArray(value) ? value.length : String(value)}`).join(" · ");
  return {
    key: `${step.stage}-${step.status}-${step.updated_at || step.id}`,
    ts: step.completed_at || step.started_at || step.updated_at || step.created_at,
    kind: step.status === "failed" ? "error" : step.status === "running" ? "tool_use" : step.status === "completed" ? "result" : "text",
    label: orchestratorStageLabel(step.stage),
    tool: step.status,
    text: [step.detail || step.title || "", stats].filter(Boolean).join("\n"),
    isError: step.status === "failed",
  };
}

function eventToConsole(ev: OrchestratorRunEvent): ConsoleEvent {
  const kind = ["error", "tool_use", "tool_result", "result", "thinking"].includes(ev.kind) ? ev.kind : "text";
  return { key: `event-${ev.id}`, ts: ev.created_at, kind, label: ev.label || ev.worker || undefined, tool: ev.tool || undefined, text: ev.message || ev.label || "", isError: Boolean(ev.is_error) };
}

function FindingsCard({ findings, loading, error, runStatus }: { findings: OrchestratorFinding[]; loading: boolean; error: unknown; runStatus: string }) {
  const navigate = useNavigate();
  if (loading) return <Skeleton className="h-48 w-full" />;
  if (error) return <ErrorPanel error={error} />;
  if (!findings.length) return <Card><CardContent><EmptyState title={TERMINAL.has(runStatus) ? "No findings recorded" : "No findings yet"} description="Findings appear here as the run progresses." /></CardContent></Card>;
  return (
    <Card>
      <CardContent className="p-0">
        <Table>
          <TableHeader><TableRow><TableHead>Severity</TableHead><TableHead>Finding</TableHead><TableHead>Sources</TableHead><TableHead>State</TableHead></TableRow></TableHeader>
          <TableBody>
            {findings.map((finding) => {
              const frameworks = Array.from(new Set((finding.sources ?? []).map((source) => String(source.framework ?? "").toLowerCase()).filter(Boolean))).sort();
              const href = `/ops/orchestrator/findings/${encodeURIComponent(finding.id)}`;
              return (
                <TableRow key={finding.id} className="cursor-pointer" onClick={() => navigate(href)}>
                  <TableCell><SeverityChip severity={finding.severity} /></TableCell>
                  <TableCell className="max-w-[620px]">
                    <div className="truncate font-medium text-foreground">{finding.title}</div>
                    {(finding.asset || finding.repository || finding.file_path) && <div className="mt-0.5 truncate font-mono text-[10px] text-muted-2">{finding.repository ? `${finding.repository}${finding.file_path ? `:${finding.file_path}` : ""}` : finding.asset}</div>}
                  </TableCell>
                  <TableCell><div className="flex flex-wrap gap-1">{frameworks.slice(0, 3).map((fw) => <StatusChip key={fw} tone="neutral" className="h-5 px-2 text-[9px]">{orchestratorFrameworkLabel(fw)}</StatusChip>)}</div></TableCell>
                  <TableCell><StatusChip tone={orchestratorValidationTone(finding.validation_state)}>{humanizeOrchestratorValue(finding.validation_state)}</StatusChip></TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function ValidationsCard({ validations, loading, error }: { validations: OrchestratorValidation[]; loading: boolean; error: unknown }) {
  if (loading) return <Skeleton className="h-48 w-full" />;
  if (error) return <ErrorPanel error={error} />;
  if (!validations.length) return <Card><CardContent><EmptyState title="No validations recorded" description="Live validation results appear here as findings are reproduced." /></CardContent></Card>;
  return (
    <Card>
      <CardContent className="p-0">
        <Table>
          <TableHeader><TableRow><TableHead>Verdict</TableHead><TableHead>Finding</TableHead><TableHead>Asset</TableHead><TableHead className="text-right">When</TableHead></TableRow></TableHeader>
          <TableBody>
            {validations.map((validation) => (
              <TableRow key={validation.id}>
                <TableCell><StatusChip tone={orchestratorVerdictTone(validation.verdict)}>{humanizeOrchestratorValue(validation.verdict)}</StatusChip></TableCell>
                <TableCell className="max-w-[560px]"><Link to={`/ops/orchestrator/findings/${encodeURIComponent(validation.finding_id)}`} className="block truncate text-[12px] font-medium text-foreground hover:underline">{validation.finding_title || validation.finding_id}</Link></TableCell>
                <TableCell className="truncate font-mono text-[10.5px] text-muted">{validation.finding_asset || "-"}</TableCell>
                <TableCell className="text-right text-[10px] text-muted-2">{relativeTime(validation.completed_at || validation.created_at)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function ChainsCard({ chains, loading, error }: { chains: OrchestratorChain[]; loading: boolean; error: unknown }) {
  if (loading) return <Skeleton className="h-48 w-full" />;
  if (error) return <ErrorPanel error={error} />;
  if (!chains.length) return <Card><CardContent><EmptyState title="No chains found" description="No directional multi-step chains were found in the stored traces." /></CardContent></Card>;
  return (
    <div className="space-y-3">
      {chains.map((chain) => (
        <Card key={chain.id}>
          <CardHeader className="gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityChip severity={chain.severity} />
              <StatusChip tone={orchestratorChainTone(chain.status)}>{humanizeOrchestratorValue(chain.status)}</StatusChip>
              <span className="font-mono text-[9.5px] text-muted-2">impact {chain.impact_score} · confidence {chain.confidence}%</span>
              <span className="ml-auto font-mono text-[9px] text-muted-2">{relativeTime(chain.created_at)}</span>
            </div>
            <CardTitle className="text-[13.5px]">{chain.title}</CardTitle>
            {chain.thesis && <p className="text-[11.5px] text-muted">{chain.thesis}</p>}
          </CardHeader>
          <CardContent className="space-y-2">
            {chain.steps.map((step) => (
              <div key={`${chain.id}-${step.order}`} className="rounded-[8px] border border-border bg-panel-2/30 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                  <span className="font-mono text-[9.5px] text-muted-2">{step.order}</span>
                  <StatusChip tone={step.state === "confirmed" ? "success" : step.state === "rejected" ? "danger" : step.state === "corroborated" ? "info" : "neutral"} className="h-5 px-2 text-[9px]">{humanizeOrchestratorValue(step.state)}</StatusChip>
                  <span className="font-medium text-foreground">{step.title}</span>
                </div>
                {step.summary && <div className="mt-1 text-[10.5px] text-muted">{step.summary}</div>}
              </div>
            ))}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

export function OrchestratorRunPage() {
  const { runId = "" } = useParams();
  const qc = useQueryClient();
  const [selectedKey, setSelectedKey] = useState("all");
  const [resultTab, setResultTab] = useState("findings");

  const detail = useQuery({
    queryKey: ["orchestrator-run", runId],
    queryFn: () => orchestratorApi.run(runId),
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: (query) => (query.state.data?.status && ACTIVE.has(query.state.data.status) ? 2500 : false),
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const running = Boolean(detail.data && ACTIVE.has(detail.data.status));
  const runStatus = detail.data?.status ?? "unknown";
  const terminal = TERMINAL.has(runStatus);
  const resultPoll = running ? 4000 : false;
  const eventsQuery = useQuery({
    queryKey: ["orchestrator-run-events", runId],
    queryFn: () => orchestratorApi.events(runId, { limit: 5000 }),
    enabled: Boolean(runId),
    retry: false,
    refetchInterval: running ? 2500 : false,
  });
  const liveConnected = useLiveStream(
    runId && running ? `/v1/orchestrator/runs/${encodeURIComponent(runId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (snapshot.run) qc.setQueryData(["orchestrator-run", runId], snapshot.run);
      if (Array.isArray(snapshot.events)) qc.setQueryData(["orchestrator-run-events", runId], snapshot.events);
    },
    Boolean(runId) && running,
  );
  const findings = useQuery({ queryKey: ["orchestrator-run-findings", runId], queryFn: () => orchestratorApi.findings({ run_id: runId, limit: 200 }), enabled: Boolean(runId), retry: false, refetchInterval: resultPoll });
  const validations = useQuery({ queryKey: ["orchestrator-run-validations", runId], queryFn: () => orchestratorApi.validations({ run_id: runId, limit: 200 }), enabled: Boolean(runId), retry: false, refetchInterval: resultPoll });
  const chains = useQuery({ queryKey: ["orchestrator-run-chains", runId], queryFn: () => orchestratorApi.chains({ run_id: runId, limit: 200 }), enabled: Boolean(runId), retry: false, refetchInterval: resultPoll });

  const stop = useMutation({
    mutationFn: () => orchestratorApi.stopRun(runId),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["orchestrator-run", runId] }),
        qc.invalidateQueries({ queryKey: ["orchestrator-runs"] }),
      ]);
      toast.success("Run stopped");
    },
    onError: (error) => toast.error(errorText(error, "Stop failed")),
  });

  useEffect(() => {
    if (!terminal) return;
    void qc.invalidateQueries({ queryKey: ["orchestrator-overview"] });
    void qc.invalidateQueries({ queryKey: ["orchestrator-runs"] });
  }, [terminal, qc]);

  const data = detail.data;
  const steps = data?.steps ?? [];
  const sessions = useMemo<ConsoleSession[]>(() => {
    if (!data) return [];
    return [
      { key: "all", role: "all", title: "Run", subtitle: "Validation + chain evaluation", status: data.status, live: running },
      ...steps.map((step) => ({ key: `stage:${step.stage}`, role: "worker" as const, title: orchestratorStageLabel(step.stage), objective: step.detail || step.title, status: step.status, live: step.status === "running" })),
    ];
  }, [data, running, steps]);

  useEffect(() => {
    if (selectedKey && !sessions.some((session) => session.key === selectedKey)) setSelectedKey("all");
  }, [selectedKey, sessions]);

  const activeKey = sessions.find((session) => session.key === selectedKey)?.key ?? "all";
  const stepEvents = useMemo(() => steps.map((step) => ({ stage: step.stage, event: stepEvent(step) })), [steps]);
  const runEvents = eventsQuery.data ?? [];
  const events = useMemo<ConsoleEvent[]>(() => {
    const stage = activeKey.startsWith("stage:") ? activeKey.slice(6) : "";
    if (runEvents.length > 0) return runEvents.filter((ev) => activeKey === "all" || ev.session === stage).map(eventToConsole);
    if (activeKey === "all") return stepEvents.map((item) => item.event);
    return stepEvents.filter((item) => item.stage === stage).map((item) => item.event);
  }, [activeKey, runEvents, stepEvents]);

  if (detail.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  if (detail.error) return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;
  if (!data) return <EmptyState title="Run not found" description="This orchestrator run may have been removed." action={<Button size="sm" asChild><Link to="/ops/orchestrator">Back</Link></Button>} />;

  const summary = asJsonObject(data.summary);
  const tokens = asJsonObject(summary.tokens);
  const tokenInput = Number(tokens.input ?? 0) || 0;
  const tokenOutput = Number(tokens.output ?? 0) || 0;
  const goal = typeof data.options?.goal === "string" ? data.options.goal.trim() : "";
  const opScope = data.scope_id ? (scopes.data ?? []).find((scope) => scope.id === data.scope_id) : undefined;
  const scopeText = data.scope_id ? scopeLabel(opScope) || data.scope_id : "all scopes";
  const title = goal ? truncate(goal, 88) : `Orchestrator run #${runId.slice(0, 8)}`;

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={title}
        badge={<StatusChip tone={orchestratorRunTone(data.status)} dot>{humanizeOrchestratorValue(data.status)}</StatusChip>}
        description={`Run #${runId.slice(0, 8)} · Scope: ${scopeText}${data.created_at ? ` · ${relativeTime(data.created_at)}` : ""}`}
        actions={
          <>
            {(tokenInput + tokenOutput > 0) && <span className="rounded-full border border-border bg-panel px-2.5 py-1 font-mono text-[10.5px] text-muted">in {tokenInput} · out {tokenOutput}</span>}
            {running && <Button variant="outline" size="sm" onClick={() => stop.mutate()} disabled={stop.isPending}>{stop.isPending ? <Loader2 className="animate-spin" /> : <Square />} Stop</Button>}
          </>
        }
      />
      {data.error ? <ErrorPanel error={new Error(data.error)} /> : null}
      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={setSelectedKey}
        events={events}
        taskStatus={data.status}
        taskPaused={false}
        streaming={liveConnected && running}
        onRefresh={() => { void detail.refetch(); void eventsQuery.refetch(); }}
        refreshing={detail.isFetching || eventsQuery.isFetching}
        footerNote={terminal ? "This run is finished." : "Live validation executes each finding's reproduction and records the result."}
      />
      <Tabs value={resultTab} onValueChange={setResultTab}>
        <TabsList>
          <TabsTrigger value="findings">Findings {findings.data?.page.total ?? 0}</TabsTrigger>
          <TabsTrigger value="validations">Validations {validations.data?.page.total ?? 0}</TabsTrigger>
          <TabsTrigger value="chains">Chains {chains.data?.page.total ?? 0}</TabsTrigger>
        </TabsList>
        <TabsContent value="findings"><FindingsCard findings={findings.data?.data ?? []} loading={findings.isLoading} error={findings.error} runStatus={runStatus} /></TabsContent>
        <TabsContent value="validations"><ValidationsCard validations={validations.data?.data ?? []} loading={validations.isLoading} error={validations.error} /></TabsContent>
        <TabsContent value="chains"><ChainsCard chains={chains.data?.data ?? []} loading={chains.isLoading} error={chains.error} /></TabsContent>
      </Tabs>
    </div>
  );
}
