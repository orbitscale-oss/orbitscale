import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Loader2 } from "lucide-react";
import { CheckMarkButtonIcon } from "@/components/icons/check-mark-button";
import { toast } from "sonner";
import { orchestratorApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { humanizeOrchestratorValue, orchestratorFrameworkLabel, orchestratorValidationTone, orchestratorVerdictTone } from "@/lib/orchestrator";
import { errorText } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { SeverityChip, StatusChip } from "@/components/pages/status-chip";
import { asJsonObject, asJsonRows, asStringList } from "@/components/json-record";

function statusTone(value: unknown): "success" | "danger" | "warning" | "neutral" {
  switch (String(value || "").toLowerCase()) {
    case "supported": case "reachable": case "survived": case "confirmed": return "success";
    case "contradicted": case "blocked": case "unreachable": case "discarded": case "rejected": return "danger";
    case "untested": case "unverified": case "unknown": case "inconclusive": return "warning";
    default: return "neutral";
  }
}

function ListCard({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <div className="text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">{title}</div>
      <ul className="mt-1 list-disc space-y-1 pl-4 text-[10.5px] text-muted">{items.map((item, index) => <li key={index}>{item}</li>)}</ul>
    </div>
  );
}

export function OrchestratorFindingPage() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const detail = useQuery({ queryKey: ["orchestrator-finding", id], queryFn: () => orchestratorApi.finding(id), enabled: Boolean(id) });
  const validation = useMutation({
    mutationFn: () => orchestratorApi.validateFinding(id, Boolean(detail.data?.validations?.length)),
    onSuccess: async (result) => {
      toast.success(`Validation: ${humanizeOrchestratorValue(result.data.verdict)}`);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["orchestrator-finding", id] }),
        qc.invalidateQueries({ queryKey: ["orchestrator-overview"] }),
        qc.invalidateQueries({ queryKey: ["orchestrator-findings"] }),
      ]);
    },
    onError: (error) => toast.error(errorText(error, "Validation failed")),
  });

  if (detail.isLoading) return <div className="space-y-3"><Skeleton className="h-16 w-full" /><Skeleton className="h-64 w-full" /></div>;
  if (detail.error) return <ErrorPanel error={detail.error} />;
  if (!detail.data) return <EmptyState title="Finding not found" description="This finding may have been removed." icon={<CheckMarkButtonIcon />} action={<Button size="sm" asChild><Link to="/ops/orchestrator">Back</Link></Button>} />;

  const { finding, observations, validations } = detail.data;
  const latest = validations[0];
  const result = asJsonObject(latest?.result);
  const activeValidation = asJsonObject(result.active_validation);
  const activeChecks = asJsonRows(activeValidation.checks);
  const attackerFirst = asJsonObject(result.attacker_first);
  const falsification = asJsonObject(result.falsification);
  const remediation = asJsonObject(result.remediation);
  const attackPath = asJsonRows(attackerFirst.attack_path);
  const assumptions = asJsonRows(attackerFirst.preconditions);
  const entryPoint = asJsonObject(attackerFirst.entry_point);
  const flaws = asStringList(falsification.flawed_assumptions);
  const unsupported = asStringList(falsification.unsupported_assumptions);
  const blocking = asStringList(falsification.blocking_controls);
  const counterEvidence = asStringList(falsification.counter_evidence);
  const exploitPath = asStringList(remediation.exploit_path);
  const capabilities = asStringList(remediation.capabilities_gained);
  const targetedChanges = asJsonRows(remediation.targeted_changes);
  const hasReasoning = Boolean(latest && (Object.keys(attackerFirst).length || Object.keys(falsification).length || Object.keys(remediation).length));
  const sources = finding.sources ?? [];
  const location = finding.repository ? `${finding.repository}${finding.file_path ? `:${finding.file_path}` : ""}` : (finding.url || finding.asset || "-");

  return (
    <div className="space-y-4 fade-in">
      <div className="flex items-center gap-1.5">
        <Button variant="ghost" size="sm" asChild><Link to="/ops/orchestrator"><ArrowLeft /> Orchestrator</Link></Button>
      </div>
      <PageHeader
        title={finding.title}
        actions={<Button size="sm" onClick={() => validation.mutate()} disabled={validation.isPending}>{validation.isPending ? <Loader2 className="animate-spin" /> : <CheckMarkButtonIcon />} Validate</Button>}
      />
      <div className="flex flex-wrap items-center gap-2">
        <SeverityChip severity={finding.severity} />
        <StatusChip tone={orchestratorValidationTone(finding.validation_state)}>{humanizeOrchestratorValue(finding.validation_state)}</StatusChip>
        <StatusChip tone="neutral">{humanizeOrchestratorValue(finding.status)}</StatusChip>
        {finding.cwe && <span className="font-mono text-[10px] text-muted-2">{finding.cwe}</span>}
        {finding.cve_id && <span className="font-mono text-[10px] text-muted-2">{finding.cve_id}</span>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-[10px] border border-border bg-panel px-3.5 py-2.5 font-mono text-[10.5px] text-muted">
        <span className="truncate text-foreground">{location}</span>
        {finding.route && <span>{finding.route}</span>}
        <span className="ml-auto text-muted-2">{sources.length} source{sources.length === 1 ? "" : "s"} · {relativeTime(finding.last_seen || finding.updated_at)}</span>
      </div>
      {finding.summary && <Card><CardContent className="pt-5 text-[11.5px] leading-relaxed text-muted">{finding.summary}</CardContent></Card>}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Sources ({sources.length})</CardTitle></CardHeader>
          <CardContent className="p-0">
            {sources.length === 0 ? <div className="px-4 pb-4 text-[11px] text-muted-2">No sources.</div> : (
              <Table>
                <TableHeader><TableRow><TableHead>Framework</TableHead><TableHead>Task</TableHead><TableHead>Relation</TableHead></TableRow></TableHeader>
                <TableBody>
                  {sources.map((source, index) => (
                    <TableRow key={`${source.observation_id}-${index}`}>
                      <TableCell><StatusChip tone="neutral" className="h-5 px-2 text-[9px]">{orchestratorFrameworkLabel(source.framework)}</StatusChip></TableCell>
                      <TableCell className="font-mono text-[9.5px] text-muted-2">{source.task_id || "-"}</TableCell>
                      <TableCell className="text-[10px] text-muted-2">{source.relation || "-"}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle className="text-[13px]">Latest validation</CardTitle>{latest && <StatusChip tone={orchestratorVerdictTone(latest.verdict)}>{humanizeOrchestratorValue(latest.verdict)}</StatusChip>}</CardHeader>
          <CardContent className="space-y-2 text-[11px] text-muted">
            {!latest ? <div className="text-muted-2">Not validated yet.</div> : (
              <>
                <p className="leading-relaxed">{latest.summary}</p>
                <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[9.5px] text-muted-2">
                  {Boolean(activeValidation.method) && <span>method {String(activeValidation.method)}</span>}
                  <span>{relativeTime(latest.completed_at || latest.created_at)}</span>
                </div>
                {activeChecks.length > 0 && (
                  <details>
                    <summary className="cursor-pointer text-[10px] text-muted-2">Live validation checks ({activeChecks.length})</summary>
                    <div className="mt-2 space-y-1.5">
                      {activeChecks.map((check, index) => (
                        <div key={index} className="rounded-[6px] border border-border bg-panel-2/30 px-2.5 py-2 font-mono text-[9px] text-muted-2">
                          {check.url ? `${String(check.method || "GET")} ${String(check.url)} → ${check.error ? `error: ${String(check.error)}` : `HTTP ${String(check.status)}`}` : check.file_path ? `${String(check.repository)}/${String(check.file_path)} · matched=${String(check.matched)}` : JSON.stringify(check).slice(0, 240)}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {hasReasoning && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Attacker-first forward analysis</CardTitle><StatusChip tone={statusTone(attackerFirst.outcome)}>{humanizeOrchestratorValue(String(attackerFirst.outcome || "unknown"))}</StatusChip></CardHeader>
            <CardContent className="space-y-3 text-[11px] text-muted">
              <div className="flex flex-wrap gap-1.5 font-mono text-[9.5px] text-muted-2">
                {Boolean(entryPoint.surface) && <span className="rounded border border-border bg-panel-2/40 px-2 py-1">{String(entryPoint.surface)}</span>}
                {Boolean(entryPoint.target) && <span className="max-w-full truncate rounded border border-border bg-panel-2/40 px-2 py-1">{String(entryPoint.target)}</span>}
                {Boolean(entryPoint.file_path) && <span className="max-w-full truncate rounded border border-border bg-panel-2/40 px-2 py-1">{String(entryPoint.repository)}/{String(entryPoint.file_path)}</span>}
              </div>
              {attackPath.map((step, index) => (
                <div key={index} className="rounded-[8px] border border-border bg-panel-2/30 px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[9px] text-muted-2">{String(step.order ?? index + 1)} · {String(step.phase ?? "step")}</span>
                    <StatusChip tone={statusTone(step.status)} className="h-5 px-2 text-[9px]">{humanizeOrchestratorValue(String(step.status || "unknown"))}</StatusChip>
                    <span className="text-[11px] font-medium text-foreground">{String(step.title || "")}</span>
                  </div>
                  {Boolean(step.detail) && <div className="mt-1 text-[10.5px] text-muted-2">{String(step.detail)}</div>}
                </div>
              ))}
              {assumptions.length > 0 && (
                <details>
                  <summary className="cursor-pointer text-[10px] text-muted-2">Preconditions checked ({assumptions.length})</summary>
                  <div className="mt-1.5 space-y-1">
                    {assumptions.map((item, index) => (
                      <div key={index} className="flex flex-wrap items-center gap-2 rounded border border-border bg-panel px-2 py-1.5 text-[10px]">
                        <StatusChip tone={statusTone(item.status)} className="h-5 px-2 text-[9px]">{humanizeOrchestratorValue(String(item.status || "unknown"))}</StatusChip>
                        <span className="text-muted">{String(item.assumption || "")}</span>
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle className="text-[13px]">Falsification engine</CardTitle><StatusChip tone={statusTone(falsification.status)}>{humanizeOrchestratorValue(String(falsification.status || "unverified"))}</StatusChip></CardHeader>
            <CardContent className="space-y-2.5 text-[11px] text-muted">
              {Boolean(falsification.conclusion) && <p className="leading-relaxed">{String(falsification.conclusion)}</p>}
              <ListCard title="Flawed assumptions" items={flaws} />
              <ListCard title="Unsupported assumptions" items={unsupported} />
              <ListCard title="Controls / counter-evidence" items={blocking.slice(0, 5)} />
              {counterEvidence.length > 0 && (
                <details>
                  <summary className="cursor-pointer text-[10px] text-muted-2">Observed response evidence ({counterEvidence.length})</summary>
                  <ul className="mt-1.5 space-y-1 font-mono text-[9.5px] text-muted-2">
                    {counterEvidence.map((item, index) => <li key={index} className="break-all rounded border border-border bg-panel px-2 py-1.5">{item}</li>)}
                  </ul>
                </details>
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader><CardTitle className="text-[13px]">Evidence-backed remediation</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-[11px] text-muted">
              {remediation.applicable === false ? (
                <p className="text-[10.5px] text-muted-2">{String(remediation.note || "Finding discarded; no remediation required.")}</p>
              ) : (
                <>
                  {Boolean(remediation.structural_flaw || remediation.fix) && (
                    <div className="grid gap-3 md:grid-cols-2">
                      {Boolean(remediation.structural_flaw) && <div className="rounded-[8px] border border-border bg-panel-2/30 px-3 py-2.5"><div className="text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">Structural flaw</div><p className="mt-1 text-[10.5px] text-muted">{String(remediation.structural_flaw)}</p></div>}
                      {Boolean(remediation.fix) && <div className="rounded-[8px] border border-border bg-panel-2/30 px-3 py-2.5"><div className="text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">Focused fix</div><p className="mt-1 text-[10.5px] text-muted">{String(remediation.fix)}</p></div>}
                    </div>
                  )}
                  <div className="grid gap-3 md:grid-cols-2">
                    <ListCard title="Exploit path" items={exploitPath.length ? exploitPath : ["See attacker-first path above."]} />
                    <ListCard title="Capabilities gained" items={capabilities.length ? capabilities : ["Not established."]} />
                  </div>
                  {targetedChanges.length > 0 && (
                    <div>
                      <div className="text-[10px] font-medium uppercase tracking-[0.08em] text-muted-2">Targeted changes</div>
                      <div className="mt-1.5 space-y-1.5">
                        {targetedChanges.map((change, index) => (
                          <div key={index} className="rounded-[8px] border border-border bg-panel-2/30 px-3 py-2">
                            <div className="break-all font-mono text-[10px] text-foreground">{String(change.file || change.target || "target")}</div>
                            {Boolean(change.reason) && <div className="mt-0.5 text-[10px] text-muted-2">{String(change.reason)}</div>}
                            <div className="mt-1 text-[10.5px] text-muted">{String(change.action || "")}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <details className="rounded-[10px] border border-border bg-panel px-3.5 py-2.5">
        <summary className="cursor-pointer text-[10.5px] text-muted-2">Validation history ({validations.length})</summary>
        <div className="mt-2 divide-y divide-border">
          {validations.map((item) => (
            <div key={item.id} className="flex flex-wrap items-center gap-2 py-2 text-[10.5px]">
              <StatusChip tone={orchestratorVerdictTone(item.verdict)} className="h-5 px-2 text-[9px]">{humanizeOrchestratorValue(item.verdict)}</StatusChip>
              <span className="font-mono text-[9px] text-muted-2">{item.evidence_hash.slice(0, 12)}</span>
              <span className="ml-auto text-muted-2">{relativeTime(item.completed_at || item.created_at)}</span>
            </div>
          ))}
        </div>
      </details>

      <details className="rounded-[10px] border border-border bg-panel px-3.5 py-2.5">
        <summary className="cursor-pointer text-[10.5px] text-muted-2">Evidence & observations ({observations.length})</summary>
        <div className="mt-3 space-y-2">
          {observations.map((obs) => (
            <div key={obs.id} className="rounded-[8px] border border-border bg-panel-2/30 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <StatusChip tone="neutral" className="h-5 px-2 text-[9px]">{orchestratorFrameworkLabel(obs.framework)}</StatusChip>
                <span className="font-mono text-[9.5px] text-muted-2">{obs.task_id || "-"} · {obs.source_finding_id || obs.source_key}</span>
              </div>
              <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-[9.5px] leading-relaxed text-muted">{JSON.stringify({ evidence: obs.evidence, raw_ref: obs.raw_ref }, null, 2)}</pre>
            </div>
          ))}
        </div>
      </details>
    </div>
  );
}
