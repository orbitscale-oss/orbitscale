import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Compass, Loader2, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, cairnApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { authorizedScopes, errorText, scopeLabel, splitLines } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const inputClass = "w-full rounded-[8px] border border-border bg-panel px-2.5 py-2 font-mono text-[11.5px] text-foreground outline-none focus:border-border-strong disabled:opacity-60";
const areaClass = "w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 text-[12.5px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

function stateTone(status: string): "success" | "danger" | "warning" | "neutral" {
  switch (status.toLowerCase()) {
    case "completed": return "success";
    case "failed": return "danger";
    case "stopped": return "warning";
    default: return "neutral";
  }
}

export function CairnPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [tab, setTab] = useState("projects");
  const [scopeID, setScopeID] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [bootstrap, setBootstrap] = useState(true);
  const [hints, setHints] = useState("");
  const [assetQuery, setAssetQuery] = useState("");
  const [findingQuery, setFindingQuery] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("");

  const status = useQuery({ queryKey: ["cairn-status"], queryFn: cairnApi.status, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const jobs = useQuery({
    queryKey: ["cairn-tasks"],
    queryFn: () => cairnApi.tasks({ limit: 100, offset: 0 }),
    retry: false,
    refetchInterval: (result) => ((result.state.data?.data ?? []).some((job) => job.status === "active") ? 10000 : false),
  });
  const assetsQuery = useQuery({
    queryKey: ["cairn-all-assets", assetQuery],
    queryFn: () => cairnApi.assets({ q: assetQuery.trim() || undefined, limit: 100, offset: 0 }),
    enabled: tab === "assets",
    retry: false,
  });
  const findingsQuery = useQuery({
    queryKey: ["cairn-all-findings", findingQuery, findingSeverity],
    queryFn: () => cairnApi.findings({ q: findingQuery.trim() || undefined, severity: findingSeverity || undefined, limit: 100, offset: 0 }),
    enabled: tab === "findings",
    retry: false,
  });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["cairn-tasks"] }),
    qc.invalidateQueries({ queryKey: ["cairn-status"] }),
    qc.invalidateQueries({ queryKey: ["cairn-all-assets"] }),
    qc.invalidateQueries({ queryKey: ["cairn-all-findings"] }),
  ]);

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified scope before starting Cairn.");
      const hintRows = splitLines(hints).map((content) => ({ content }));
      return cairnApi.createTask({
        scope_id: selectedScope.id,
        name: name.trim() || `Cairn: ${scopeLabel(selectedScope)}`,
        goal: goal.trim() || undefined,
        bootstrap_enabled: bootstrap,
        hints: hintRows.length ? hintRows : undefined,
      });
    },
    onSuccess: async (result) => {
      setName("");
      setGoal("");
      setHints("");
      await refresh();
      toast.success("Cairn project created");
      navigate(`/ops/frameworks/cairn/${encodeURIComponent(result.job.task_id)}`);
    },
    onError: (error) => toast.error(errorText(error, "Could not start Cairn")),
  });

  const syncAll = useMutation({
    mutationFn: () => cairnApi.sync(),
    onSuccess: async (result) => { await refresh(); toast.success(`Synced ${result.jobs} project(s)`); },
    onError: (error) => toast.error(errorText(error, "Sync failed")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-28 w-full" /><Skeleton className="h-96 w-full" /></div>;
  }

  const jobRows = jobs.data?.data ?? [];
  const state = status.data;
  const assetRows = assetsQuery.data?.data ?? [];
  const findingRows = findingsQuery.data?.data ?? [];
  const queryError = status.error ?? scopes.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Cairn"
        description="Explore a fact graph from an authorized scope toward a goal."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => syncAll.mutate()} disabled={syncAll.isPending}>
              {syncAll.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />} Sync all
            </Button>
            <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={status.isFetching || jobs.isFetching}>
              <RefreshCw className={cn((status.isFetching || jobs.isFetching) && "animate-spin")} /> Refresh
            </Button>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <StatusChip tone={state?.reachable ? "success" : state?.configured ? "warning" : "neutral"}>
          {state?.reachable ? "ready" : state?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {state?.error && <span className="text-[11.5px] text-critical">{state.error}</span>}
        {state?.kill_switch && <span className="text-[11.5px] text-high">Exposure is paused: {state.blocked_reason || "kill switch enabled."}</span>}
      </div>
      {queryError ? <ErrorPanel error={queryError} /> : null}

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="projects">Projects</TabsTrigger>
          <TabsTrigger value="assets">Assets</TabsTrigger>
          <TabsTrigger value="findings">Findings</TabsTrigger>
        </TabsList>

        <TabsContent value="projects" className="space-y-4">
          <Card>
            <CardContent className="space-y-4 pt-5">
              <div className="grid gap-3 md:grid-cols-2">
                <label className="block space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-muted">Authorized scope</span>
                  <select value={selectedScope?.id ?? ""} onChange={(event) => setScopeID(event.target.value)} className={inputClass}>
                    {authorized.length === 0 && <option value="">No verified, enabled scopes</option>}
                    {authorized.map((scope) => <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>)}
                  </select>
                </label>
                <label className="block space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-muted">Project title</span>
                  <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder={selectedScope ? `Cairn: ${scopeLabel(selectedScope)}` : "Optional project title"} />
                </label>
              </div>
              <label className="block space-y-1.5">
                <span className="block text-[11.5px] font-medium text-muted">Goal (optional)</span>
                <textarea value={goal} onChange={(event) => setGoal(event.target.value)} rows={3} className={areaClass} placeholder="What confirmed end state should Cairn find?" />
              </label>
              <div className="grid gap-3 md:grid-cols-[180px_1fr]">
                <label className="block space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-muted">Bootstrap</span>
                  <select value={bootstrap ? "true" : "false"} onChange={(event) => setBootstrap(event.target.value === "true")} className={inputClass}>
                    <option value="true">true - run bootstrap</option>
                    <option value="false">false - skip bootstrap</option>
                  </select>
                </label>
                <label className="block space-y-1.5">
                  <span className="block text-[11.5px] font-medium text-muted">Initial hints (one per line)</span>
                  <textarea value={hints} onChange={(event) => setHints(event.target.value)} rows={3} className={areaClass} placeholder="Operator guidance hint…" />
                </label>
              </div>
              <div className="flex justify-end">
                <Button onClick={() => start.mutate()} disabled={start.isPending || !selectedScope}>
                  {start.isPending ? <Loader2 className="animate-spin" /> : <Compass />} Start
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle className="text-[13px]">Tasks ({jobRows.length})</CardTitle></CardHeader>
            <CardContent className="p-0">
              {jobs.isLoading ? <Skeleton className="h-48 w-full" /> : jobRows.length === 0 ? (
                <EmptyState title="No Cairn projects" description="Start a project on a verified scope." icon={<Compass />} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Task</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Graph</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead className="text-right">Open</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {jobRows.map((job) => {
                      const href = `/ops/frameworks/cairn/${encodeURIComponent(job.task_id)}`;
                      return (
                        <TableRow key={job.id}>
                          <TableCell>
                            <Link className="font-medium text-foreground hover:underline" to={href}>{job.name || job.task_id}</Link>
                            <div className="mt-0.5 font-mono text-[10px] text-muted-2">{job.task_id}</div>
                          </TableCell>
                          <TableCell><StatusChip tone={stateTone(job.status)}>{job.dispatch_state || job.native_status || job.status}</StatusChip></TableCell>
                          <TableCell className="font-mono text-[10.5px] text-muted-2">
                            {job.fact_count ?? 0} facts · {job.intent_count ?? 0} intents · {job.hint_count ?? 0} hints
                          </TableCell>
                          <TableCell className="text-muted-2">{relativeTime(job.created_at)}</TableCell>
                          <TableCell className="text-right">
                            <Button variant="ghost" size="sm" asChild><Link to={href}><ArrowUpRight /> Open</Link></Button>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="assets" className="space-y-3">
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Imported assets ({assetRows.length})</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              <input value={assetQuery} onChange={(event) => setAssetQuery(event.target.value)} className={inputClass} placeholder="Search literal URL / domain / IP / CIDR…" />
              {assetsQuery.isError ? <ErrorPanel error={assetsQuery.error} /> : assetRows.length === 0 ? <EmptyState title="No assets" description="Literal URLs, IPv4, and CIDRs from Cairn facts appear here." /> : (
                <Table>
                  <TableHeader><TableRow><TableHead>Task</TableHead><TableHead>Type</TableHead><TableHead>Value</TableHead><TableHead>Domain / IP</TableHead><TableHead>Last seen</TableHead></TableRow></TableHeader>
                  <TableBody>
                    {assetRows.map((asset) => (
                      <TableRow key={asset.id}>
                        <TableCell><Link className="font-mono text-[10.5px] hover:underline" to={`/ops/frameworks/cairn/${encodeURIComponent(asset.task_id)}`}>{asset.task_id}</Link></TableCell>
                        <TableCell className="font-mono text-[10.5px]">{asset.type}</TableCell>
                        <TableCell className="max-w-[420px] truncate font-mono text-[10.5px]">{asset.value}</TableCell>
                        <TableCell className="font-mono text-[10.5px] text-muted-2">{asset.domain || asset.ip || "-"}</TableCell>
                        <TableCell className="text-[10.5px] text-muted-2">{relativeTime(asset.last_seen)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="findings" className="space-y-3">
          <Card>
            <CardHeader><CardTitle className="text-[13px]">Confirmed facts ({findingRows.length})</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap gap-2">
                <input value={findingQuery} onChange={(event) => setFindingQuery(event.target.value)} className={`${inputClass} max-w-[360px]`} placeholder="Search title / summary / fact id…" />
                <select value={findingSeverity} onChange={(event) => setFindingSeverity(event.target.value)} className={`${inputClass} max-w-[180px]`} aria-label="Finding severity">
                  <option value="">all severities</option>
                  {["critical", "high", "medium", "low", "info"].map((sev) => <option key={sev} value={sev}>{sev}</option>)}
                </select>
              </div>
              {findingsQuery.isError ? <ErrorPanel error={findingsQuery.error} /> : findingRows.length === 0 ? <EmptyState title="No findings" description="Confirmed Cairn facts appear here." /> : (
                <Table>
                  <TableHeader><TableRow><TableHead>Task</TableHead><TableHead>Fact</TableHead><TableHead>Title</TableHead><TableHead>Last seen</TableHead></TableRow></TableHeader>
                  <TableBody>
                    {findingRows.map((finding) => (
                      <TableRow key={finding.id}>
                        <TableCell><Link className="font-mono text-[10.5px] hover:underline" to={`/ops/frameworks/cairn/${encodeURIComponent(finding.task_id)}`}>{finding.task_id}</Link></TableCell>
                        <TableCell><Link className="font-mono text-[10.5px] hover:underline" to={`/ops/frameworks/cairn/${encodeURIComponent(finding.task_id)}/findings/${encodeURIComponent(finding.external_id)}`}>{finding.source_fact_id || finding.external_id}</Link></TableCell>
                        <TableCell className="max-w-[460px] truncate text-[11.5px]">{finding.title}</TableCell>
                        <TableCell className="text-[10.5px] text-muted-2">{relativeTime(finding.last_seen)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
