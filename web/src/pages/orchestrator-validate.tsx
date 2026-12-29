import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Play, RefreshCw, Workflow } from "lucide-react";
import { toast } from "sonner";
import { api, orchestratorApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { humanizeOrchestratorValue, orchestratorRunTone } from "@/lib/orchestrator";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const ACTIVE = new Set(["queued", "running"]);

function scopeLabel(scope: { domain?: string; value?: string; id: string }) {
  return scope.domain || scope.value || scope.id;
}

export function OrchestratorValidatePage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [scopeID, setScopeID] = useState("");
  const [goal, setGoal] = useState("");

  const overview = useQuery({ queryKey: ["orchestrator-overview"], queryFn: orchestratorApi.overview, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const runs = useQuery({
    queryKey: ["orchestrator-runs"],
    queryFn: () => orchestratorApi.runs({ limit: 50 }),
    retry: false,
    refetchInterval: (query) => ((query.state.data?.data ?? []).some((run) => ACTIVE.has(run.status)) ? 5000 : false),
  });

  const authorizedScopes = useMemo(() => {
    const now = Date.now();
    return (scopes.data ?? []).filter((scope) => (
      scope.status === "verified"
      && scope.enabled !== false
      && (!scope.expires_at || new Date(scope.expires_at).getTime() > now)
    ));
  }, [scopes.data]);

  const selectedScope = useMemo(
    () => (scopeID ? authorizedScopes.find((scope) => scope.id === scopeID) : undefined),
    [authorizedScopes, scopeID],
  );

  const refreshAll = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["orchestrator-overview"] }),
    qc.invalidateQueries({ queryKey: ["orchestrator-runs"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
  ]);

  const start = useMutation({
    mutationFn: () => orchestratorApi.createRun({
      scope_id: selectedScope?.id ?? "",
      mode: "analyze",
      options: goal.trim() ? { goal: goal.trim() } : undefined,
    }),
    onSuccess: async (created) => {
      setGoal("");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["orchestrator-runs"] }),
        qc.invalidateQueries({ queryKey: ["orchestrator-overview"] }),
      ]);
      toast.success("Orchestrator task started");
      navigate(`/ops/orchestrator/${encodeURIComponent(created.id)}`);
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : "Task failed"),
  });

  if (overview.isLoading || scopes.isLoading || runs.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-80 w-full" /></div>;
  }

  const runList = runs.data?.data ?? [];
  const queryError = overview.error ?? scopes.error ?? runs.error;
  const activeCount = runList.filter((run) => ACTIVE.has(run.status)).length;
  const queued = start.isPending || activeCount > 0;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Cross-framework harness"
        title="Orchestrator"
        description="Pick an authorized scope, optionally add a goal, and validate findings from your framework tasks."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refreshAll()} disabled={runs.isFetching}>
            <RefreshCw className={cn(runs.isFetching && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted">
        <StatusChip tone="success">ready</StatusChip>
        {activeCount > 0 && <StatusChip tone="warning">{activeCount} running</StatusChip>}
        {overview.data && (
          <span className="text-[11px] text-muted-2">
            {overview.data.findings} findings · {overview.data.validations} validated · {overview.data.confirmed} confirmed
          </span>
        )}
      </div>

      {queryError ? <ErrorPanel error={queryError} /> : null}

      <Card>
        <CardHeader>
          <div>
            <CardTitle className="text-[14px]">Start a task</CardTitle>
            <CardDescription>The orchestrator stays scoped to the target you select.</CardDescription>
          </div>
          <Workflow className="size-4 text-muted" />
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-2">
            <label className="block text-[12px] font-medium text-muted" htmlFor="orchestrator-scope">Authorized scope</label>
            <select
              id="orchestrator-scope"
              value={scopeID}
              onChange={(e) => setScopeID(e.target.value)}
              className="h-10 w-full max-w-xl rounded-[8px] border border-border bg-panel px-3 font-sans text-[13px] text-foreground outline-none focus:border-border-strong"
            >
              <option value="">All authorized scopes</option>
              {authorizedScopes.map((scope) => (
                <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>
              ))}
            </select>
          </div>

          <div className="space-y-2">
            <label className="block text-[12px] font-medium text-muted" htmlFor="orchestrator-goal">Goal</label>
            <textarea
              id="orchestrator-goal"
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              rows={4}
              placeholder="Reproduce and validate every finding returned by your framework tasks."
              className="w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 font-sans text-[13px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Button onClick={() => start.mutate()} disabled={queued}>
              {start.isPending || activeCount > 0 ? <Loader2 className="animate-spin" /> : <Play />} Start task
            </Button>
            {activeCount > 0 && <span className="text-[11.5px] text-muted-2">A run is already active. Stop it or wait for it to finish.</span>}
          </div>
        </CardContent>
      </Card>

      {runList.length === 0 ? (
        <EmptyState
          title="No orchestrator tasks"
          description="Start a task above. Its status and validation results appear here."
          icon={<Workflow />}
        />
      ) : (
        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Task</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Open</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {runList.map((run) => {
                const goalText = typeof run.options?.goal === "string" ? run.options.goal.trim() : "";
                const display = goalText || `#${run.id.slice(0, 8)}`;
                const subtitle = `Run #${run.id.slice(0, 8)} · validate framework findings`;
                return (
                  <TableRow key={run.id}>
                    <TableCell>
                      <Link to={`/ops/orchestrator/${encodeURIComponent(run.id)}`} className="font-medium text-foreground hover:underline">{display}</Link>
                      <div className="mt-0.5 max-w-[520px] truncate text-[11.5px] text-muted-2">{subtitle}</div>
                    </TableCell>
                    <TableCell>
                      <StatusChip tone={orchestratorRunTone(run.status)} dot>{humanizeOrchestratorValue(run.status)}</StatusChip>
                      {run.error && <div className="mt-1 max-w-[260px] truncate text-[11px] text-critical" title={run.error}>{run.error}</div>}
                    </TableCell>
                    <TableCell className="text-muted-2">{relativeTime(run.created_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button variant="ghost" size="sm" asChild>
                        <Link to={`/ops/orchestrator/${encodeURIComponent(run.id)}`}>Open</Link>
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>
      )}
    </div>
  );
}
