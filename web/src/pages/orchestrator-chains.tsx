import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Play, RefreshCw } from "lucide-react";
import { BranchIcon } from "@/components/icons/branch";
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

export function OrchestratorChainsPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [scopeID, setScopeID] = useState("");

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

  const start = useMutation({
    mutationFn: () => orchestratorApi.createRun({
      scope_id: selectedScope?.id ?? "",
      mode: "analyze",
      options: { chains_only: true },
    }),
    onSuccess: async (created) => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["orchestrator-runs"] }),
        qc.invalidateQueries({ queryKey: ["orchestrator-overview"] }),
      ]);
      toast.success("Chain evaluation started");
      navigate(`/ops/orchestrator/${encodeURIComponent(created.id)}`);
    },
    onError: (err) => toast.error(err instanceof Error ? err.message : "Chain evaluation failed"),
  });

  if (overview.isLoading || scopes.isLoading || runs.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-80 w-full" /></div>;
  }

  const chainRuns = (runs.data?.data ?? []).filter((run) => Boolean((run.options ?? {}).chains_only));
  const activeCount = (runs.data?.data ?? []).filter((run) => ACTIVE.has(run.status)).length;
  const queued = start.isPending || activeCount > 0;
  const queryError = overview.error ?? scopes.error ?? runs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Cross-framework harness"
        title="Evaluate chains"
        description="Read all framework traces for a scope, build the evidence graph, and evaluate multi-step attack chains."
        actions={
          <Button variant="outline" size="sm" onClick={() => void Promise.all([runs.refetch(), overview.refetch(), scopes.refetch()])} disabled={runs.isFetching}>
            <RefreshCw className={cn(runs.isFetching && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted">
        <StatusChip tone="success">ready</StatusChip>
        {activeCount > 0 && <StatusChip tone="warning">{activeCount} running</StatusChip>}
        {overview.data && (
          <span className="text-[11px] text-muted-2">
            {overview.data.chains ?? 0} chains · {overview.data.validated_chains ?? 0} validated
          </span>
        )}
      </div>

      {queryError ? <ErrorPanel error={queryError} /> : null}

      <Card>
        <CardHeader>
          <div>
            <CardTitle className="text-[14px]">Start chain evaluation</CardTitle>
            <CardDescription>Uses every stored trace and finding for the selected scope.</CardDescription>
          </div>
          <BranchIcon className="size-4 text-muted" />
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-2">
            <label className="block text-[12px] font-medium text-muted" htmlFor="chains-scope">Authorized scope</label>
            <select
              id="chains-scope"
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
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Button onClick={() => start.mutate()} disabled={queued}>
              {start.isPending || activeCount > 0 ? <Loader2 className="animate-spin" /> : <Play />} Evaluate chains
            </Button>
            {activeCount > 0 && <span className="text-[11.5px] text-muted-2">A run is already active. Stop it or wait for it to finish.</span>}
          </div>
        </CardContent>
      </Card>

      {chainRuns.length === 0 ? (
        <EmptyState
          title="No chain evaluations yet"
          description="Run chain evaluation above. Its status and chain results appear here."
          icon={<BranchIcon />}
        />
      ) : (
        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Task</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Chains</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Open</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {chainRuns.map((run) => {
                const chains = Number(run.summary?.chains ?? 0) || 0;
                return (
                  <TableRow key={run.id}>
                    <TableCell>
                      <Link to={`/ops/orchestrator/${encodeURIComponent(run.id)}`} className="font-medium text-foreground hover:underline">
                        Run #{run.id.slice(0, 8)}
                      </Link>
                      <div className="mt-0.5 text-[11.5px] text-muted-2">evaluate chains across framework traces</div>
                    </TableCell>
                    <TableCell><StatusChip tone={orchestratorRunTone(run.status)} dot>{humanizeOrchestratorValue(run.status)}</StatusChip></TableCell>
                    <TableCell className="font-mono text-[10.5px] text-muted">{chains}</TableCell>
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
