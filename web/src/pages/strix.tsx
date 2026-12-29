import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Bot, Loader2, Play, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, strixApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { optionalInteger, optionalNumber, splitLines } from "@/lib/strix-form";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { EmptyState } from "@/components/empty-state";
import { ErrorPanel } from "@/components/error-panel";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject } from "@/components/json-record";

const FINAL = ["completed", "failed", "cancelled", "stopped", "interrupted", "timed_out", "token_budget_exceeded"];
const inputClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";
const areaClass = "w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 font-mono text-[12px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

export function StrixPage() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [scopeID, setScopeID] = useState("");
  const [name, setName] = useState("");
  const [targetsText, setTargetsText] = useState("");
  const [instruction, setInstruction] = useState("");
  const [sourceRepository, setSourceRepository] = useState("");
  const [scanMode, setScanMode] = useState<"quick" | "standard" | "deep">("deep");
  const [maxBudgetUSD, setMaxBudgetUSD] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState("");

  const status = useQuery({ queryKey: ["strix-status"], queryFn: strixApi.status, retry: false });
  const options = useQuery({ queryKey: ["strix-options"], queryFn: strixApi.options, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const jobs = useQuery({
    queryKey: ["strix-tasks"],
    queryFn: () => strixApi.tasks(50),
    retry: false,
    refetchInterval: (query) => ((query.state.data ?? []).some((job) => !FINAL.includes(job.status)) ? 10000 : false),
  });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];
  const repositories = useMemo(() => {
    const raw = asJsonObject(options.data).repositories;
    return Array.isArray(raw) ? raw.map(String) : [];
  }, [options.data]);

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["strix-status"] }),
    qc.invalidateQueries({ queryKey: ["strix-options"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
    qc.invalidateQueries({ queryKey: ["strix-tasks"] }),
  ]);

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified authorized scope to start Strix.");
      const targets = splitLines(targetsText);
      const payload: Parameters<typeof strixApi.createTask>[0] = {
        scope_id: selectedScope.id,
        name: name.trim() || undefined,
        targets: targets.length ? targets : undefined,
        instruction: instruction.trim() || undefined,
        scan_mode: scanMode,
        source_repository: sourceRepository || undefined,
      };
      const budget = optionalNumber(maxBudgetUSD);
      if (budget !== undefined) {
        if (budget < 0) throw new Error("Budget cannot be negative.");
        if (budget > 0) payload.max_budget_usd = budget;
      }
      const timeout = optionalInteger(timeoutSeconds);
      if (timeout !== undefined) {
        if (timeout < 0) throw new Error("Timeout cannot be negative.");
        payload.timeout_seconds = timeout;
      }
      return strixApi.createTask(payload);
    },
    onSuccess: async (created) => {
      await qc.invalidateQueries({ queryKey: ["strix-tasks"] });
      toast.success("Strix task queued");
      const id = String(created.job?.task_id ?? created.task?.id ?? "");
      if (id) navigate(`/ops/frameworks/strix/${encodeURIComponent(id)}`);
    },
    onError: (error) => toast.error(errorText(error, "Task failed")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-96 w-full" /></div>;
  }

  const state = status.data;
  const killed = Boolean(state?.kill_switch);
  const jobList = jobs.data ?? [];
  const loadError = status.error ?? scopes.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Offensive frameworks"
        title="Strix"
        description="Run the upstream Strix CLI in a managed sandbox and import validated findings."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={status.isFetching || jobs.isFetching}>
            <RefreshCw className={cn((status.isFetching || jobs.isFetching) && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <StatusChip tone={state?.reachable ? "success" : state?.configured ? "warning" : "neutral"}>
          {state?.reachable ? "ready" : state?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {state?.error && <span className="text-critical">{state.error}</span>}
        {killed && <span className="text-high">{state?.blocked_reason || "The exposure kill switch is enabled."}</span>}
      </div>
      {loadError ? <ErrorPanel error={loadError} /> : null}

      <Card>
        <CardContent className="space-y-4 pt-5">
          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Authorized scope</span>
              <select value={selectedScope?.id ?? ""} onChange={(event) => setScopeID(event.target.value)} className={inputClass}>
                {authorized.length === 0 && <option value="">No verified scopes</option>}
                {authorized.map((scope) => <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder="Orbitscale assessment" />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Targets (one per line)</span>
              <textarea value={targetsText} onChange={(event) => setTargetsText(event.target.value)} rows={3} className={areaClass} placeholder={selectedScope ? scopeLabel(selectedScope) : "https://example.com"} />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Goal / instruction</span>
              <textarea value={instruction} onChange={(event) => setInstruction(event.target.value)} rows={3} className={areaClass} placeholder="Map the authorized surface, validate real vulnerabilities, and record evidence." />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Source repository</span>
              <select value={sourceRepository} onChange={(event) => setSourceRepository(event.target.value)} className={inputClass}>
                <option value="">No source repository</option>
                {repositories.map((repository) => <option key={repository} value={repository}>{repository}</option>)}
              </select>
            </label>
            <div className="grid grid-cols-3 gap-3">
              <label className="block space-y-1.5">
                <span className="block text-[12px] font-medium text-muted">Scan mode</span>
                <select value={scanMode} onChange={(event) => setScanMode(event.target.value === "quick" ? "quick" : event.target.value === "standard" ? "standard" : "deep")} className={inputClass}>
                  <option value="quick">quick</option>
                  <option value="standard">standard</option>
                  <option value="deep">deep</option>
                </select>
              </label>
              <label className="block space-y-1.5">
                <span className="block text-[12px] font-medium text-muted">Budget USD</span>
                <input value={maxBudgetUSD} onChange={(event) => setMaxBudgetUSD(event.target.value)} type="number" min="0" step="0.01" className={inputClass} placeholder="No cap" />
              </label>
              <label className="block space-y-1.5">
                <span className="block text-[12px] font-medium text-muted">Timeout sec</span>
                <input value={timeoutSeconds} onChange={(event) => setTimeoutSeconds(event.target.value)} type="number" min="0" step="1" className={inputClass} placeholder="No timeout" />
              </label>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={!selectedScope || killed || !state?.configured || start.isPending}>
              {start.isPending ? <><Loader2 className="animate-spin" /> Starting…</> : <><Play /> Start Strix task</>}
            </Button>
            {authorized.length === 0 && <span className="text-[11px] text-high">Select a verified authorized scope.</span>}
            {!state?.configured && <span className="text-[11px] text-muted-2">Strix is not configured on this instance.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No Strix tasks" description="Start a task above. Validated findings appear after Strix records them." icon={<Bot />} />
      ) : (
        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Task</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Scope / targets</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Open</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobList.map((job) => (
                <TableRow key={job.id}>
                  <TableCell>
                    <Link to={`/ops/frameworks/strix/${encodeURIComponent(job.task_id)}`} className="font-medium text-foreground hover:underline">{job.name || `#${job.task_id}`}</Link>
                  </TableCell>
                  <TableCell><StatusChip tone={job.last_error ? "danger" : job.status === "completed" ? "success" : "neutral"}>{job.status}</StatusChip></TableCell>
                  <TableCell className="max-w-[340px] truncate text-muted-2">{(job.targets ?? []).join(", ") || "-"}</TableCell>
                  <TableCell className="text-muted-2">{job.created_at ? relativeTime(job.created_at) : "-"}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="sm" asChild>
                      <Link to={`/ops/frameworks/strix/${encodeURIComponent(job.task_id)}`}>Open <ArrowUpRight /></Link>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </div>
  );
}
