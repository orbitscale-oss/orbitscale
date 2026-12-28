import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Loader2, Play, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, pentagiApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject } from "@/components/json-record";

const inputClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";
const areaClass = "w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 text-[13px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

function isTerminalStatus(status: string) {
  return ["finished", "completed", "done", "failed", "cancelled", "canceled", "stopped", "timeout", "timed_out", "budget_exceeded"].includes(status.toLowerCase());
}

function statusLabel(status: string) {
  if (status === "created") return "preparing";
  if (status === "approving") return "approval in progress";
  return status.replaceAll("_", " ");
}

export function PentagiPage() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [scopeID, setScopeID] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [provider, setProvider] = useState("");
  const [mode, setMode] = useState<"automation" | "assistant">("automation");
  const [timeoutSeconds, setTimeoutSeconds] = useState("0");

  const status = useQuery({ queryKey: ["pentagi-status"], queryFn: pentagiApi.status, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const jobs = useQuery({
    queryKey: ["pentagi-tasks"],
    queryFn: () => pentagiApi.tasks(25, 0),
    retry: false,
    refetchInterval: (query) => ((query.state.data?.data ?? []).some((job) => !isTerminalStatus(String(job.status ?? ""))) ? 15000 : false),
  });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];
  const state = status.data;

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["pentagi-status"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
    qc.invalidateQueries({ queryKey: ["pentagi-tasks"] }),
  ]);

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified authorized scope before starting PentAGI.");
      const timeout = Number(timeoutSeconds);
      if (!Number.isFinite(timeout) || timeout < 0) throw new Error("Timeout must be 0 or a positive number of seconds.");
      return pentagiApi.createTask({
        scope_id: selectedScope.id,
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        provider: provider.trim() || state?.provider || undefined,
        mode,
        timeout_seconds: timeout,
      });
    },
    onSuccess: async ({ job }) => {
      setGoal("");
      setName("");
      await qc.invalidateQueries({ queryKey: ["pentagi-tasks"] });
      toast.success("PentAGI task started");
      navigate(`/ops/frameworks/pentagi/${encodeURIComponent(job.task_id)}`);
    },
    onError: (error) => toast.error(errorText(error, "PentAGI task failed")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-80 w-full" /></div>;
  }

  const jobList = jobs.data?.data ?? [];
  const queryError = status.error ?? scopes.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Offensive frameworks / PentAGI"
        title="PentAGI agent flows"
        description="Start a PentAGI flow on an authorized scope and follow its sessions and findings."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={jobs.isFetching}>
            <RefreshCw className={cn(jobs.isFetching && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted">
        <StatusChip tone={state?.reachable ? "success" : state?.configured ? "warning" : "neutral"}>
          {state?.reachable ? "ready" : state?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {state?.provider ? <span>Provider: <span className="font-mono text-foreground">{state.provider}</span></span> : null}
        {state?.default_model ? <span>Model: <span className="font-mono text-foreground">{state.default_model}</span></span> : null}
        {state?.error ? <span className="text-critical">{state.error}</span> : null}
      </div>

      {queryError ? <ErrorPanel error={queryError} /> : null}

      <Card>
        <CardContent className="space-y-4 pt-5">
          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Authorized scope</span>
              <select aria-label="Authorized scope" value={selectedScope?.id ?? ""} onChange={(event) => setScopeID(event.target.value)} className={inputClass}>
                {authorized.length === 0 && <option value="">No verified scopes</option>}
                {authorized.map((scope) => <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder="Optional display name" />
            </label>
          </div>
          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Goal or instruction</span>
            <textarea value={goal} onChange={(event) => setGoal(event.target.value)} rows={4} className={areaClass}
              placeholder={selectedScope ? `Assess ${scopeLabel(selectedScope)}, record confirmed assets and services, and report security-relevant findings.` : "Describe the authorized objective."} />
          </label>
          <div className="grid gap-4 md:grid-cols-4">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Provider</span>
              <input value={provider} onChange={(event) => setProvider(event.target.value)} className={inputClass} placeholder={state?.provider || "provider"} />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Mode</span>
              <select value={mode} onChange={(event) => setMode(event.target.value === "assistant" ? "assistant" : "automation")} className={inputClass}>
                <option value="automation">automation</option>
                <option value="assistant">assistant</option>
              </select>
            </label>
            <label className="block space-y-1.5 md:col-span-2">
              <span className="block text-[12px] font-medium text-muted">Timeout (seconds, 0 = unlimited)</span>
              <input type="number" min={0} value={timeoutSeconds} onChange={(event) => setTimeoutSeconds(event.target.value)} className={inputClass} />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={!selectedScope || !state?.reachable || start.isPending}>
              {start.isPending ? <Loader2 className="animate-spin" /> : <Play />} Start task
            </Button>
            {authorized.length === 0 && <span className="text-[11.5px] text-high">Add and verify an authorized scope first.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No PentAGI tasks" description="Start a task above. Its status appears here." icon={<Crosshair />} />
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
              {jobList.map((job) => {
                const jobStatus = String(job.status ?? "");
                const taskID = String(job.task_id ?? job.id ?? "");
                return (
                  <TableRow key={String(job.id ?? taskID)}>
                    <TableCell>
                      <Link to={`/ops/frameworks/pentagi/${encodeURIComponent(taskID)}`} className="font-medium text-foreground hover:underline">
                        {String(job.name || `#${taskID}`)}
                      </Link>
                      <div className="mt-0.5 max-w-[520px] truncate text-[11.5px] text-muted-2">{String(job.instruction ?? asJsonObject(job).goal ?? "")}</div>
                    </TableCell>
                    <TableCell>
                      <StatusChip tone={jobStatus === "failed" || job.last_error ? "danger" : jobStatus === "finished" ? "success" : jobStatus === "pending_approval" || jobStatus === "created" ? "warning" : "neutral"}>
                        {statusLabel(jobStatus)}
                      </StatusChip>
                      {job.last_error ? <div className="mt-1 max-w-[260px] truncate text-[11px] text-critical" title={String(job.last_error)}>{String(job.last_error)}</div> : null}
                    </TableCell>
                    <TableCell className="text-muted-2">{job.created_at ? relativeTime(String(job.created_at)) : "-"}</TableCell>
                    <TableCell className="text-right">
                      <Button variant="ghost" size="sm" asChild>
                        <Link to={`/ops/frameworks/pentagi/${encodeURIComponent(taskID)}`}>Open</Link>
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
