import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Loader2, Play, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi } from "@/lib/api";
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

const inputClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";
const areaClass = "w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 text-[13px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

export function ArtexPage() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [scopeID, setScopeID] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [description, setDescription] = useState("");

  const status = useQuery({ queryKey: ["artex-status"], queryFn: artexApi.status, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const jobs = useQuery({ queryKey: ["artex-tasks"], queryFn: () => artexApi.tasks({ limit: 50, offset: 0 }), retry: false });
  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["artex-status"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
    qc.invalidateQueries({ queryKey: ["artex-tasks"] }),
  ]);

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified authorized scope before starting ARTEX.");
      return artexApi.createTask({
        scope_id: selectedScope.id,
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        description: description.trim() || undefined,
      });
    },
    onSuccess: async (created) => {
      setName("");
      setGoal("");
      setDescription("");
      await qc.invalidateQueries({ queryKey: ["artex-tasks"] });
      toast.success("ARTEX task started");
      const id = String(created.job?.task_id ?? created.task?.id ?? "");
      if (id) navigate(`/ops/artex/${encodeURIComponent(id)}`);
    },
    onError: (error) => toast.error(errorText(error, "ARTEX task failed to start")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-80 w-full" /></div>;
  }

  const state = status.data;
  const jobList = jobs.data?.data ?? [];
  const queryError = status.error ?? scopes.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Offensive frameworks"
        title="ARTEX"
        description="Run ARTEX point-to-point on our infrastructure. Pick an authorized scope, set a goal, and follow the task."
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
              <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder={selectedScope ? `Orbitscale: ${scopeLabel(selectedScope)}` : "Optional display name"} />
            </label>
          </div>
          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Goal</span>
            <textarea value={goal} onChange={(event) => setGoal(event.target.value)} rows={4} className={areaClass}
              placeholder={selectedScope ? `Map the authorized surface of ${scopeLabel(selectedScope)}, validate real vulnerabilities, and record evidence.` : "Describe the authorized objective."} />
          </label>
          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Description</span>
            <input value={description} onChange={(event) => setDescription(event.target.value)} className={inputClass} placeholder="Optional task context or notes" />
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={!selectedScope || !state?.reachable || start.isPending}>
              {start.isPending ? <Loader2 className="animate-spin" /> : <Play />} Start ARTEX task
            </Button>
            {authorized.length === 0 && <span className="text-[11.5px] text-high">Add and verify an authorized scope first.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No ARTEX tasks" description="Start a task above. Its status and findings appear here." icon={<Crosshair />} />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Task</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Open</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {jobList.map((job) => {
                  const scope = authorized.find((item) => item.id === job.scope_id);
                  return (
                    <TableRow key={job.id}>
                      <TableCell>
                        <Link to={`/ops/artex/${encodeURIComponent(job.task_id)}`} className="font-medium text-foreground hover:underline">#{job.task_id}</Link>
                        {job.goal || job.description ? <div className="mt-0.5 max-w-[520px] truncate text-[11.5px] text-muted-2">{job.goal || job.description}</div> : null}
                      </TableCell>
                      <TableCell>
                        <StatusChip tone={job.last_error ? "danger" : job.status === "completed" ? "success" : job.status === "paused" ? "warning" : "neutral"}>{job.status}</StatusChip>
                      </TableCell>
                      <TableCell className="text-muted-2">{scope ? scopeLabel(scope) : job.scope_id || "-"}</TableCell>
                      <TableCell className="text-muted-2">{job.created_at ? relativeTime(job.created_at) : "-"}</TableCell>
                      <TableCell className="text-right">
                        <Button variant="ghost" size="sm" asChild>
                          <Link to={`/ops/artex/${encodeURIComponent(job.task_id)}`}>Open</Link>
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
