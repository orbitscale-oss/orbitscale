import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Loader2, Play, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, shannonApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { EmptyState } from "@/components/empty-state";
import { ErrorPanel } from "@/components/error-panel";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows, asStringList, asText } from "@/components/json-record";

const inputClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";
const areaClass = "w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 text-[13px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

export function ShannonPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [scopeID, setScopeID] = useState("");
  const [targetURL, setTargetURL] = useState("");
  const [repository, setRepository] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [exploit, setExploit] = useState(true);
  const [model, setModel] = useState("");

  const status = useQuery({ queryKey: ["shannon-status"], queryFn: shannonApi.status, retry: false });
  const options = useQuery({ queryKey: ["shannon-options"], queryFn: shannonApi.options, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const jobs = useQuery({
    queryKey: ["shannon-tasks"],
    queryFn: () => shannonApi.tasks(50),
    retry: false,
    refetchInterval: (query) => ((query.state.data ?? []).some((job) => ["running", "queued"].includes(String(job.status ?? ""))) ? 8000 : false),
  });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];
  const optionsData = asJsonObject(options.data);
  const repositoryOptions = asStringList(optionsData.repositories);
  const repositories = repositoryOptions.length > 0 ? repositoryOptions : ["."];
  const models = asJsonRows(optionsData.models).flatMap((item) => {
    const id = asText(item.id);
    if (!id) return [];
    const label = asText(item.label);
    return [label ? { id, label } : { id }];
  });
  const effectiveTarget = targetURL.trim() || (selectedScope ? `https://${selectedScope.domain}` : "");
  const effectiveModel = model || asText(optionsData.default_model);

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["shannon-status"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
    qc.invalidateQueries({ queryKey: ["shannon-options"] }),
    qc.invalidateQueries({ queryKey: ["shannon-tasks"] }),
  ]);

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified authorized scope before starting Shannon.");
      if (!repository.trim()) throw new Error("Shannon requires a source repository.");
      return shannonApi.createTask({
        scope_id: selectedScope.id,
        target_url: effectiveTarget,
        repository: repository.trim(),
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        exploit,
        ...(effectiveModel ? { model: effectiveModel } : {}),
      });
    },
    onSuccess: async (result) => {
      await qc.invalidateQueries({ queryKey: ["shannon-tasks"] });
      toast.success("Shannon task started");
      navigate(`/ops/frameworks/shannon/${encodeURIComponent(String(result.job.task_id ?? ""))}`);
    },
    onError: (error) => toast.error(errorText(error, "Shannon task failed")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-96 w-full" /></div>;
  }

  const provider = status.data;
  const jobList = jobs.data ?? [];
  const loadError = status.error ?? options.error ?? scopes.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Offensive frameworks"
        title="Shannon"
        description="Run Shannon white-box pentest against an authorized target and source repository."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={status.isFetching || jobs.isFetching}>
            <RefreshCw className={cn((status.isFetching || jobs.isFetching) && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <StatusChip tone={provider?.reachable ? "success" : provider?.configured ? "warning" : "neutral"}>
          {provider?.reachable ? "ready" : provider?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {provider?.error ? <span className="text-critical">{provider.error}</span> : null}
        {optionsData.default_model ? <span className="text-muted">Approved model: <span className="font-mono text-foreground">{asText(optionsData.default_model)}</span></span> : null}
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
              <span className="block text-[12px] font-medium text-muted">Target URL</span>
              <input value={targetURL} onChange={(event) => setTargetURL(event.target.value)} className={inputClass} placeholder={selectedScope ? `https://${selectedScope.domain}` : "https://target.example"} />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Repository (required)</span>
              <select value={repository} onChange={(event) => setRepository(event.target.value)} className={`${inputClass} font-mono text-[12px]`}>
                <option value="">Select a source repository…</option>
                {repositories.map((repo) => <option key={repo} value={repo}>{repo}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder="Optional display name" />
            </label>
          </div>
          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Goal / instruction</span>
            <textarea value={goal} onChange={(event) => setGoal(event.target.value)} rows={3} className={areaClass} placeholder="Map the application and API, test supported exploit classes, and prove each reported vulnerability." />
          </label>
          <div className="grid gap-4 md:grid-cols-3">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Mode</span>
              <select value={exploit ? "exploit" : "analysis"} onChange={(event) => setExploit(event.target.value === "exploit")} className={inputClass}>
                <option value="exploit">exploit (full pentest)</option>
                <option value="analysis">analysis only</option>
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Model</span>
              <select value={effectiveModel} onChange={(event) => setModel(event.target.value)} className={inputClass}>
                {models.length === 0 && <option value={effectiveModel}>{effectiveModel || "approved model"}</option>}
                {models.map((item) => <option key={item.id} value={item.id}>{item.label || item.id}</option>)}
              </select>
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={!selectedScope || !repository.trim() || !provider?.configured || start.isPending}>
              {start.isPending ? <><Loader2 className="animate-spin" /> Starting…</> : <><Play /> Start Shannon task</>}
            </Button>
            {!provider?.configured && <span className="text-[11px] text-muted-2">Shannon is not configured on this instance.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No Shannon tasks" description="Start a task above. Findings appear after Shannon validates an exploit." icon={<Bot />} />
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
              {jobList.slice(0, 25).map((job) => (
                <TableRow key={String(job.id ?? job.task_id)}>
                  <TableCell>
                    <Link to={`/ops/frameworks/shannon/${encodeURIComponent(String(job.task_id ?? ""))}`} className="font-medium text-foreground hover:underline">
                      {String(job.name || job.task_id)}
                    </Link>
                  </TableCell>
                  <TableCell>
                    <StatusChip tone={job.last_error ? "danger" : job.status === "completed" ? "success" : job.status === "running" ? "neutral" : "warning"}>{String(job.status ?? "")}</StatusChip>
                  </TableCell>
                  <TableCell className="text-muted-2">{job.created_at ? relativeTime(String(job.created_at)) : "-"}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="sm" asChild>
                      <Link to={`/ops/frameworks/shannon/${encodeURIComponent(String(job.task_id ?? ""))}`}>Open</Link>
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
