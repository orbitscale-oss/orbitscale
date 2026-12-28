import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Bot, Loader2, Play, Plus, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api, deepauditApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip, statusLabel, statusTone } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows } from "@/components/json-record";

const inputClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

export function DeepauditPage() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [scopeID, setScopeID] = useState("");
  const [repositoryID, setRepositoryID] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [engineMode, setEngineMode] = useState("standard");
  const [auditProfile, setAuditProfile] = useState("deep");
  const [verificationLevel, setVerificationLevel] = useState("sandbox");
  const [branchName, setBranchName] = useState("");
  const [repoURL, setRepoURL] = useState("");
  const [repoBranch, setRepoBranch] = useState("");

  const status = useQuery({ queryKey: ["deepaudit-status"], queryFn: deepauditApi.status, retry: false });
  const options = useQuery({ queryKey: ["deepaudit-options"], queryFn: deepauditApi.options, retry: false });
  const repositoriesQuery = useQuery({ queryKey: ["deepaudit-repositories"], queryFn: () => deepauditApi.repositories(), retry: false });
  const localRepositoriesQuery = useQuery({ queryKey: ["deepaudit-local-repositories"], queryFn: deepauditApi.localRepositories, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const tasks = useQuery({ queryKey: ["deepaudit-tasks"], queryFn: () => deepauditApi.tasks({ limit: 50 }), retry: false });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];
  const repositories = useMemo(() => {
    const map = new Map<string, { id: string; label: string; local: boolean }>();
    const addRow = (item: unknown) => {
      if (item && typeof item === "object") {
        const row = asJsonObject(item);
        const local = Boolean(row.local) || String(row.source_type ?? "") === "local";
        const id = String(row.project_id || row.id || (local ? `local:${String(row.name ?? "")}` : row.name) || "");
        if (!id) return;
        if (!map.has(id)) map.set(id, { id, label: String(row.name ?? id), local });
        return;
      }
      const id = String(item ?? "");
      if (id && !map.has(id)) map.set(id, { id, label: id, local: id.startsWith("local:") });
    };
    const optionsData = asJsonObject(options.data);
    const listed = asJsonRows(repositoriesQuery.data);
    const optionRows: unknown[] = Array.isArray(optionsData.repositories) ? optionsData.repositories : [];
    (listed.length > 0 ? listed : optionRows).forEach(addRow);
    asJsonRows(localRepositoriesQuery.data).forEach(addRow);
    asJsonRows(optionsData.local_repositories).forEach((row) => {
      const name = String(row.name ?? "");
      const id = String(row.id ?? (name ? `local:${name}` : ""));
      if (id && !map.has(id)) map.set(id, { id, label: name || id, local: true });
    });
    return Array.from(map.values());
  }, [repositoriesQuery.data, localRepositoriesQuery.data, options.data]);
  const selectedRepository = repositories.find((repo) => repo.id === repositoryID) ?? repositories[0];

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["deepaudit-status"] }),
    qc.invalidateQueries({ queryKey: ["deepaudit-options"] }),
    qc.invalidateQueries({ queryKey: ["deepaudit-repositories"] }),
    qc.invalidateQueries({ queryKey: ["deepaudit-local-repositories"] }),
    qc.invalidateQueries({ queryKey: ["deepaudit-tasks"] }),
    qc.invalidateQueries({ queryKey: ["scopes"] }),
  ]);

  const addRepository = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified scope before adding a repository.");
      if (!repoURL.trim()) throw new Error("Repository URL is required.");
      return deepauditApi.addRepository({
        scope_id: selectedScope.id,
        name: repoURL.trim().split("/").pop()?.replace(/\.git$/, "") || "repository",
        source_type: "repository",
        repository_type: "other",
        repository_url: repoURL.trim(),
        default_branch: repoBranch.trim() || "main",
      });
    },
    onSuccess: async (result) => {
      setRepoURL("");
      setRepoBranch("");
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["deepaudit-options"] }),
        qc.invalidateQueries({ queryKey: ["deepaudit-repositories"] }),
        qc.invalidateQueries({ queryKey: ["deepaudit-local-repositories"] }),
      ]);
      const row = asJsonObject(result);
      const id = String(row.project_id ?? row.id ?? "");
      if (id) setRepositoryID(id);
      toast.success("Repository added");
    },
    onError: (error) => toast.error(errorText(error, "Repository could not be added")),
  });

  const start = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified authorized scope before starting DeepAudit.");
      if (!selectedRepository) throw new Error("Select or add a repository before starting DeepAudit.");
      return deepauditApi.createTask({
        scope_id: selectedScope.id,
        repository: selectedRepository.id,
        name: name.trim() || undefined,
        description: description.trim() || undefined,
        engine_mode: engineMode,
        audit_profile: auditProfile,
        verification_level: verificationLevel,
        branch_name: branchName.trim() || undefined,
      });
    },
    onSuccess: async (created) => {
      await qc.invalidateQueries({ queryKey: ["deepaudit-tasks"] });
      toast.success("DeepAudit task queued");
      const data = asJsonObject(created);
      const task = asJsonObject(data.task);
      const job = asJsonObject(data.job);
      const id = String(data.task_id ?? task.id ?? job.task_id ?? "");
      if (id) navigate(`/ops/frameworks/deepaudit/${encodeURIComponent(id)}`);
    },
    onError: (error) => toast.error(errorText(error, "DeepAudit task could not be created")),
  });

  if (status.isLoading || scopes.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-96 w-full" /></div>;
  }

  const state = status.data;
  const jobList = tasks.data ?? [];
  const loadError = status.error ?? scopes.error ?? tasks.error ?? repositoriesQuery.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Code review frameworks"
        title="DeepAudit"
        description="Run DeepAudit code review against a tenant-owned repository and follow the task."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={status.isFetching || tasks.isFetching}>
            <RefreshCw className={cn((status.isFetching || tasks.isFetching) && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted">
        <StatusChip tone={state?.reachable ? "success" : state?.configured ? "warning" : "neutral"}>
          {state?.reachable ? "ready" : state?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {state?.model ? <span>Model: <span className="font-mono text-foreground">{String(state.model)}</span></span> : null}
        {state?.error ? <span className="text-critical">{String(state.error)}</span> : null}
      </div>

      {loadError ? <ErrorPanel error={loadError} /> : null}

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
              <span className="block text-[12px] font-medium text-muted">Repository</span>
              <select aria-label="Repository" value={selectedRepository?.id ?? ""} onChange={(event) => setRepositoryID(event.target.value)} className={inputClass}>
                {repositories.length === 0 && <option value="">No repositories</option>}
                {repositories.map((repo) => <option key={repo.id} value={repo.id}>{repo.label}{repo.local ? " (local)" : ""}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <input value={name} onChange={(event) => setName(event.target.value)} className={inputClass} placeholder="DeepAudit: repository" />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Description</span>
              <input value={description} onChange={(event) => setDescription(event.target.value)} className={inputClass} placeholder="Optional audit objective" />
            </label>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Engine mode</span>
              <select value={engineMode} onChange={(event) => setEngineMode(event.target.value)} className={inputClass}>
                <option value="standard">standard</option>
                <option value="deep_joern">deep_joern</option>
                <option value="deep_codeql">deep_codeql</option>
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Audit profile</span>
              <select value={auditProfile} onChange={(event) => setAuditProfile(event.target.value)} className={inputClass}>
                <option value="quick">quick</option>
                <option value="standard">standard</option>
                <option value="deep">deep</option>
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Verification</span>
              <select value={verificationLevel} onChange={(event) => setVerificationLevel(event.target.value)} className={inputClass}>
                <option value="sandbox">sandbox</option>
                <option value="analysis_only">analysis_only</option>
                <option value="generate_poc">generate_poc</option>
                <option value="static">static</option>
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Branch</span>
              <input value={branchName} onChange={(event) => setBranchName(event.target.value)} className={inputClass} placeholder="main" />
            </label>
          </div>
          <div className="grid gap-3 rounded-[8px] border border-border bg-panel-2/30 p-3 md:grid-cols-[1fr_180px_auto]">
            <input value={repoURL} onChange={(event) => setRepoURL(event.target.value)} className={inputClass} placeholder="https://github.com/org/repo.git" aria-label="Repository URL" />
            <input value={repoBranch} onChange={(event) => setRepoBranch(event.target.value)} className={inputClass} placeholder="Branch (optional)" aria-label="Repository branch" />
            <Button variant="outline" onClick={() => addRepository.mutate()} disabled={!selectedScope || !repoURL.trim() || addRepository.isPending}>
              {addRepository.isPending ? <Loader2 className="animate-spin" /> : <Plus />} Add repo
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={start.isPending || !selectedScope || !selectedRepository}>
              {start.isPending ? <Loader2 className="animate-spin" /> : <Play />} Start DeepAudit task
            </Button>
            {authorized.length === 0 && <span className="text-[11.5px] text-high">Add and verify an authorized scope first.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No DeepAudit tasks" description="Launch an audit above to see task status and findings." icon={<Bot />} />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Task</TableHead>
                  <TableHead>Repository</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Findings</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Open</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {jobList.map((job) => {
                  const taskID = String(job.task_id ?? job.id ?? "");
                  const counts = asJsonObject(job.finding_counts);
                  const summary = asJsonObject(job.summary);
                  const total = counts.total ?? summary.findings_count ?? 0;
                  const jobStatus = String(job.status ?? "unknown");
                  return (
                    <TableRow key={taskID}>
                      <TableCell>
                        <Link to={`/ops/frameworks/deepaudit/${encodeURIComponent(taskID)}`} className="font-medium text-foreground hover:underline">{String(job.name || taskID)}</Link>
                        <div className="font-mono text-[10.5px] text-muted-2">{taskID}</div>
                      </TableCell>
                      <TableCell className="text-[11.5px]">{String(job.repository || job.project_id || "-")}</TableCell>
                      <TableCell><StatusChip tone={statusTone(jobStatus)} dot>{statusLabel(jobStatus)}</StatusChip></TableCell>
                      <TableCell className="font-mono text-[11.5px]">{String(total)}</TableCell>
                      <TableCell className="text-[11px] text-muted">{job.created_at ? relativeTime(String(job.created_at)) : "-"}</TableCell>
                      <TableCell className="text-right">
                        <Button variant="outline" size="sm" asChild>
                          <Link to={`/ops/frameworks/deepaudit/${encodeURIComponent(taskID)}`}>Open <ArrowUpRight /></Link>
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
