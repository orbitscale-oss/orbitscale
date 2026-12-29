import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Code2, Loader2, Play, Plus, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { deepsecApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { errorText } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { EmptyState } from "@/components/empty-state";
import { ErrorPanel } from "@/components/error-panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent } from "@/components/ui/card";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asStringList } from "@/components/json-record";

const ACTIVE = ["queued", "running"];
const selectClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 font-mono text-[12px] text-foreground outline-none focus:border-border-strong";

export function DeepsecPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [repository, setRepository] = useState("");
  const [goal, setGoal] = useState("");
  const [name, setName] = useState("");
  const [command, setCommand] = useState("init");
  const [agent, setAgent] = useState("pi");
  const [model, setModel] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState("0");
  const [addOpen, setAddOpen] = useState(false);
  const [repoURL, setRepoURL] = useState("");
  const [repoBranch, setRepoBranch] = useState("");

  const status = useQuery({ queryKey: ["deepsec-status"], queryFn: deepsecApi.status, retry: false });
  const options = useQuery({ queryKey: ["deepsec-options"], queryFn: deepsecApi.options, retry: false });
  const jobs = useQuery({
    queryKey: ["deepsec-tasks"],
    queryFn: () => deepsecApi.tasks(200),
    retry: false,
    refetchInterval: (query) => ((query.state.data ?? []).some((job) => ACTIVE.includes(job.status)) ? 8000 : false),
  });

  const optionsData = asJsonObject(options.data);
  const repositories: string[] = Array.isArray(optionsData.repositories) ? asStringList(optionsData.repositories) : [];
  const selectedRepository = repositories.includes(repository) ? repository : (repositories[0] ?? "");
  const commands: string[] = Array.isArray(optionsData.commands) ? asStringList(optionsData.commands) : ["init", "scan", "process", "report", "status", "export"];
  const agents: string[] = Array.isArray(optionsData.agents) ? asStringList(optionsData.agents) : ["pi", "claude", "codex"];
  const effectiveModel = model || String(optionsData.model ?? "gpt-4o-mini");
  const formError = !selectedRepository ? "DeepSec requires a mounted source repository." : "";

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["deepsec-status"] }),
    qc.invalidateQueries({ queryKey: ["deepsec-options"] }),
    qc.invalidateQueries({ queryKey: ["deepsec-tasks"] }),
  ]);

  const addRepository = useMutation({
    mutationFn: () => deepsecApi.addRepository({ url: repoURL.trim(), branch: repoBranch.trim() || undefined }),
    onSuccess: async (result) => {
      toast.success(`Repository ${result.name} added`);
      setRepository(result.name);
      setRepoURL("");
      setRepoBranch("");
      setAddOpen(false);
      await qc.invalidateQueries({ queryKey: ["deepsec-options"] });
    },
    onError: (error) => toast.error(errorText(error, "Repository could not be added")),
  });

  const start = useMutation({
    mutationFn: () => {
      if (formError) throw new Error(formError);
      const parsedTimeout = Number(timeoutSeconds) || 0;
      if (!Number.isFinite(parsedTimeout) || parsedTimeout < 0) throw new Error("Timeout must be 0 or a positive number of seconds.");
      const body: Parameters<typeof deepsecApi.createTask>[0] = {
        repository: selectedRepository,
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        command,
        timeout_seconds: parsedTimeout,
        model: effectiveModel || undefined,
        agent: agent || undefined,
      };
      return deepsecApi.createTask(body);
    },
    onSuccess: async (result) => {
      await qc.invalidateQueries({ queryKey: ["deepsec-tasks"] });
      toast.success("DeepSec task started");
      navigate(`/ops/frameworks/deepsec/${encodeURIComponent(result.job.task_id)}`);
    },
    onError: (error) => toast.error(errorText(error, "DeepSec task failed")),
  });

  const jobList = jobs.data ?? [];
  const loadError = status.error ?? options.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Code scanning"
        title="DeepSec"
        description="Run Vercel DeepSec AI code review against a mounted source repository."
        actions={
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={status.isFetching || jobs.isFetching}>
            <RefreshCw className={cn((status.isFetching || jobs.isFetching) && "animate-spin")} /> Refresh
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <StatusChip tone={status.data?.reachable ? "success" : status.data?.configured ? "warning" : "neutral"}>
          {status.data?.reachable ? "ready" : status.data?.configured ? "unreachable" : "unconfigured"}
        </StatusChip>
        {status.data?.error && <span className="text-critical">{status.data.error}</span>}
      </div>
      {loadError ? <ErrorPanel error={loadError} /> : null}

      <Card>
        <CardContent className="space-y-4 pt-5">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="block text-[12px] font-medium text-muted">Repository <span className="text-critical">required</span></span>
              <Button variant="outline" size="sm" onClick={() => setAddOpen((value) => !value)}><Plus /> Add repository</Button>
            </div>
            <select aria-label="Repository" value={selectedRepository} onChange={(event) => setRepository(event.target.value)} className={selectClass}>
              {repositories.length === 0 && <option value="">No source repositories yet</option>}
              {repositories.map((repo) => <option key={repo} value={repo}>{repo}</option>)}
            </select>
            {addOpen && (
              <div className="grid gap-3 rounded-[8px] border border-border bg-panel p-3 sm:grid-cols-[1fr_200px_auto]">
                <Input value={repoURL} onChange={(event) => setRepoURL(event.target.value)} placeholder="https://github.com/owner/repo" className="h-9 font-mono text-[11.5px]" />
                <Input value={repoBranch} onChange={(event) => setRepoBranch(event.target.value)} placeholder="Branch (optional)" className="h-9 font-mono text-[11.5px]" />
                <Button size="sm" onClick={() => addRepository.mutate()} disabled={!repoURL.trim() || addRepository.isPending}>
                  {addRepository.isPending ? <Loader2 className="animate-spin" /> : <Plus />} Clone
                </Button>
              </div>
            )}
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Command</span>
              <select value={command} onChange={(event) => setCommand(event.target.value)} className={selectClass}>
                {commands.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Agent</span>
              <select value={agent} onChange={(event) => setAgent(event.target.value)} className={selectClass}>
                {agents.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Timeout seconds (0 = unlimited)</span>
              <Input type="number" min={0} value={timeoutSeconds} onChange={(event) => setTimeoutSeconds(event.target.value)} className="h-10 font-mono text-[12px]" />
            </label>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <Input value={name} onChange={(event) => setName(event.target.value)} placeholder="DeepSec: owner/repo" className="h-10 text-[12px]" />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Model</span>
              <Input value={effectiveModel} onChange={(event) => setModel(event.target.value)} placeholder="gpt-4o-mini" className="h-10 font-mono text-[12px]" />
            </label>
          </div>

          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Review focus / goal</span>
            <textarea value={goal} onChange={(event) => setGoal(event.target.value)} rows={4} placeholder="Focus on authentication, authorization, tenant boundaries, or a specific attack surface."
              className="w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2.5 text-[13px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong" />
          </label>

          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={Boolean(formError) || !status.data?.configured || start.isPending}>
              {start.isPending ? <><Loader2 className="animate-spin" /> Starting…</> : <><Play /> Start DeepSec task</>}
            </Button>
            {formError && <span className="text-[11px] text-high">{formError}</span>}
            {!status.data?.configured && <span className="text-[11px] text-muted-2">DeepSec is not configured on this instance.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No DeepSec tasks" description="Start a task above. Findings and reports appear in the task workspace." icon={<Code2 />} />
      ) : (
        <Card>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Task</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Command</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Open</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobList.map((job) => (
                <TableRow key={job.id}>
                  <TableCell>
                    <Link to={`/ops/frameworks/deepsec/${encodeURIComponent(job.task_id)}`} className="font-medium text-foreground hover:underline">{job.name || job.task_id}</Link>
                    <div className="mt-0.5 max-w-[520px] truncate font-mono text-[10.5px] text-muted-2">{job.repository}</div>
                  </TableCell>
                  <TableCell>
                    <StatusChip tone={job.last_error ? "danger" : job.status === "completed" ? "success" : ACTIVE.includes(job.status) ? "warning" : "neutral"}>{job.status}</StatusChip>
                  </TableCell>
                  <TableCell className="font-mono text-[10.5px] text-muted-2">{String(job.result_summary?.command ?? "-")}</TableCell>
                  <TableCell className="text-muted-2">{job.created_at ? relativeTime(job.created_at) : "-"}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="sm" asChild>
                      <Link to={`/ops/frameworks/deepsec/${encodeURIComponent(job.task_id)}`}>Open <ArrowUpRight /></Link>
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
