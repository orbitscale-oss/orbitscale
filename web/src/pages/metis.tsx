import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Code2, Loader2, Play, Plus, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { metisApi } from "@/lib/api";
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
const TARGET_COMMANDS = new Set(["review_dir", "review_file", "review_patch", "update", "triage"]);
const selectClass = "h-10 w-full rounded-[8px] border border-border bg-panel px-3 font-mono text-[12px] text-foreground outline-none focus:border-border-strong";

export function MetisPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [repository, setRepository] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [command, setCommand] = useState("review_code");
  const [target, setTarget] = useState("");
  const [question, setQuestion] = useState("");
  const [model, setModel] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState("0");
  const [addOpen, setAddOpen] = useState(false);
  const [repoURL, setRepoURL] = useState("");
  const [repoBranch, setRepoBranch] = useState("");
  const [repoName, setRepoName] = useState("");

  const status = useQuery({ queryKey: ["metis-status"], queryFn: metisApi.status, retry: false });
  const options = useQuery({ queryKey: ["metis-options"], queryFn: metisApi.options, retry: false });
  const jobs = useQuery({
    queryKey: ["metis-tasks"],
    queryFn: () => metisApi.tasks({ limit: 100 }),
    retry: false,
    refetchInterval: (query) => ((query.state.data ?? []).some((job) => ACTIVE.includes(job.status)) ? 8000 : false),
  });

  const optionsData = asJsonObject(options.data);
  const repositories = useMemo(() => {
    const list = asStringList(optionsData.repositories);
    return repository && !list.includes(repository) ? [...list, repository] : list;
  }, [options.data, repository]);
  const selectedRepository = repositories.includes(repository) ? repository : (repositories[0] ?? "");
  const commandOption = optionsData.commands;
  const commands = Array.isArray(commandOption)
    ? asStringList(commandOption)
    : ["review_code", "review_dir", "review_file", "review_patch", "index", "ask", "triage"];
  const effectiveModel = model || String(optionsData.model ?? "gpt-4o-mini");
  const formError = !selectedRepository
    ? "Select or add a source repository."
    : command === "ask" && !question.trim()
      ? "Ask requires a question."
      : TARGET_COMMANDS.has(command) && !target.trim()
        ? `${command} requires a path target.`
        : "";

  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["metis-status"] }),
    qc.invalidateQueries({ queryKey: ["metis-options"] }),
    qc.invalidateQueries({ queryKey: ["metis-tasks"] }),
  ]);

  const addRepository = useMutation({
    mutationFn: () => metisApi.addRepository({
      url: repoURL.trim(),
      branch: repoBranch.trim() || undefined,
      name: repoName.trim() || undefined,
      path: !repoURL.trim() ? (repoName.trim() || undefined) : undefined,
    }),
    onSuccess: async (result) => {
      const name = String(result.name ?? result.repository ?? "");
      toast.success(`Repository ${name} ready`);
      if (name) setRepository(name);
      setRepoURL("");
      setRepoBranch("");
      setRepoName("");
      setAddOpen(false);
      await qc.invalidateQueries({ queryKey: ["metis-options"] });
    },
    onError: (error) => toast.error(errorText(error, "Repository could not be added")),
  });

  const start = useMutation({
    mutationFn: () => {
      if (formError) throw new Error(formError);
      const body: Parameters<typeof metisApi.createTask>[0] = {
        repository: selectedRepository,
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        command,
        timeout_seconds: Number(timeoutSeconds) || 0,
        model: effectiveModel || undefined,
        target: TARGET_COMMANDS.has(command) ? target.trim() || undefined : undefined,
        question: command === "ask" ? question.trim() || undefined : undefined,
      };
      return metisApi.createTask(body);
    },
    onSuccess: async (result) => {
      await qc.invalidateQueries({ queryKey: ["metis-tasks"] });
      toast.success("Metis task started");
      const created = asJsonObject(result);
      const job = asJsonObject(created.job);
      const task = asJsonObject(created.task);
      const taskID = String(job.task_id ?? task.task_id ?? task.id ?? "");
      navigate(`/ops/frameworks/metis/${encodeURIComponent(taskID)}`);
    },
    onError: (error) => toast.error(errorText(error, "Metis task failed to start")),
  });

  const jobList = jobs.data ?? [];
  const loadError = status.error ?? options.error ?? jobs.error;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Code review"
        title="Metis"
        description="Run Metis AI security code review in an isolated per-task workspace."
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
              <div className="grid gap-3 rounded-[8px] border border-border bg-panel p-3 md:grid-cols-[1fr_160px_160px_auto]">
                <Input value={repoURL} onChange={(event) => setRepoURL(event.target.value)} placeholder="https://github.com/owner/repo" className="h-9 font-mono text-[11.5px]" />
                <Input value={repoBranch} onChange={(event) => setRepoBranch(event.target.value)} placeholder="Branch (optional)" className="h-9 font-mono text-[11.5px]" />
                <Input value={repoName} onChange={(event) => setRepoName(event.target.value)} placeholder="Name / mounted path" className="h-9 font-mono text-[11.5px]" />
                <Button size="sm" onClick={() => addRepository.mutate()} disabled={(!repoURL.trim() && !repoName.trim()) || addRepository.isPending}>
                  {addRepository.isPending ? <Loader2 className="animate-spin" /> : <Plus />} Add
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
              <span className="block text-[12px] font-medium text-muted">Timeout seconds (0 = unlimited)</span>
              <Input type="number" min={0} value={timeoutSeconds} onChange={(event) => setTimeoutSeconds(event.target.value)} className="h-10 font-mono text-[12px]" />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Task name</span>
              <Input value={name} onChange={(event) => setName(event.target.value)} placeholder="Metis: owner/repo" className="h-10 text-[12px]" />
            </label>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Path / target</span>
              <Input value={target} onChange={(event) => setTarget(event.target.value)} placeholder="src/ or src/main.py" className="h-10 font-mono text-[12px]" />
            </label>
            <label className="block space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">{command === "ask" ? "Question" : "Review focus"}</span>
              <Input value={command === "ask" ? question : goal} onChange={(event) => command === "ask" ? setQuestion(event.target.value) : setGoal(event.target.value)} className="h-10 text-[12px]" placeholder={command === "ask" ? "How is authentication enforced?" : "Optional review focus"} />
            </label>
          </div>

          <label className="block space-y-1.5">
            <span className="block text-[12px] font-medium text-muted">Model</span>
            <Input value={effectiveModel} onChange={(event) => setModel(event.target.value)} placeholder="gpt-4o-mini" className="h-10 font-mono text-[12px]" />
          </label>

          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => start.mutate()} disabled={Boolean(formError) || !status.data?.configured || start.isPending}>
              {start.isPending ? <><Loader2 className="animate-spin" /> Starting…</> : <><Play /> Start Metis task</>}
            </Button>
            {formError && <span className="text-[11px] text-critical">{formError}</span>}
            {!status.data?.configured && <span className="text-[11px] text-muted-2">Metis is not configured on this instance.</span>}
          </div>
        </CardContent>
      </Card>

      {jobList.length === 0 ? (
        <EmptyState title="No Metis tasks" description="Start a code-review task above. Findings and reports stay in the task workspace." icon={<Code2 />} />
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
                    <Link to={`/ops/frameworks/metis/${encodeURIComponent(String(job.task_id ?? job.id))}`} className="font-medium text-foreground hover:underline">{String(job.name || job.task_id)}</Link>
                    <div className="mt-0.5 max-w-[520px] truncate font-mono text-[10.5px] text-muted-2">{String(job.repository ?? "")}</div>
                  </TableCell>
                  <TableCell>
                    <StatusChip tone={job.last_error ? "danger" : job.status === "completed" ? "success" : ACTIVE.includes(job.status) ? "warning" : "neutral"}>{job.status}</StatusChip>
                  </TableCell>
                  <TableCell className="font-mono text-[10.5px] text-muted-2">{String(job.command ?? "-")}</TableCell>
                  <TableCell className="text-muted-2">{job.created_at ? relativeTime(String(job.created_at)) : "-"}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="sm" asChild>
                      <Link to={`/ops/frameworks/metis/${encodeURIComponent(String(job.task_id ?? job.id))}`}>Open <ArrowUpRight /></Link>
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
