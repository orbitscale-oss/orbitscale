import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowUpRight, Check, Loader2, Play, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { orbverifyApi, type OrbverifyCreateRequest } from "@/lib/orbverify-api";
import { relativeTime } from "@/lib/format";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip, statusLabel, statusTone } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { taskIsTerminal } from "@/lib/task-chat";
import { asJsonObject, asJsonRows, asStringList } from "@/components/json-record";
import { cn } from "@/lib/utils";

const FRAMEWORK_LABELS: Record<string, string> = {
  artex: "ARTEX", strix: "Strix", pentagi: "PentAGI", shannon: "Shannon", cairn: "Cairn",
  deepsec: "DeepSec", deepaudit: "DeepAudit", metis: "Metis",
};
const inputClass = "h-9 w-full rounded-[8px] border border-border bg-panel px-3 text-[12.5px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong";

function ToggleRow({
  label, description, checked, onToggle,
}: {
  label: string; description: string; checked: boolean; onToggle: () => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={onToggle}
      className={cn(
        "flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5 text-left transition-colors",
        checked ? "border-[#008efa]/50 bg-[#008efa]/[0.07]" : "border-border bg-panel hover:border-border-strong",
      )}
    >
      <span className="min-w-0">
        <span className="block text-[12px] font-medium text-foreground">{label}</span>
        <span className="mt-0.5 block text-[10.5px] text-muted-2">{description}</span>
      </span>
      <span
        aria-hidden="true"
        className={cn(
          "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors",
          checked ? "border-[#008efa] bg-[#008efa]" : "border-border-strong bg-panel-2",
        )}
      >
        <span className={cn("inline-block size-3.5 rounded-full bg-white shadow transition-transform", checked ? "translate-x-4" : "translate-x-0.5")} />
      </span>
    </button>
  );
}

export function OrbverifyPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [scopeID, setScopeID] = useState("");
  const [name, setName] = useState("");
  const [goal, setGoal] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [minSeverity, setMinSeverity] = useState("");
  const [concurrency, setConcurrency] = useState("4");
  const [maxCost, setMaxCost] = useState("");
  const [activeChecks, setActiveChecks] = useState(true);
  const [writeBack, setWriteBack] = useState(true);
  const [includeExposures, setIncludeExposures] = useState(false);

  const status = useQuery({ queryKey: ["orbverify-status"], queryFn: orbverifyApi.status, retry: false });
  const options = useQuery({ queryKey: ["orbverify-options"], queryFn: orbverifyApi.options, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const tasks = useQuery({
    queryKey: ["orbverify-tasks"],
    queryFn: () => orbverifyApi.tasks({ limit: 100 }),
    retry: false,
    refetchInterval: (query) => {
      const rows = asJsonRows(query.state.data);
      return rows.some((row) => !taskIsTerminal(String(row.status ?? ""))) ? 8000 : false;
    },
  });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID) ?? authorized[0];
  const frameworks = useMemo(() => {
    const raw = asJsonObject(options.data).frameworks;
    const list = Array.isArray(raw) ? asStringList(raw) : Object.keys(FRAMEWORK_LABELS);
    return list.filter((f) => f !== "orbverify");
  }, [options.data]);

  const toggleFramework = (key: string) =>
    setSelected((current) => (current.includes(key) ? current.filter((item) => item !== key) : [...current, key]));

  const create = useMutation({
    mutationFn: () => {
      if (!selectedScope) throw new Error("Select a verified scope before starting verification.");
      const concVal = Number.parseInt(concurrency, 10);
      const costVal = Number.parseFloat(maxCost);
      const body: OrbverifyCreateRequest = {
        scope_id: selectedScope.id,
        name: name.trim() || undefined,
        goal: goal.trim() || undefined,
        frameworks: selected.length ? selected : undefined,
        min_severity: minSeverity || undefined,
        concurrency: Number.isFinite(concVal) && concVal > 0 ? concVal : undefined,
        max_cost_usd: Number.isFinite(costVal) && costVal > 0 ? costVal : undefined,
        active_checks: activeChecks,
        write_back: writeBack,
        include_exposures: includeExposures,
      };
      return orbverifyApi.createTask(body);
    },
    onSuccess: async (result) => {
      await qc.invalidateQueries({ queryKey: ["orbverify-tasks"] });
      const created = asJsonObject(result);
      const job = asJsonObject(created.job);
      const task = asJsonObject(created.task);
      const taskID = String(job.task_id ?? task.task_id ?? task.id ?? "");
      toast.success("Verification task started");
      if (taskID) navigate(`/ops/frameworks/orbverify/${encodeURIComponent(taskID)}`);
    },
    onError: (error) => toast.error(errorText(error, "Orbitscale Verify task failed to start")),
  });

  const removeTask = useMutation({
    mutationFn: (taskID: string) => orbverifyApi.deleteTask(taskID),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["orbverify-tasks"] });
      toast.success("Verification task deleted");
    },
    onError: (error) => toast.error(errorText(error, "Delete failed")),
  });

  if (status.error) return <div className="space-y-5"><ErrorPanel error={status.error} /></div>;

  const taskList = asJsonRows(tasks.data);

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Built-in verification engine"
        title="Orbitscale Verify"
        description="Hydrate stored trace transcripts, inspect source snapshots, run read-only active replay checks, enforce citation evidence gates, and write verified verdicts back to Findings."
        actions={
          <StatusChip tone={status.isLoading ? "neutral" : status.data?.reachable ? "success" : status.data?.configured ? "warning" : "neutral"}>
            {status.isLoading ? "checking" : status.data?.reachable ? "ready" : status.data?.configured ? "unreachable" : "unconfigured"}
          </StatusChip>
        }
      />
      {status.data?.error ? <ErrorPanel error={new Error(String(status.data.error))} /> : null}

      <Card>
        <CardContent className="space-y-4 pt-5">
          <div className="grid gap-3 md:grid-cols-2">
            <label className="block space-y-1">
              <span className="block text-[11.5px] font-medium text-muted">Authorized scope</span>
              <select value={selectedScope?.id ?? ""} onChange={(event) => setScopeID(event.target.value)} className={inputClass}>
                {authorized.length === 0 && <option value="">No verified scopes</option>}
                {authorized.map((scope) => <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>)}
              </select>
            </label>
            <label className="block space-y-1">
              <span className="block text-[11.5px] font-medium text-muted">Task name</span>
              <Input value={name} onChange={(event) => setName(event.target.value)} placeholder="Orbitscale Verify: scope audit" />
            </label>
          </div>

          <label className="block space-y-1">
            <span className="block text-[11.5px] font-medium text-muted">Verification goal</span>
            <textarea
              value={goal}
              onChange={(event) => setGoal(event.target.value)}
              rows={2}
              placeholder="Independently verify reachability, exploitability, blockers, and targeted remediation."
              className="w-full resize-y rounded-[8px] border border-border bg-panel px-3 py-2 text-[12.5px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong"
            />
          </label>

          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11.5px]">
              <span className="font-medium text-muted">Source framework traces {selected.length === 0 ? "(all frameworks)" : `(${selected.length} selected)`}</span>
              {selected.length > 0 ? (
                <button type="button" onClick={() => setSelected([])} className="text-[11px] text-muted-2 hover:text-foreground">Reset to all</button>
              ) : null}
            </div>
            <div className="flex flex-wrap gap-2">
              {frameworks.map((key) => {
                const active = selected.includes(key);
                return (
                  <button
                    key={key}
                    type="button"
                    role="checkbox"
                    aria-checked={active}
                    onClick={() => toggleFramework(key)}
                    className={cn(
                      "inline-flex h-8 items-center gap-2 rounded-lg border px-3 text-[12px] transition-all",
                      active
                        ? "border-[#008efa]/65 bg-[#008efa]/[0.1] text-foreground"
                        : "border-border bg-panel text-muted hover:border-border-strong hover:text-foreground",
                    )}
                  >
                    <span className={cn(
                      "flex size-4 items-center justify-center rounded border transition-colors",
                      active ? "border-[#008efa] bg-[#008efa] text-white" : "border-border-strong bg-background/60 text-transparent",
                    )}>
                      <Check className="size-3 stroke-[2.5]" />
                    </span>
                    {FRAMEWORK_LABELS[key] ?? key}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block space-y-1">
              <span className="block text-[11.5px] font-medium text-muted">Minimum severity</span>
              <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className={inputClass}>
                <option value="">All severities</option>
                <option value="critical">Critical only</option>
                <option value="high">High &amp; Critical</option>
                <option value="medium">Medium &amp; above</option>
                <option value="low">Low &amp; above</option>
              </select>
            </label>
            <label className="block space-y-1">
              <span className="block text-[11.5px] font-medium text-muted">Worker concurrency</span>
              <Input type="number" min={1} max={16} value={concurrency} onChange={(e) => setConcurrency(e.target.value)} placeholder="4" />
            </label>
            <label className="block space-y-1">
              <span className="block text-[11.5px] font-medium text-muted">Budget cap (USD, optional)</span>
              <Input type="number" min={0} step="0.5" value={maxCost} onChange={(e) => setMaxCost(e.target.value)} placeholder="No cap" />
            </label>
          </div>

          <div className="grid gap-2.5 md:grid-cols-3">
            <ToggleRow
              label="Read-only active checks"
              description="Run bounded safehttp replay checks on web/network findings."
              checked={activeChecks}
              onToggle={() => setActiveChecks((v) => !v)}
            />
            <ToggleRow
              label="Write verdicts to Findings"
              description="Sync confirmed & false-positive states to canonical Findings."
              checked={writeBack}
              onToggle={() => setWriteBack((v) => !v)}
            />
            <ToggleRow
              label="Include checkup exposures"
              description="Also verify canonical checkup/campaign exposure findings."
              checked={includeExposures}
              onToggle={() => setIncludeExposures((v) => !v)}
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => create.mutate()} disabled={create.isPending || !selectedScope}>
              {create.isPending ? <Loader2 className="animate-spin" /> : <Play />} Start verification
            </Button>
            {authorized.length === 0 && <span className="text-[11px] text-high">Verify an authorized scope first.</span>}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-0">
          {tasks.isLoading ? (
            <div className="p-5"><Skeleton className="h-36 w-full" /></div>
          ) : tasks.error ? (
            <div className="p-5"><ErrorPanel error={tasks.error} /></div>
          ) : taskList.length === 0 ? (
            <div className="p-5"><EmptyState title="No verification tasks" description="Start one above after framework scans have produced findings." icon={<ShieldCheck />} /></div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Task</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Verdicts</TableHead>
                  <TableHead>Sources</TableHead>
                  <TableHead>Cost</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead className="text-right">Open</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {taskList.map((job) => {
                  const taskID = String(job.task_id ?? "");
                  const jobStatus = String(job.status ?? "queued");
                  const fwList = asStringList(job.frameworks);
                  const sources = fwList.length ? fwList.map((f) => FRAMEWORK_LABELS[f] ?? f).join(", ") : "all";
                  const summary = asJsonObject(job.summary);
                  const verdicts = asJsonObject(summary.verdicts);
                  const usage = asJsonObject(summary.usage);
                  const cost = Number(usage.cost_usd ?? 0);
                  const confirmed = Number(verdicts.confirmed ?? 0);
                  const likely = Number(verdicts.likely ?? 0);
                  const fp = Number(verdicts.false_positive ?? 0);
                  const inc = Number(verdicts.inconclusive ?? 0);
                  return (
                    <TableRow key={taskID}>
                      <TableCell>
                        <Link to={`/ops/frameworks/orbverify/${encodeURIComponent(taskID)}`} className="font-medium text-foreground hover:underline">
                          {String(job.name || taskID)}
                        </Link>
                        <div className="mt-0.5 font-mono text-[10px] text-muted-2">{taskID}</div>
                      </TableCell>
                      <TableCell><StatusChip tone={statusTone(jobStatus)}>{statusLabel(jobStatus)}</StatusChip></TableCell>
                      <TableCell>
                        {(confirmed + likely + fp + inc) > 0 ? (
                          <div className="flex flex-wrap gap-1 font-mono text-[10px]">
                            {confirmed > 0 ? <span className="rounded bg-ok/15 px-1.5 py-0.5 text-ok">{confirmed} conf</span> : null}
                            {likely > 0 ? <span className="rounded bg-[#008efa]/15 px-1.5 py-0.5 text-[#38a8ff]">{likely} likely</span> : null}
                            {fp > 0 ? <span className="rounded bg-critical/15 px-1.5 py-0.5 text-critical">{fp} FP</span> : null}
                            {inc > 0 ? <span className="rounded bg-panel-2 px-1.5 py-0.5 text-muted">{inc} inc</span> : null}
                          </div>
                        ) : <span className="text-[11px] text-muted-2">-</span>}
                      </TableCell>
                      <TableCell className="max-w-[220px] truncate text-[11.5px] text-muted">{sources}</TableCell>
                      <TableCell className="font-mono text-[11px] text-muted-2 tabular-nums">
                        {cost > 0 ? `$${cost.toFixed(3)}` : "-"}
                      </TableCell>
                      <TableCell className="text-[11px] text-muted-2">{job.created_at ? relativeTime(String(job.created_at)) : "-"}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1">
                          <Button variant="ghost" size="sm" asChild>
                            <Link to={`/ops/frameworks/orbverify/${encodeURIComponent(taskID)}`}>Open <ArrowUpRight /></Link>
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => { if (window.confirm("Delete this verification task?")) removeTask.mutate(taskID); }}
                            disabled={removeTask.isPending}
                          >
                            Delete
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
