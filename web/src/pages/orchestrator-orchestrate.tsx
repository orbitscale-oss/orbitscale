import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft, ArrowRight, Check, Code2, Crosshair, Globe, Loader2, Play, Plus, Workflow,
} from "lucide-react";
import { BranchIcon } from "@/components/icons/branch";
import { CheckMarkButtonIcon } from "@/components/icons/check-mark-button";
import { toast } from "sonner";
import { api, artexApi, cairnApi, deepauditApi, deepsecApi, metisApi, orchestratorApi, pentagiApi, shannonApi, strixApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import {
  humanizeOrchestratorValue,
  inferRepoNameFromURL,
  normalizeRepositoryOptions,
  orchestratorFrameworkLabel,
  orchestratorRunTone,
  type RepositoryOption,
} from "@/lib/orchestrator";
import { authorizedScopes, errorText, scopeLabel } from "@/lib/framework-page";
import type { OrchestratorOrchestration, OrchestratorOrchestrationTaskState, Scope } from "@/lib/types";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip, type ChipTone } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useActiveOrg } from "@/lib/auth";
import { asJsonObject, asText } from "@/components/json-record";
import { cn } from "@/lib/utils";

const ACTIVE_KEY_PREFIX = "orbitscale.orchestration.activeId";
function activeKeyForOrg(orgID: string) {
  return orgID ? `${ACTIVE_KEY_PREFIX}:${orgID}` : ACTIVE_KEY_PREFIX;
}
const FRAMEWORK_KEYS = ["artex", "strix", "pentagi", "shannon", "cairn", "deepsec", "deepaudit", "metis"] as const;
type FrameworkKey = typeof FRAMEWORK_KEYS[number];
type RepositoryKey = "shannon" | "deepsec" | "deepaudit" | "metis";
type CodeRepoKey = "deepsec" | "deepaudit" | "metis";
type FrameworkStatus = { configured?: boolean; reachable?: boolean; kill_switch?: boolean; blocked_reason?: string };

const CODE_REPO_KEYS: readonly CodeRepoKey[] = ["deepsec", "deepaudit", "metis"];

const FRAMEWORKS: Array<{
  key: FrameworkKey; label: string; category: "web" | "code"; description: string; repository?: RepositoryKey;
  status: () => Promise<FrameworkStatus>; taskPath: (id: string) => string;
}> = [
  { key: "artex", label: "ARTEX", category: "web", description: "Autonomous multi-agent pentest with live evidence graph.", status: async () => artexApi.status(), taskPath: (id) => `/ops/artex/${encodeURIComponent(id)}` },
  { key: "strix", label: "Strix", category: "web", description: "White-box / black-box web and API exploitation agent.", status: async () => strixApi.status(), taskPath: (id) => `/ops/frameworks/strix/${encodeURIComponent(id)}` },
  { key: "pentagi", label: "PentAGI", category: "web", description: "Autonomous multi-agent penetration testing flows.", status: async () => pentagiApi.status(), taskPath: (id) => `/ops/frameworks/pentagi/${encodeURIComponent(id)}` },
  { key: "shannon", label: "Shannon", category: "web", description: "Exploit-backed web app/API pentest with source repository.", repository: "shannon", status: async () => shannonApi.status(), taskPath: (id) => `/ops/frameworks/shannon/${encodeURIComponent(id)}` },
  { key: "cairn", label: "Cairn", category: "web", description: "Fact-graph exploration toward confirmed exposure hypotheses.", status: async () => cairnApi.status(), taskPath: (id) => `/ops/frameworks/cairn/${encodeURIComponent(id)}` },
  { key: "deepsec", label: "DeepSec", category: "code", description: "Source-backed security review of an authorized repository.", repository: "deepsec", status: async () => deepsecApi.status(), taskPath: (id) => `/ops/frameworks/deepsec/${encodeURIComponent(id)}` },
  { key: "deepaudit", label: "DeepAudit", category: "code", description: "Multi-agent source audit for vulnerabilities and exploitable paths.", repository: "deepaudit", status: async () => deepauditApi.status(), taskPath: (id) => `/ops/frameworks/deepaudit/${encodeURIComponent(id)}` },
  { key: "metis", label: "Metis", category: "code", description: "Repository-level code review and security analysis.", repository: "metis", status: async () => metisApi.status(), taskPath: (id) => `/ops/frameworks/metis/${encodeURIComponent(id)}` },
];

function terminalTaskStatus(status: string) {
  return ["completed", "complete", "done", "finished", "success", "failed", "error", "cancelled", "canceled", "stopped", "timeout", "timed_out", "interrupted", "budget_exceeded", "token_budget_exceeded", "partial", "deleted"].includes(status.toLowerCase());
}

function taskStatusTone(status: string): ChipTone {
  switch (status.toLowerCase()) {
    case "completed": case "complete": case "done": case "finished": case "success": return "success";
    case "failed": case "error": case "missing": case "timeout": case "timed_out": case "interrupted": case "budget_exceeded": return "danger";
    case "cancelled": case "canceled": case "stopped": case "deleted": return "neutral";
    case "partial": return "warning";
    default: return "info";
  }
}

function orchestrationTone(status: string): ChipTone {
  if (status.toLowerCase() === "completed") return "success";
  if (status.toLowerCase() === "validating") return "info";
  if (status.toLowerCase() === "failed") return "danger";
  return "warning";
}

function extractTaskID(result: unknown): string {
  const row = asJsonObject(result);
  const job = asJsonObject(row.job);
  const task = asJsonObject(row.task);
  return asText(job.task_id ?? task.task_id ?? task.id ?? row.id).trim();
}

function apiErrorStatus(error: unknown): number | undefined {
  if (typeof error !== "object" || error === null || !("status" in error)) return undefined;
  const status = error.status;
  return typeof status === "number" ? status : undefined;
}

async function launchFramework(key: FrameworkKey, scope: Scope, prompt: string, repository: string): Promise<string> {
  const target = (scope.domain || scope.value || "").trim();
  const goal = prompt.trim() || undefined;
  let result: unknown;
  switch (key) {
    case "artex": result = await artexApi.createTask({ scope_id: scope.id, goal }); break;
    case "strix": result = await strixApi.createTask({ scope_id: scope.id, targets: target ? [target] : undefined, instruction: goal }); break;
    case "pentagi": result = await pentagiApi.createTask({ scope_id: scope.id, goal }); break;
    case "shannon": result = await shannonApi.createTask({ scope_id: scope.id, target_url: `https://${target}`, repository: repository.trim(), goal }); break;
    case "cairn": result = await cairnApi.createTask({ scope_id: scope.id, goal }); break;
    case "deepsec": result = await deepsecApi.createTask({ repository: repository.trim(), goal }); break;
    case "deepaudit": result = await deepauditApi.createTask({ scope_id: scope.id, repository: repository.trim(), goal }); break;
    case "metis": result = await metisApi.createTask({ scope_id: scope.id, repository: repository.trim(), goal }); break;
  }
  const taskID = extractTaskID(result);
  if (!taskID) throw new Error("framework returned no task id");
  return taskID;
}

type LaunchFailure = { framework: FrameworkKey; message: string };
type BulkRepoOutcome = { framework: CodeRepoKey; ok: boolean; value?: string; message?: string };

export function OrchestratorOrchestratePage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const qc = useQueryClient();
  const { activeOrgId } = useActiveOrg();
  const activeStorageKey = activeKeyForOrg(activeOrgId);
  const [scopeID, setScopeID] = useState("");
  const [selected, setSelected] = useState<FrameworkKey[]>([]);
  const [prompts, setPrompts] = useState<Record<string, string>>({});
  const [repositories, setRepositories] = useState<Record<string, string>>({});
  const [validateAfterScan, setValidateAfterScan] = useState(true);
  const [launchFailures, setLaunchFailures] = useState<LaunchFailure[]>([]);
  const [addRepoOpen, setAddRepoOpen] = useState(false);
  const [bulkRepoURL, setBulkRepoURL] = useState("");
  const [bulkRepoBranch, setBulkRepoBranch] = useState("");
  const [bulkRepoResults, setBulkRepoResults] = useState<BulkRepoOutcome[]>([]);
  const [activeState, setActiveState] = useState<{ key: string; id: string }>(() => ({
    key: activeStorageKey,
    id: searchParams.get("id")?.trim() || (typeof localStorage !== "undefined" ? localStorage.getItem(activeStorageKey) || "" : ""),
  }));
  const activeID = activeState.key === activeStorageKey
    ? activeState.id
    : (searchParams.get("id")?.trim() || (typeof localStorage !== "undefined" ? localStorage.getItem(activeStorageKey) || "" : ""));

  const selectOrchestration = (id: string) => {
    setActiveState({ key: activeStorageKey, id });
    if (typeof localStorage !== "undefined") {
      if (id) localStorage.setItem(activeStorageKey, id);
      else localStorage.removeItem(activeStorageKey);
    }
    const next = new URLSearchParams(searchParams);
    if (id) next.set("id", id);
    else next.delete("id");
    setSearchParams(next, { replace: true });
  };

  useEffect(() => {
    const fromURL = searchParams.get("id")?.trim();
    const initial = fromURL || (typeof localStorage !== "undefined" ? localStorage.getItem(activeStorageKey) || "" : "");
    setActiveState({ key: activeStorageKey, id: initial });
  }, [activeStorageKey, searchParams]);

  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const frameworkStatuses = useQueries({
    queries: FRAMEWORKS.map((framework) => ({
      queryKey: ["framework-status", framework.key],
      queryFn: framework.status,
      retry: false,
      staleTime: 15000,
    })),
  });
  const shannonOptions = useQuery({ queryKey: ["shannon-options"], queryFn: shannonApi.options, retry: false });
  const deepsecOptions = useQuery({ queryKey: ["deepsec-options"], queryFn: deepsecApi.options, retry: false });
  const deepauditOptions = useQuery({ queryKey: ["deepaudit-options"], queryFn: deepauditApi.options, retry: false });
  const metisOptions = useQuery({ queryKey: ["metis-options"], queryFn: metisApi.options, retry: false });

  const authorized = useMemo(() => authorizedScopes(scopes.data), [scopes.data]);
  useEffect(() => {
    if (authorized.length === 0) return;
    if (!scopeID || !authorized.some((scope) => scope.id === scopeID)) setScopeID(authorized[0].id);
  }, [authorized, scopeID]);
  const selectedScope = authorized.find((scope) => scope.id === scopeID);

  const scopeByID = useMemo(() => {
    const map = new Map<string, Scope>();
    for (const s of scopes.data ?? []) map.set(s.id, s);
    return map;
  }, [scopes.data]);

  const reposByKey: Record<RepositoryKey, RepositoryOption[]> = useMemo(() => {
    const shannonList = normalizeRepositoryOptions(asJsonObject(shannonOptions.data).repositories);
    return {
      shannon: shannonList.length ? shannonList : [{ value: ".", label: "." }],
      deepsec: normalizeRepositoryOptions(asJsonObject(deepsecOptions.data).repositories),
      deepaudit: normalizeRepositoryOptions(asJsonObject(deepauditOptions.data).repositories),
      metis: normalizeRepositoryOptions(asJsonObject(metisOptions.data).repositories),
    };
  }, [shannonOptions.data, deepsecOptions.data, deepauditOptions.data, metisOptions.data]);

  const repoFor = (key: FrameworkKey) => {
    const repository = FRAMEWORKS.find((item) => item.key === key)?.repository;
    if (!repository) return "";
    const list = reposByKey[repository];
    const value = (repositories[repository] || "").trim();
    return list.some((opt) => opt.value === value) ? value : (list[0]?.value ?? "");
  };

  const statusByKey = useMemo(() => {
    const out: Record<string, FrameworkStatus | undefined> = {};
    FRAMEWORKS.forEach((framework, index) => { out[framework.key] = frameworkStatuses[index]?.data; });
    return out;
  }, [frameworkStatuses]);
  const unavailableReason = (key: FrameworkKey) => {
    const state = statusByKey[key];
    if (!state) return "";
    if (state.kill_switch) return state.blocked_reason || "exposure kill switch active";
    if (state.configured === false) return "not configured";
    if (state.reachable === false) return "unreachable";
    return "";
  };
  const toggleFramework = (key: FrameworkKey) => {
    if (unavailableReason(key)) return;
    setSelected((current) => current.includes(key) ? current.filter((item) => item !== key) : [...current, key]);
  };

  const readyCodeRepoFrameworks = CODE_REPO_KEYS.filter((key) => !unavailableReason(key));

  const addRepoToAllCode = useMutation({
    mutationFn: async () => {
      const url = bulkRepoURL.trim();
      const branch = bulkRepoBranch.trim();
      if (!url) throw new Error("Repository Git URL is required.");
      const targets = readyCodeRepoFrameworks;
      if (targets.length === 0) throw new Error("No code review frameworks are currently configured and reachable.");
      const repoName = inferRepoNameFromURL(url);

      const outcomes = await Promise.all(targets.map(async (fw): Promise<BulkRepoOutcome> => {
        try {
          if (fw === "deepsec") {
            const res = await deepsecApi.addRepository({ url, branch: branch || undefined });
            return { framework: fw, ok: true, value: res.name || res.repository || repoName };
          }
          if (fw === "metis") {
            const res = await metisApi.addRepository({ url, branch: branch || undefined });
            const row = asJsonObject(res);
            return { framework: fw, ok: true, value: asText(row.name ?? row.repository).trim() || repoName };
          }
          if (!selectedScope) {
            return { framework: fw, ok: false, message: "Select a verified scope first." };
          }
          const res = await deepauditApi.addRepository({
            scope_id: selectedScope.id,
            name: repoName,
            source_type: "repository",
            repository_type: "other",
            repository_url: url,
            default_branch: branch || "main",
          });
          const row = asJsonObject(res);
          const id = asText(row.project_id ?? row.id ?? row.name).trim() || repoName;
          return { framework: fw, ok: true, value: id };
        } catch (error) {
          return { framework: fw, ok: false, message: errorText(error, "Failed to add repository") };
        }
      }));
      return { outcomes, repoName };
    },
    onSuccess: async ({ outcomes, repoName }) => {
      setBulkRepoResults(outcomes);
      const succeeded = outcomes.filter((o) => o.ok);
      const failed = outcomes.filter((o) => !o.ok);
      if (succeeded.length > 0) {
        setRepositories((current) => {
          const next = { ...current };
          for (const item of succeeded) {
            if (item.value) next[item.framework] = item.value;
          }
          return next;
        });
        await Promise.all([
          qc.invalidateQueries({ queryKey: ["deepsec-options"] }),
          qc.invalidateQueries({ queryKey: ["deepaudit-options"] }),
          qc.invalidateQueries({ queryKey: ["deepaudit-repositories"] }),
          qc.invalidateQueries({ queryKey: ["metis-options"] }),
        ]);
        const labels = succeeded.map((item) => orchestratorFrameworkLabel(item.framework)).join(", ");
        if (failed.length === 0) {
          setBulkRepoURL("");
          setBulkRepoBranch("");
          toast.success(`Added ${repoName} to ${labels}`);
        } else {
          toast.warning(`Added ${repoName} to ${labels}; ${failed.length} failed`);
        }
      } else {
        toast.error(failed.map((f) => `${orchestratorFrameworkLabel(f.framework)}: ${f.message}`).join(" · "));
      }
    },
    onError: (error) => toast.error(errorText(error, "Failed to add repository")),
  });

  const orchestrationsQuery = useQuery({
    queryKey: ["orchestrator-orchestrations"],
    queryFn: orchestratorApi.orchestrations,
    retry: false,
    refetchInterval: (query) => {
      const items = query.state.data ?? [];
      return items.some((item) => ["waiting", "validating"].includes(String(item.status ?? "").toLowerCase())) ? 4000 : false;
    },
  });
  const orchestrations = orchestrationsQuery.data ?? [];

  useEffect(() => {
    if (!activeID && orchestrations.length > 0) {
      selectOrchestration(orchestrations[0].id);
    }
  }, [activeID, orchestrations]);

  const orchestrationQuery = useQuery({
    queryKey: ["orchestrator-orchestration", activeID],
    queryFn: () => orchestratorApi.orchestration(activeID),
    enabled: Boolean(activeID),
    retry: false,
    refetchInterval: (query) => ["waiting", "validating"].includes(String(query.state.data?.status ?? "").toLowerCase()) ? 3000 : false,
  });
  useEffect(() => {
    if (!activeID || activeState.key !== activeStorageKey) return;
    if (apiErrorStatus(orchestrationQuery.error) === 404) {
      const fallback = orchestrations.find((item) => item.id !== activeID)?.id || "";
      selectOrchestration(fallback);
    }
  }, [activeID, activeState.key, activeStorageKey, orchestrationQuery.error, orchestrations]);

  const group = orchestrationQuery.data ?? orchestrations.find((item) => item.id === activeID);
  const groupScope = group?.scope_id ? scopeByID.get(group.scope_id) : undefined;
  useEffect(() => {
    if (!group) return;
    if (["completed", "failed", "validating"].includes(group.status)) {
      void qc.invalidateQueries({ queryKey: ["orchestrator-runs"] });
      void qc.invalidateQueries({ queryKey: ["orchestrator-overview"] });
    }
  }, [group?.status, qc]);

  const formError = (() => {
    if (!selectedScope) return "Select a verified authorized scope.";
    if (selected.length === 0) return "Select at least one framework to scan.";
    for (const key of selected) {
      const framework = FRAMEWORKS.find((item) => item.key === key);
      if (framework?.repository && !repoFor(key)) return `${framework.label} requires a source repository.`;
    }
    return "";
  })();

  const launch = useMutation({
    mutationFn: async () => {
      if (formError) throw new Error(formError);
      if (!selectedScope) throw new Error("Select a verified authorized scope.");
      const scope: Scope = selectedScope;
      const outcomes = await Promise.all(selected.map(async (framework) => {
        try {
          const taskID = await launchFramework(framework, scope, prompts[framework] || "", repoFor(framework));
          return { ok: true as const, framework, taskID };
        } catch (error) {
          return { ok: false as const, framework, message: errorText(error, "Framework task failed to start") };
        }
      }));
      const created = outcomes.filter((item): item is { ok: true; framework: FrameworkKey; taskID: string } => item.ok);
      const failures = outcomes.filter((item): item is { ok: false; framework: FrameworkKey; message: string } => !item.ok);
      setLaunchFailures(failures.map(({ framework, message }) => ({ framework, message })));
      if (created.length === 0) throw new Error(failures.map((item) => `${orchestratorFrameworkLabel(item.framework)}: ${item.message}`).join(" · "));
      const orchestration = await orchestratorApi.createOrchestration({
        scope_id: scope.id,
        validate_after_scan: validateAfterScan,
        tasks: created.map((item) => ({ framework: item.framework, task_id: item.taskID, title: `${orchestratorFrameworkLabel(item.framework)} · ${scopeLabel(scope)}` })),
      });
      return { orchestration, failures };
    },
    onSuccess: ({ orchestration, failures }) => {
      selectOrchestration(orchestration.id);
      qc.setQueryData(["orchestrator-orchestration", orchestration.id], orchestration);
      qc.setQueryData<OrchestratorOrchestration[]>(["orchestrator-orchestrations"], (current) => {
        const list = current ?? [];
        return [orchestration, ...list.filter((item) => item.id !== orchestration.id)];
      });
      toast.success(failures.length > 0
        ? `Started ${orchestration.tasks.length} / ${orchestration.tasks.length + failures.length} framework scan(s)`
        : `Started ${orchestration.tasks.length} framework scan(s)`);
      void qc.invalidateQueries({ queryKey: ["orchestrator-orchestrations"] });
      void qc.invalidateQueries({ queryKey: ["orchestrator-runs"] });
      void qc.invalidateQueries({ queryKey: ["orchestrator-overview"] });
    },
    onError: (error) => toast.error(errorText(error, "Orchestration failed to start")),
  });

  if (scopes.isLoading) return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[520px] w-full" /></div>;

  const taskStates: OrchestratorOrchestrationTaskState[] = group?.task_states ?? [];
  const terminalCount = taskStates.filter((task) => task.terminal || terminalTaskStatus(task.status)).length;
  const validationRunID = group?.validation_run_id || "";
  const validationStatus = group?.validation_run_status || "";

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        eyebrow="Orchestrator"
        title="Orchestrate frameworks"
        description="Select a verified scope and frameworks, launch scans together, and optionally validate results automatically."
        actions={<Button variant="outline" size="sm" asChild><Link to="/ops/orchestrator"><ArrowLeft /> Orchestrator</Link></Button>}
      />
      {scopes.error ? <ErrorPanel error={scopes.error} /> : null}

      <Card>
        <CardContent className="space-y-5 pt-5">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <label className="block min-w-[260px] flex-1 max-w-xl space-y-1.5">
              <span className="block text-[12px] font-medium text-muted">Authorized scope</span>
              <select value={scopeID} onChange={(event) => setScopeID(event.target.value)} className="h-10 w-full rounded-[8px] border border-border bg-panel px-3 text-[13px] text-foreground outline-none focus:border-border-strong">
                {authorized.length === 0 && <option value="">No verified scopes</option>}
                {authorized.map((scope) => <option key={scope.id} value={scope.id}>{scopeLabel(scope)}</option>)}
              </select>
            </label>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setAddRepoOpen((open) => !open)}
              className="h-10"
            >
              <Plus /> Add repo to all code review frameworks
            </Button>
          </div>

          {addRepoOpen && (
            <div className="space-y-3 rounded-xl border border-border-strong bg-panel-2/40 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-[12.5px] font-medium text-foreground">Add repository to all code review frameworks</div>
                  <div className="text-[11px] text-muted-2">
                    Clones and registers one Git repository across {readyCodeRepoFrameworks.length > 0
                      ? readyCodeRepoFrameworks.map((fw) => orchestratorFrameworkLabel(fw)).join(", ")
                      : "all ready code review frameworks"} in parallel.
                  </div>
                </div>
                <Button type="button" variant="ghost" size="sm" onClick={() => setAddRepoOpen(false)}>Close</Button>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-[1fr_180px_auto]">
                <input
                  value={bulkRepoURL}
                  onChange={(event) => setBulkRepoURL(event.target.value)}
                  placeholder="https://github.com/org/repo.git"
                  aria-label="Repository Git URL"
                  className="h-9 rounded-[8px] border border-border bg-background px-3 font-mono text-[11.5px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong"
                />
                <input
                  value={bulkRepoBranch}
                  onChange={(event) => setBulkRepoBranch(event.target.value)}
                  placeholder="Branch (optional)"
                  aria-label="Repository branch"
                  className="h-9 rounded-[8px] border border-border bg-background px-3 font-mono text-[11.5px] text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong"
                />
                <Button
                  type="button"
                  size="sm"
                  className="h-9"
                  disabled={!bulkRepoURL.trim() || readyCodeRepoFrameworks.length === 0 || addRepoToAllCode.isPending}
                  onClick={() => addRepoToAllCode.mutate()}
                >
                  {addRepoToAllCode.isPending ? <Loader2 className="animate-spin" /> : <Plus />}
                  {addRepoToAllCode.isPending ? "Adding…" : "Add to all"}
                </Button>
              </div>
              {bulkRepoResults.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {bulkRepoResults.map((res) => (
                    <span
                      key={res.framework}
                      className={cn(
                        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px]",
                        res.ok
                          ? "border-ok/30 bg-ok/[0.08] text-ok"
                          : "border-high/30 bg-high/[0.08] text-high",
                      )}
                    >
                      {orchestratorFrameworkLabel(res.framework)}: {res.ok ? "added" : res.message}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-[12.5px] font-medium text-foreground">Select frameworks</span>
                <span className="rounded-full border border-border bg-panel-2 px-2 py-0.5 font-mono text-[10.5px] tabular-nums text-muted">
                  {selected.length} / {FRAMEWORKS.length}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {([
                  ["all", "All ready"],
                  ["web", "Web pentest"],
                  ["code", "Code review"],
                ] as const).map(([preset, label]) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => {
                      const next = FRAMEWORKS
                        .filter((f) => !unavailableReason(f.key) && (preset === "all" || f.category === preset))
                        .map((f) => f.key);
                      setSelected(next);
                    }}
                    className="h-7 rounded-full border border-border bg-panel px-2.5 text-[11px] text-muted transition-colors hover:border-border-strong hover:text-foreground"
                  >
                    {label}
                  </button>
                ))}
                {selected.length > 0 ? (
                  <button
                    type="button"
                    onClick={() => setSelected([])}
                    className="h-7 rounded-full border border-transparent px-2 text-[11px] text-muted-2 transition-colors hover:text-foreground"
                  >
                    Clear
                  </button>
                ) : null}
              </div>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {FRAMEWORKS.map((framework) => {
                const isSelected = selected.includes(framework.key);
                const reason = unavailableReason(framework.key);
                const state = statusByKey[framework.key];
                const isReady = Boolean(state && !reason && state.configured !== false && state.reachable !== false);
                const Icon = framework.category === "code" ? Code2 : framework.repository ? Crosshair : Globe;
                return (
                  <button
                    key={framework.key}
                    type="button"
                    role="checkbox"
                    aria-checked={isSelected}
                    disabled={Boolean(reason)}
                    onClick={() => toggleFramework(framework.key)}
                    className={cn(
                      "group relative flex min-w-0 flex-col justify-between rounded-xl border p-3.5 text-left transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#008efa]/40",
                      reason
                        ? "cursor-not-allowed border-border/60 bg-panel/40 opacity-50"
                        : isSelected
                          ? "border-[#008efa]/65 bg-[#008efa]/[0.06]"
                          : "border-border bg-panel hover:border-border-strong hover:bg-panel-2/60",
                    )}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span
                            className={cn(
                              "flex size-8 shrink-0 items-center justify-center rounded-lg border transition-colors",
                              isSelected
                                ? "border-[#008efa]/40 bg-[#008efa]/15 text-[#38a8ff]"
                                : "border-border bg-panel-2 text-muted group-hover:text-foreground",
                            )}
                          >
                            <Icon className="size-4" />
                          </span>
                          <div className="min-w-0 truncate text-[13px] font-medium text-foreground">
                            {framework.label}
                          </div>
                        </div>

                        <span
                          aria-hidden="true"
                          className={cn(
                            "flex size-5 shrink-0 items-center justify-center rounded-md border transition-colors duration-150",
                            isSelected
                              ? "border-[#008efa] bg-[#008efa] text-white"
                              : "border-border-strong/70 bg-background/60 text-transparent group-hover:border-muted",
                          )}
                        >
                          <Check className="size-3.5 stroke-[2.5]" />
                        </span>
                      </div>

                      <p className="mt-2.5 line-clamp-2 text-[11px] leading-relaxed text-muted">
                        {framework.description}
                      </p>
                    </div>

                    <div className="mt-3 flex items-center justify-between gap-2 text-[10px]">
                      <span className="inline-flex min-w-0 items-center gap-1.5">
                        <span
                          className={cn(
                            "size-1.5 shrink-0 rounded-full",
                            reason ? "bg-muted-2" : isReady ? "bg-ok" : "bg-medium",
                          )}
                        />
                        <span className={cn("truncate", reason ? "text-muted-2" : isReady ? "text-muted" : "text-muted-2")}>
                          {reason || (isReady ? "Ready" : "Checking…")}
                        </span>
                      </span>
                      {framework.repository ? (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded border border-border/70 bg-background/50 px-1.5 py-0.5 font-mono text-[9.5px] text-muted-2">
                          <BranchIcon className="size-2.5" /> repo
                        </span>
                      ) : null}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {selected.map((key) => {
            const framework = FRAMEWORKS.find((item) => item.key === key);
            if (!framework) return null;
            return (
              <div key={key} className="space-y-2 rounded-[10px] border border-border bg-panel px-3.5 py-3">
                <div className="text-[12px] font-medium text-foreground">{framework.label} prompt</div>
                <textarea
                  value={prompts[key] || ""}
                  onChange={(event) => setPrompts((current) => ({ ...current, [key]: event.target.value }))}
                  rows={2}
                  placeholder={`Optional prompt for ${framework.label}. Leave blank for the framework default.`}
                  className="w-full resize-y rounded-[8px] border border-border bg-background px-3 py-2 text-[12px] leading-relaxed text-foreground outline-none placeholder:text-muted-2 focus:border-border-strong"
                />
                {framework.repository && (() => {
                  const repositoryKey = framework.repository;
                  const opts = reposByKey[repositoryKey];
                  return opts.length > 0 ? (
                    <select
                      value={repoFor(key)}
                      onChange={(event) => setRepositories((current) => ({ ...current, [repositoryKey]: event.target.value }))}
                      className="h-9 w-full max-w-xl rounded-[8px] border border-border bg-background px-2.5 font-mono text-[11px] text-foreground outline-none focus:border-border-strong"
                    >
                      {opts.map((repo) => <option key={repo.value} value={repo.value}>{repo.label}</option>)}
                    </select>
                  ) : (
                    <p className="text-[11px] text-high">
                      No mounted repositories.{" "}
                      <button type="button" onClick={() => setAddRepoOpen(true)} className="underline">Add one above</button>
                      {" "}or on the <Link to={`/ops/frameworks/${key}`} className="underline">{framework.label} page</Link>.
                    </p>
                  );
                })()}
              </div>
            );
          })}

          <button
            type="button"
            role="switch"
            aria-checked={validateAfterScan}
            onClick={() => setValidateAfterScan((prev) => !prev)}
            className={cn(
              "flex w-full max-w-xl items-center justify-between gap-4 rounded-xl border px-4 py-3 text-left transition-all duration-150",
              validateAfterScan
                ? "border-[#008efa]/50 bg-[#008efa]/[0.07]"
                : "border-border bg-panel hover:border-border-strong",
            )}
          >
            <div className="flex min-w-0 items-start gap-3">
              <span
                className={cn(
                  "mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border transition-colors",
                  validateAfterScan
                    ? "border-[#008efa]/40 bg-[#008efa]/15 text-[#38a8ff]"
                    : "border-border bg-panel-2 text-muted",
                )}
              >
                <CheckMarkButtonIcon className="size-4" />
              </span>
              <span className="min-w-0">
                <span className="block text-[12.5px] font-medium text-foreground">Run validation after scanning is done</span>
                <span className="mt-0.5 block text-[11px] text-muted-2">Automatically start live validation on this scope once every scan finishes.</span>
              </span>
            </div>
            <span
              aria-hidden="true"
              className={cn(
                "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors",
                validateAfterScan ? "border-[#008efa] bg-[#008efa]" : "border-border-strong bg-panel-2",
              )}
            >
              <span
                className={cn(
                  "inline-block size-3.5 rounded-full bg-white shadow transition-transform",
                  validateAfterScan ? "translate-x-4" : "translate-x-0.5",
                )}
              />
            </span>
          </button>

          {formError && <p className="text-[11.5px] text-high">{formError}</p>}
          {launchFailures.length > 0 && (
            <div className="rounded-[9px] border border-high/25 bg-high/[0.06] px-3.5 py-3 text-[11px] text-high">
              {launchFailures.map((failure) => <div key={failure.framework}>{orchestratorFrameworkLabel(failure.framework)}: {failure.message}</div>)}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => launch.mutate()} disabled={Boolean(formError) || launch.isPending}>
              {launch.isPending ? <Loader2 className="animate-spin" /> : <Play />} {launch.isPending ? "Starting scans…" : `Start ${selected.length || ""} scan${selected.length === 1 ? "" : "s"}`}
            </Button>
            <span className="text-[11px] text-muted-2">{validateAfterScan ? "Scans → automatic live validation" : "Scans only"}</span>
          </div>
        </CardContent>
      </Card>

      {orchestrations.length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Active &amp; recent orchestrations</CardTitle>
              <CardDescription>All launched orchestrations stay listed here. Select one to inspect its live progress.</CardDescription>
            </div>
            <StatusChip tone="neutral">{orchestrations.length} total</StatusChip>
          </CardHeader>
          <CardContent>
            <div className="overflow-hidden rounded-[10px] border border-border">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>Scope</TableHead>
                    <TableHead>Frameworks</TableHead>
                    <TableHead className="w-24">Scans</TableHead>
                    <TableHead className="w-32">Status</TableHead>
                    <TableHead className="w-28 text-right">Started</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {orchestrations.map((item) => {
                    const itemScope = item.scope_id ? scopeByID.get(item.scope_id) : undefined;
                    const states = item.task_states ?? [];
                    const done = states.filter((task) => task.terminal || terminalTaskStatus(task.status)).length;
                    const total = states.length || item.tasks.length;
                    const isSelected = item.id === activeID;
                    const isLive = item.status === "waiting" || item.status === "validating";
                    const fws = (states.length > 0 ? states : item.tasks)
                      .map((task) => orchestratorFrameworkLabel(task.framework))
                      .join(", ");
                    return (
                      <TableRow
                        key={item.id}
                        role="button"
                        tabIndex={0}
                        aria-pressed={isSelected}
                        onClick={() => selectOrchestration(item.id)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            selectOrchestration(item.id);
                          }
                        }}
                        className={cn(
                          "cursor-pointer transition-colors",
                          isSelected && "bg-panel-2/80 ring-1 ring-inset ring-border-strong",
                        )}
                      >
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-foreground">
                              {scopeLabel(itemScope ?? { id: item.scope_id ?? item.id, domain: "", value: "" })}
                            </span>
                            {isSelected && <StatusChip tone="info">Viewing</StatusChip>}
                          </div>
                        </TableCell>
                        <TableCell className="max-w-[320px] truncate text-[11.5px] text-muted">{fws || "—"}</TableCell>
                        <TableCell className="font-mono text-[11px] text-muted">{done}/{total}</TableCell>
                        <TableCell>
                          <StatusChip tone={orchestrationTone(item.status)} dot={isLive}>
                            {humanizeOrchestratorValue(item.status)}
                          </StatusChip>
                        </TableCell>
                        <TableCell className="text-right font-mono text-[11px] text-muted-2">
                          {relativeTime(item.created_at)}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}

      {activeID && !group && orchestrationQuery.isLoading && <Skeleton className="h-64 w-full" />}
      {activeID && orchestrationQuery.error && !apiErrorStatus(orchestrationQuery.error)?.toString().startsWith("404") && <ErrorPanel error={orchestrationQuery.error} />}

      {group && (
        <Card>
          <CardContent className="space-y-4 pt-5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="text-[14px] font-medium text-foreground">Orchestration progress</div>
              <StatusChip tone={orchestrationTone(group.status)} dot>{humanizeOrchestratorValue(group.status)}</StatusChip>
              <span className="text-[11px] text-muted-2">
                Started {relativeTime(group.created_at)}
                {group.scope_id ? ` · ${scopeLabel(groupScope ?? { id: group.scope_id, domain: "", value: "" })}` : ""}
              </span>
            </div>
            {group.error && <ErrorPanel error={new Error(group.error)} />}
            <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted-2">
              <span className="rounded-full border border-border bg-panel px-2.5 py-1">scans {terminalCount}/{taskStates.length}</span>
              <ArrowRight className="size-3" />
              <span className="rounded-full border border-border bg-panel px-2.5 py-1">
                validation {!group.validate_after_scan ? "off" : validationStatus || (group.status === "validating" ? "queued" : "waiting")}
              </span>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Framework</TableHead>
                  <TableHead>Task</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Open</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {taskStates.map((task) => {
                  const def = FRAMEWORKS.find((item) => item.key === task.framework);
                  const href = def ? def.taskPath(task.task_id) : "";
                  return (
                    <TableRow key={`${task.framework}-${task.task_id}`} className={href ? "cursor-pointer" : ""} onClick={() => href && navigate(href)}>
                      <TableCell className="text-[12px] font-medium">{orchestratorFrameworkLabel(task.framework)}</TableCell>
                      <TableCell className="max-w-[480px]">
                        {href ? <Link to={href} onClick={(event) => event.stopPropagation()} className="truncate font-mono text-[11px] text-foreground hover:underline">{task.title || task.task_id}</Link> : <span className="font-mono text-[11px]">{task.task_id}</span>}
                        {task.error && <div className="mt-0.5 truncate text-[10.5px] text-critical">{task.error}</div>}
                      </TableCell>
                      <TableCell><StatusChip tone={taskStatusTone(task.status)}>{humanizeOrchestratorValue(task.status)}</StatusChip></TableCell>
                      <TableCell className="text-right">
                        {href ? <Link to={href} onClick={(event) => event.stopPropagation()} className="text-[11px] font-medium text-muted hover:text-foreground">Open</Link> : "-"}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            {group.validate_after_scan && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-panel-2/30 px-4 py-3">
                <div className="text-[11px] text-muted-2">
                  {validationRunID ? "Validation run started from this orchestration." : group.status === "completed" ? "Validation was skipped or finished." : "Waiting for all scans to finish before validation."}
                </div>
                {validationRunID ? (
                  <div className="flex items-center gap-2">
                    {validationStatus && <StatusChip tone={orchestratorRunTone(validationStatus)}>{humanizeOrchestratorValue(validationStatus)}</StatusChip>}
                    <Button variant="outline" size="sm" asChild><Link to={`/ops/orchestrator/${encodeURIComponent(validationRunID)}`}>Open validation run <ArrowRight /></Link></Button>
                  </div>
                ) : <span className="text-[10.5px] text-muted-2">auto-queued when scans finish</span>}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {!group && !activeID && (
        <EmptyState title="No orchestration running" description="Select a scope and frameworks above, then start scans." icon={<Workflow />} />
      )}
    </div>
  );
}
