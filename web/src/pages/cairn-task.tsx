import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Pause, Play } from "lucide-react";
import { toast } from "sonner";
import { api, artexApi, cairnApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { buildTaskMetrics } from "@/lib/task-metrics";
import { useLiveStream } from "@/lib/stream";
import { PageHeader } from "@/components/page-header";
import { TraceDownloadButton } from "@/components/trace-download-button";
import { TaskMetricGrid } from "@/components/task-metrics";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { asJsonObject, asJsonRows, type JsonRecord } from "@/components/json-record";

function severityTone(severity: string): "danger" | "warning" | "info" | "neutral" {
  switch (severity.toLowerCase()) {
    case "critical": return "danger";
    case "high":
    case "medium": return "warning";
    case "low": return "info";
    default: return "neutral";
  }
}

function tone(status: string): "success" | "danger" | "warning" | "neutral" {
  switch (status.toLowerCase()) {
    case "completed": return "success";
    case "failed": return "danger";
    case "stopped": return "warning";
    default: return "neutral";
  }
}

function fallbackEvents(project: JsonRecord, job: JsonRecord): JsonRecord[] {
  const events: JsonRecord[] = [{
    id: `project-created-${String(job.task_id ?? "")}`, at: project.created_at ?? job.created_at,
    kind: "project_created", status: project.status ?? job.status, message: project.title ?? job.name,
  }];
  for (const fact of asJsonRows(project.facts)) {
    if (fact.id === "origin" || fact.id === "goal") {
      events.push({
        id: `${String(fact.id ?? "")}-${String(job.task_id ?? "")}`, at: project.created_at ?? job.created_at,
        kind: fact.id === "origin" ? "origin_recorded" : "goal_recorded",
        fact_id: fact.id, message: fact.description,
      });
    }
  }
  for (const hint of asJsonRows(project.hints)) {
    events.push({ id: `hint-${String(hint.id ?? "")}`, at: hint.created_at, kind: "hint_added", hint_id: hint.id, message: hint.content });
  }
  for (const intent of asJsonRows(project.intents)) {
    events.push({
      id: `intent-declared-${String(intent.id ?? "")}`, at: intent.created_at, kind: "intent_declared",
      status: intent.state, intent_id: intent.id, message: intent.description,
    });
    if (intent.concluded_at) {
      events.push({
        id: `intent-concluded-${String(intent.id ?? "")}`, at: intent.concluded_at,
        kind: intent.to === "goal" ? "project_completed" : "intent_concluded",
        status: "concluded", intent_id: intent.id, fact_id: intent.to ?? "", message: intent.description,
      });
    }
  }
  return events.sort((a, b) => String(a.at ?? "").localeCompare(String(b.at ?? "")));
}

function toEvent(row: JsonRecord, index: number): ConsoleEvent {
  const kind = String(row.kind ?? "event");
  const refs = [
    row.intent_id ? `intent: ${row.intent_id}` : "",
    row.fact_id ? `fact: ${row.fact_id}` : "",
    row.hint_id ? `hint: ${row.hint_id}` : "",
    row.status ? `status: ${row.status}` : "",
  ].filter(Boolean);
  const eventKind = kind === "project_completed" || kind === "intent_concluded" ? "result"
    : kind === "intent_declared" ? "tool_use"
      : kind === "hint_added" ? "user"
        : "text";
  return {
    key: String(row.id ?? `cairn-${index}`),
    ts: String(row.at ?? row.created_at ?? ""),
    kind: eventKind,
    label: kind.replaceAll("_", " "),
    tool: row.intent_id ? String(row.intent_id) : row.fact_id ? String(row.fact_id) : undefined,
    text: [String(row.message ?? kind), ...refs].filter(Boolean).join("\n"),
    isError: ["failed", "error"].includes(String(row.status ?? "").toLowerCase()),
  };
}

export function CairnTaskPage() {
  const { taskId = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedKey, setSelectedKey] = useState("all");
  const [liveConnected, setLiveConnected] = useState(false);

  const detail = useQuery({
    queryKey: ["cairn-task", taskId],
    queryFn: () => cairnApi.detail(taskId),
    enabled: Boolean(taskId),
    staleTime: 15_000,
    retry: false,
    refetchInterval: (result) => (!liveConnected && asJsonObject(asJsonObject(result.state.data).job).status === "active" ? 10000 : false),
  });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });

  const cachedData = asJsonObject(detail.data);
  const cachedStatus = String(asJsonObject(cachedData.job).status ?? "");
  const cachedTerminal = Boolean(cachedStatus) && ["completed", "failed", "stopped", "cancelled", "canceled", "deleted"].includes(cachedStatus.toLowerCase());
  const egressQuery = useQuery({
    queryKey: ["framework-egress"],
    queryFn: () => artexApi.egress(),
    staleTime: 60_000,
    retry: false,
    refetchInterval: cachedTerminal ? false : 60_000,
  });
  const liveEnabled = Boolean(taskId) && cachedStatus === "active";
  const live = useLiveStream(
    taskId ? `/v1/frameworks/cairn/tasks/${encodeURIComponent(taskId)}/stream` : null,
    (value) => {
      const snapshot = asJsonObject(value);
      if (Object.keys(snapshot).length > 0) qc.setQueryData(["cairn-task", taskId], snapshot);
    },
    liveEnabled,
  );
  useEffect(() => { setLiveConnected(live); }, [live]);

  const control = useMutation({
    mutationFn: (action: "stop" | "resume") => cairnApi.control(taskId, action),
    onSuccess: async (_data, action) => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["cairn-task", taskId] }),
        qc.invalidateQueries({ queryKey: ["cairn-tasks"] }),
      ]);
      toast.success(action === "stop" ? "Project stopped" : "Project resumed");
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : "Control failed"),
  });
  const hint = useMutation({
    mutationFn: (content: string) => cairnApi.hint(taskId, content),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["cairn-task", taskId] });
    },
  });

  const data = asJsonObject(detail.data);
  const job = asJsonObject(data.job);
  const project = asJsonObject(data.project);
  const status = String(job.status ?? "unknown");
  const active = status === "active";
  const stopped = status === "stopped";
  const terminal = ["completed", "failed", "stopped", "cancelled", "canceled", "deleted"].includes(status.toLowerCase());
  const scopeID = String(job.scope_id ?? "");
  const scopeLabel = (scopes.data ?? []).find((scope) => scope.id === scopeID)?.domain || scopeID || "-";
  const findings = useMemo(() => asJsonRows(data.findings), [data.findings]);
  const intents = useMemo(() => asJsonRows(project.intents), [project.intents]);
  const rawEvents = useMemo(() => asJsonRows(data.events), [data.events]);
  const eventsSource = rawEvents.length ? rawEvents : fallbackEvents(project, job);
  const usage = asJsonObject(data.usage);
  const model = String(data.model ?? usage.model ?? "");
  const metrics = buildTaskMetrics({
    egressIP: egressQuery.data?.ip,
    egressInterface: egressQuery.data?.interface,
    egressID: egressQuery.data?.id,
    model,
    tokens: {
      input: Number(usage.input_tokens ?? 0) || 0,
      output: Number(usage.output_tokens ?? 0) || 0,
      cacheRead: Number(usage.cache_read_tokens ?? 0) || 0,
      cacheWrite: Number(usage.cache_write_tokens ?? 0) || 0,
    },
  });

  const sessions = useMemo<ConsoleSession[]>(() => {
    const root: ConsoleSession = {
      key: "all",
      role: "all",
      title: "Project",
      subtitle: project.title ? String(project.title) : "Fact graph",
      status,
      live: active,
    };
    const workers: ConsoleSession[] = intents.map((intent, index) => {
      const id = String(intent.id ?? index);
      const state = String(intent.state ?? "unclaimed");
      return {
        key: `intent:${id}`,
        role: "worker",
        title: `Intent ${id}`,
        objective: String(intent.description ?? ""),
        status: state,
        live: active && state === "working",
      };
    });
    return [root, ...workers];
  }, [active, intents, project.title, status]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === selectedKey)) setSelectedKey("all");
  }, [selectedKey, sessions]);

  const activeSession = sessions.find((session) => session.key === selectedKey) ?? sessions[0];
  const activeKey = activeSession?.key ?? "all";

  const events = useMemo<ConsoleEvent[]>(() => {
    if (activeKey === "all") return eventsSource.map(toEvent);
    const id = activeKey.slice(7);
    return eventsSource
      .map((row, index) => ({ row, index }))
      .filter(({ row }) => String(row.intent_id ?? "") === id)
      .map(({ row, index }) => toEvent(row, index));
  }, [activeKey, eventsSource]);

  if (detail.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-24 w-full" /><Skeleton className="h-[560px] w-full" /></div>;
  }
  if (detail.error) {
    return <div className="space-y-5"><ErrorPanel error={detail.error} /></div>;
  }
  if (!data.job) {
    return <div className="space-y-5"><ErrorPanel error={new Error("Task unavailable")} /></div>;
  }

  const canHint = activeSession?.role !== "worker" && !terminal;

  return (
    <div className="space-y-4 fade-in">
      <PageHeader
        title={String(job.name || `#${taskId}`)}
        badge={<StatusChip tone={tone(status)}>{status}</StatusChip>}
        description={`Task #${taskId} · Scope: ${scopeLabel}${job.created_at ? ` · ${relativeTime(String(job.created_at))}` : ""}`}
        actions={
          <>
            <TraceDownloadButton framework="cairn" taskId={taskId} />
            {active && (
              <Button variant="outline" size="sm" onClick={() => control.mutate("stop")} disabled={control.isPending}>
                {control.isPending ? <Loader2 className="animate-spin" /> : <Pause />} Stop
              </Button>
            )}
            {stopped && (
              <Button variant="outline" size="sm" onClick={() => control.mutate("resume")} disabled={control.isPending}>
                {control.isPending ? <Loader2 className="animate-spin" /> : <Play />} Resume
              </Button>
            )}
          </>
        }
      />

      <TaskMetricGrid items={metrics} />

      {Boolean(data.detail_error || job.last_error) && (
        <ErrorPanel error={new Error(String(data.detail_error || job.last_error || "Task error"))} />
      )}

      <FrameworkSessions
        sessions={sessions}
        activeKey={activeKey}
        onSelect={setSelectedKey}
        events={events}
        taskStatus={status}
        taskPaused={false}
        streaming={live && !terminal}
        onRefresh={() => void detail.refetch()}
        refreshing={detail.isFetching}
        composer={canHint ? {
          placeholder: "Add project hint…",
          ariaLabel: "Add Cairn project hint",
          disabled: hint.isPending,
          hint: "Hints sit outside the fact graph and are visible to the next dispatched worker.",
          onSend: async (message) => { await hint.mutateAsync(message); },
        } : undefined}
        footerNote={terminal ? "This project is finished." : "Cairn intent sessions are read-only. Add hints from the project session."}
      />

      {findings.length === 0 ? (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings</CardTitle></CardHeader>
          <CardContent>
            <EmptyState
              title={terminal ? "No findings recorded" : "No findings yet"}
              description={terminal ? "This project finished without confirmed findings." : "Confirmed facts from Cairn appear here as the graph grows."}
            />
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader><CardTitle className="text-[13px]">Findings</CardTitle></CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Finding</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.map((finding, index) => {
                  const findingKey = String(finding.external_id ?? finding.id ?? index);
                  const severity = String(finding.severity ?? "info");
                  const title = String(finding.title ?? finding.name ?? "Cairn fact");
                  const href = `/ops/frameworks/cairn/${encodeURIComponent(taskId)}/findings/${encodeURIComponent(findingKey)}`;
                  return (
                    <TableRow
                      key={findingKey}
                      role="link"
                      tabIndex={0}
                      aria-label={`Open ${title}`}
                      className="cursor-pointer focus-visible:bg-panel-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#008efa]/40"
                      onClick={() => navigate(href)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          navigate(href);
                        }
                      }}
                    >
                      <TableCell><StatusChip tone={severityTone(severity)}>{severity}</StatusChip></TableCell>
                      <TableCell className="max-w-[620px] truncate text-foreground">{title}</TableCell>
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
