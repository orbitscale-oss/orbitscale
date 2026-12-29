import { useEffect, useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { strixApi } from "@/lib/api";
import { FrameworkSessions, type ConsoleEvent, type ConsoleSession } from "@/components/framework-sessions";
import { asJsonObject, type JsonRecord } from "@/components/json-record";

function textOf(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try { return JSON.stringify(value, null, 2); } catch { return String(value); }
}

function normalizeEvent(event: JsonRecord, index: number): ConsoleEvent {
  const message = asJsonObject(event.message);
  const type = String(message.type ?? event.type ?? "event");
  const agentId = String(event.agent_id ?? message.agent_id ?? "");
  const base = {
    key: `${String(event.created_at ?? event.timestamp ?? "")}-${agentId}-${index}`,
    ts: String(event.created_at ?? event.timestamp ?? ""),
    agentName: agentId ? agentId.slice(0, 8) : undefined,
  };
  if (type === "function_call") {
    return { ...base, kind: "tool_use", label: "Tool call", tool: String(message.name ?? "tool"), text: textOf(message.arguments ?? message.input ?? "") };
  }
  if (type === "function_call_output") {
    const output = textOf(message.output ?? message.content ?? "");
    return { ...base, kind: "tool_result", label: "Tool result", text: output, isError: /Process exited with code\s+[1-9]/i.test(output) };
  }
  if (type === "reasoning") return { ...base, kind: "thinking", label: "Thinking", text: textOf(message.content ?? message.summary ?? "") };
  if (type === "message") {
    const role = String(message.role ?? "assistant").toLowerCase();
    return { ...base, kind: role === "user" ? "user" : "text", label: role === "user" ? "Agent message" : "Message", text: textOf(message.content ?? message.text ?? "") };
  }
  return { ...base, kind: "text", label: type.replaceAll("_", " "), text: textOf(message.content ?? message.text ?? message) };
}

export function StrixSessions({
  taskId, taskStatus, taskPaused, events, agents, streaming, onRefresh, refreshing,
}: {
  taskId: string;
  taskStatus: string;
  taskPaused: boolean;
  events: JsonRecord[];
  agents: JsonRecord[];
  streaming: boolean;
  onRefresh?: () => void;
  refreshing?: boolean;
}) {
  const qc = useQueryClient();
  const [activeKey, setActiveKey] = useState("");
  const terminal = ["completed", "failed", "cancelled", "stopped", "interrupted", "timed_out", "token_budget_exceeded"].includes(taskStatus.toLowerCase());
  const running = taskStatus.toLowerCase() === "running" && !taskPaused;

  const sessions = useMemo<ConsoleSession[]>(() => {
    if (agents.length === 0) {
      return [{ key: "all", role: "all", title: "Run transcript", subtitle: "All agents", status: taskStatus, live: running }];
    }
    return agents.map((agent, index) => {
      const id = String(agent.id ?? `agent-${index}`);
      const status = String(agent.status ?? "unknown");
      return {
        key: id,
        role: String(agent.parent_id ?? "") ? "worker" : "root",
        title: String(agent.name ?? (agent.parent_id ? `Worker ${id.slice(0, 8)}` : "Root agent")),
        objective: textOf(asJsonObject(agent.metadata).task ?? agent.task ?? ""),
        status,
        live: ["running", "in_progress"].includes(status.toLowerCase()) && running,
      };
    });
  }, [agents, running, taskStatus]);

  useEffect(() => {
    if (!sessions.some((session) => session.key === activeKey)) setActiveKey(sessions[0]?.key ?? "all");
  }, [activeKey, sessions]);

  const active = sessions.find((session) => session.key === activeKey) ?? sessions[0];
  const activeKeyFinal = active?.key ?? "all";
  const showAll = active?.role === "all" || activeKeyFinal === "all";

  const consoleEvents = useMemo<ConsoleEvent[]>(() => {
    const agentId = active?.role === "all" ? "" : activeKeyFinal;
    return events
      .filter((event) => showAll || String(event.agent_id ?? asJsonObject(event.message).agent_id ?? "") === agentId)
      .map(normalizeEvent);
  }, [active?.role, activeKeyFinal, events, showAll]);

  const steer = useMutation({
    mutationFn: ({ agentId, message }: { agentId: string; message: string }) => strixApi.steer(taskId, agentId, message),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["strix-task-detail", taskId] });
    },
    onError: () => undefined,
  });

  const canMessage = Boolean(active?.key && active.role !== "all") && !terminal && !taskPaused;

  return (
    <FrameworkSessions
      sessions={sessions}
      activeKey={activeKeyFinal}
      onSelect={setActiveKey}
      events={consoleEvents}
      taskStatus={taskStatus}
      taskPaused={taskPaused}
      streaming={streaming}
      onRefresh={onRefresh}
      refreshing={refreshing}
      composer={canMessage ? {
        placeholder: `Message ${active?.title ?? "agent"}…`,
        ariaLabel: `Message ${active?.title ?? "agent"}`,
        disabled: steer.isPending,
        onSend: async (message) => {
          if (!active) return;
          await steer.mutateAsync({ agentId: active.key, message });
        },
      } : undefined}
      footerNote={terminal ? "This task is finished." : taskPaused ? "Resume the task to message agents." : active?.role === "all" ? "Agent sessions appear here as Strix starts them." : "Session is read-only."}
    />
  );
}
