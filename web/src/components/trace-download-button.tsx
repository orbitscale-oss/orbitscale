import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { agentTraceApi } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { asJsonObject, type JsonRecord } from "@/components/json-record";

type TraceMeta = {
  id: string;
  framework?: string;
  task_id?: string;
  task_status?: string;
  revision?: number;
  collected_at?: string;
  event_count?: number;
  size_bytes?: number;
};

const TRACE_TERMINAL_STATUSES = new Set([
  "completed", "done", "finished", "failed", "cancelled", "canceled",
  "stopped", "timeout", "timed_out", "budget_exceeded",
]);

function stringField(row: JsonRecord, key: string): string | undefined {
  const value = row[key];
  return typeof value === "string" ? value : undefined;
}

function numberField(row: JsonRecord, key: string): number | undefined {
  const value = row[key];
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function parseTraceMeta(value: unknown): TraceMeta | null {
  const row = asJsonObject(value);
  const rawID = row.id;
  const id = typeof rawID === "string" ? rawID : typeof rawID === "number" ? String(rawID) : "";
  if (!id) return null;
  const meta: TraceMeta = { id };
  const framework = stringField(row, "framework");
  const taskID = stringField(row, "task_id");
  const taskStatus = stringField(row, "task_status");
  const revision = numberField(row, "revision");
  const collectedAt = stringField(row, "collected_at");
  const eventCount = numberField(row, "event_count");
  const sizeBytes = numberField(row, "size_bytes");
  if (framework !== undefined) meta.framework = framework;
  if (taskID !== undefined) meta.task_id = taskID;
  if (taskStatus !== undefined) meta.task_status = taskStatus;
  if (revision !== undefined) meta.revision = revision;
  if (collectedAt !== undefined) meta.collected_at = collectedAt;
  if (eventCount !== undefined) meta.event_count = eventCount;
  if (sizeBytes !== undefined) meta.size_bytes = sizeBytes;
  return meta;
}

export function TraceDownloadButton({
  framework, taskId, compact = false,
}: {
  framework: string;
  taskId: string;
  compact?: boolean;
}) {
  const [downloading, setDownloading] = useState(false);
  const trace = useQuery({
    queryKey: ["agent-trace-task", framework, taskId],
    queryFn: async () => {
      const result = await agentTraceApi.list({ framework, task_id: taskId, limit: 1 });
      return parseTraceMeta(result.data[0]);
    },
    enabled: Boolean(framework && taskId),
    retry: false,
    refetchInterval: (query) => {
      const status = String(query.state.data?.task_status ?? "").toLowerCase();
      return status && TRACE_TERMINAL_STATUSES.has(status) ? false : 15000;
    },
  });

  const record = trace.data;
  const download = async () => {
    if (!record || downloading) return;
    setDownloading(true);
    try {
      const revision = record.revision ?? 1;
      await agentTraceApi.download(record.id, `orbitscale-trace-${framework}-${taskId}-r${revision}.json`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Trace download failed");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <Button
      variant="outline"
      size="sm"
      className={compact ? "h-8 rounded-full px-3" : "rounded-full"}
      onClick={() => void download()}
      disabled={!record || downloading}
      title={record
        ? `Download full agent trace (${record.event_count ?? 0} events, ${record.size_bytes ?? 0} bytes, revision ${record.revision ?? 1})`
        : "Trace is captured automatically during framework sync"}
    >
      {downloading ? <Loader2 className="animate-spin" /> : <Download />}
      {record ? "Download trace" : "Trace pending"}
    </Button>
  );
}
