import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, RefreshCw } from "lucide-react";
import { api } from "@/lib/api";
import { dateTime, relativeTime } from "@/lib/format";
import type { Change } from "@/lib/types";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableRow } from "@/components/ui/table";
import {
  FilterGroup, StatusChip, TableShell, Td, Th, type Tone,
} from "@/components/ops/ops-ui";

const types = ["all", "host.new", "service.new", "service.changed"];

function eventTone(type: string): Tone {
  if (type === "host.new") return "info";
  if (type === "service.new") return "ok";
  if (type === "service.changed") return "warn";
  return "neutral";
}

export function FeedPage() {
  const [type, setType] = useState("all");
  const q = useQuery({ queryKey: ["changes", "feed"], queryFn: () => api.changes(0, 100), refetchInterval: 10000 });
  const rows = (q.data?.data || []).filter((c) => type === "all" || c.type === type);
  const count = (t: string) => (q.data?.data || []).filter((c) => t === "all" || c.type === t).length;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Change feed"
        description="Append-only host and service events. This is the same feed behind signed webhooks."
        actions={<Button variant="ghost" size="sm" onClick={() => q.refetch()}><RefreshCw /> Refresh</Button>}
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <StatusChip tone="ok" className="px-3">Live · 10s</StatusChip>
          <FilterGroup
            label="Filter events by type"
            value={type}
            onChange={setType}
            items={types.map((t) => ({ value: t, label: t === "all" ? "All events" : t, count: count(t) }))}
          />
        </div>
        <span className="font-mono text-[11px] text-muted-2">Next cursor {q.data?.next_since_id ?? 0}</span>
      </div>

      {q.isError ? <ErrorPanel error={q.error} /> : null}
      {q.isLoading ? (
        <div className="space-y-2"><Skeleton className="h-11 rounded-xl" /><Skeleton className="h-11 rounded-xl" /><Skeleton className="h-11 rounded-xl" /></div>
      ) : rows.length === 0 ? (
        <div className="rounded-xl border border-border bg-panel">
          <EmptyState icon={<Activity />} title="No events" description="Events appear after the first ingest or scan." />
        </div>
      ) : (
        <TableShell>
          <Table>
            <thead>
              <tr className="border-b border-border">
                <Th className="w-[110px]">Time</Th>
                <Th className="w-[170px]">Event</Th>
                <Th className="w-[160px]">IP</Th>
                <Th className="w-[80px]">Port</Th>
                <Th>Data</Th>
                <Th className="hidden w-[120px] lg:table-cell">Scan</Th>
              </tr>
            </thead>
            <TableBody>
              {rows.map((c: Change) => (
                <TableRow key={c.id}>
                  <Td><span className="text-[12px] text-muted-2" title={dateTime(c.at)}>{relativeTime(c.at)}</span></Td>
                  <Td><StatusChip tone={eventTone(c.type)}>{c.type}</StatusChip></Td>
                  <Td><span className="font-mono text-[12px] text-foreground">{c.ip || "-"}</span></Td>
                  <Td><span className="font-mono text-[12px] text-muted">{c.port || "-"}</span></Td>
                  <Td>
                    <span className="line-clamp-1 max-w-[620px] font-mono text-[11px] text-muted-2" title={c.data ? JSON.stringify(c.data) : undefined}>
                      {c.data ? JSON.stringify(c.data) : "-"}
                    </span>
                  </Td>
                  <Td className="hidden lg:table-cell"><span className="font-mono text-[11px] text-muted-2">{c.scan_id ? c.scan_id.slice(0, 8) : "-"}</span></Td>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableShell>
      )}

      <div className="flex items-center gap-2 text-[12px] text-muted-2">
        <Activity className="size-3.5" /> Showing the newest {q.data?.data?.length ?? 0} events, polled every ten seconds.
      </div>
    </div>
  );
}
