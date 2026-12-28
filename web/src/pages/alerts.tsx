import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Bell, Check, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { cvssTone, dateTime, relativeTime } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { StatCard, StatGrid } from "@/components/exposure/stat-card";

export function AlertsPage() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["vuln-alerts"], queryFn: () => api.vulnAlerts(200), refetchInterval: 60000 });
  const resync = useMutation({
    mutationFn: api.resyncVulnAlerts,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["vuln-alerts"] }),
  });
  const read = useMutation({
    mutationFn: api.markVulnAlertRead,
    onSuccess: () => qc.invalidateQueries({ queryKey: ["vuln-alerts"] }),
  });
  const alerts = q.data?.data ?? [];
  const unread = q.data?.meta.unread ?? 0;
  const kev = alerts.filter((a) => a.kev || a.kind === "kev_added").length;

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="vulnerability intelligence"
        title="Alerts"
        description="New CVEs, KEV additions, and exploit intelligence that match assets in your scope."
        actions={
          <div className="flex items-center gap-2">
            <Badge variant={unread ? "critical" : "muted"}>{unread} unread</Badge>
            <Button variant="outline" size="sm" onClick={() => resync.mutate()} disabled={resync.isPending}>
              <RefreshCw className={resync.isPending ? "animate-spin" : ""} /> resync
            </Button>
          </div>
        }
      />

      <StatGrid>
        <StatCard label="Alerts" value={alerts.length} hint="Asset-specific matches" icon={<Bell />} />
        <StatCard label="Unread" value={unread} tone={unread ? "critical" : "ok"} hint="Needs review" icon={<ShieldAlert />} />
        <StatCard label="Known exploited" value={kev} tone={kev ? "high" : "default"} hint="KEV matches" icon={<ShieldAlert />} />
      </StatGrid>

      {q.isError ? <ErrorPanel error={q.error} /> : q.isLoading ? (
        <div className="space-y-2"><Skeleton className="h-12" /><Skeleton className="h-12" /><Skeleton className="h-12" /></div>
      ) : alerts.length === 0 ? (
        <EmptyState icon={<Bell />} title="No vulnerability alerts" description="When NVD, KEV, or exploit intelligence adds a CVE that matches one of your assets, it appears here." />
      ) : (
        <div className="overflow-hidden rounded-[12px] border border-border bg-panel">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Asset</TableHead>
                <TableHead>CVE</TableHead>
                <TableHead className="hidden sm:table-cell">Kind</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead className="hidden md:table-cell">CVSS</TableHead>
                <TableHead className="hidden lg:table-cell">Source</TableHead>
                <TableHead className="hidden sm:table-cell">Seen</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {alerts.map((a) => (
                <TableRow key={a.id} className={a.read_at ? "" : "bg-panel"}>
                  <TableCell>
                    <div className="font-mono text-[12px] text-foreground">{a.host_ip || a.title}</div>
                    <div className="mt-0.5 font-mono text-[10px] text-muted-2">:{a.port ?? "-"} {a.product || ""}</div>
                  </TableCell>
                  <TableCell>
                    <Link to={`/cves/${encodeURIComponent(a.cve_id)}`} className="font-mono text-[11px] text-foreground hover:underline">{a.cve_id}</Link>
                    {a.kev ? <Badge variant="kev" className="ml-2">KEV</Badge> : null}
                  </TableCell>
                  <TableCell className="hidden sm:table-cell"><Badge variant="muted">{a.kind.replace(/_/g, " ")}</Badge></TableCell>
                  <TableCell><SeverityBadge severity={a.severity} /></TableCell>
                  <TableCell className="hidden md:table-cell"><span className={`font-mono text-[11px] ${cvssTone(a.cvss)}`}>{a.cvss ? a.cvss.toFixed(1) : "-"}</span></TableCell>
                  <TableCell className="hidden lg:table-cell"><span className="font-mono text-[10px] text-muted">{a.source || "-"}</span></TableCell>
                  <TableCell className="hidden sm:table-cell"><span className="font-mono text-[10px] text-muted-2" title={dateTime(a.first_seen)}>{relativeTime(a.first_seen)}</span></TableCell>
                  <TableCell>
                    {!a.read_at && (
                      <Button variant="ghost" size="icon-sm" title="Mark read" onClick={() => read.mutate(a.id)} disabled={read.isPending}>
                        <Check />
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}
