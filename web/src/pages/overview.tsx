import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { Activity, ArrowRight, Bug, ChevronRight, Database, Globe2, Server, ShieldAlert, Workflow } from "lucide-react";
import { api, orchestratorApi } from "@/lib/api";
import { cvssTone, formatNumber, relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { StatCard } from "@/components/pages/stat-card";
import { SeverityChip, StatusChip, type ChipTone } from "@/components/pages/status-chip";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const SCAN_TONE: Record<string, ChipTone> = { running: "info", queued: "info", pending: "info", completed: "success", failed: "danger", cancelled: "neutral" };
const SCOPE_TONE: Record<string, ChipTone> = { verified: "success", pending: "info", verifying: "info", failed: "danger", expired: "warning", suspended: "danger" };
const TH = "h-11 font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2";

function LoadingRows() {
  return <div className="space-y-2 p-5"><Skeleton className="h-9" /><Skeleton className="h-9" /><Skeleton className="h-9" /></div>;
}

export function Overview() {
  const navigate = useNavigate();
  const stats = useQuery({ queryKey: ["stats"], queryFn: api.stats, refetchInterval: 60000 });
  const vulns = useQuery({ queryKey: ["vuln-stats"], queryFn: api.vulnStats, refetchInterval: 60000 });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const scans = useQuery({ queryKey: ["scans"], queryFn: api.scans, retry: false });
  const orchestrator = useQuery({ queryKey: ["orchestrator-overview"], queryFn: orchestratorApi.overview, retry: false, refetchInterval: 60000 });

  const s = stats.data;
  const v = vulns.data;
  const scopeList = scopes.data ?? [];
  const scanList = (scans.data ?? []).slice(0, 8);
  const o = orchestrator.data;

  return (
    <div className="space-y-7 fade-in">
      <PageHeader
        eyebrow="Control plane"
        title="System overview"
        description="Live inventory, vulnerability exposure, scopes, scans, and framework coverage."
        actions={<Button variant="outline" size="sm" asChild><Link to="/onboarding">Add domain <ArrowRight /></Link></Button>}
      />

      {stats.isError ? <ErrorPanel error={stats.error} /> : null}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-3 xl:grid-cols-6">
        {stats.isLoading ? (
          Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-32 rounded-xl" />)
        ) : (
          <>
            <StatCard label="Hosts indexed" value={formatNumber(s?.hosts)} sub="Consolidated inventory" icon={<Database />} />
            <StatCard label="Services" value={formatNumber(s?.services)} sub={`${formatNumber(s?.distinct_ports)} distinct ports`} icon={<Server />} />
            <StatCard label="Vulnerable" value={formatNumber(v?.vulnerable_services)} sub={`${formatNumber(v?.critical_services)} critical`} icon={<ShieldAlert />} tone="danger" />
            <StatCard label="KEV exposed" value={formatNumber(v?.kev_services)} sub={`${formatNumber(v?.kev_cves)} KEV CVEs`} icon={<Bug />} tone="warning" />
            <StatCard label="Scopes" value={formatNumber(scopeList.length)} sub={`${formatNumber(scopeList.filter((x) => x.status === "verified").length)} verified`} icon={<Globe2 />} tone="success" />
            <StatCard label="CVE catalog" value={formatNumber(v?.cves)} sub={v?.last_sync ? `Synced ${relativeTime(v.last_sync)}` : "Not synced"} icon={<Activity />} />
          </>
        )}
      </div>

      <div className="grid items-start gap-5 xl:grid-cols-[1.35fr_1fr]">
        <Card className="overflow-hidden">
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Top exposed CVEs</CardTitle>
              <CardDescription>Ranked by matched services across the index.</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild><Link to="/cves">Catalog <ArrowRight /></Link></Button>
          </CardHeader>
          {vulns.isError ? <div className="p-5"><ErrorPanel error={vulns.error} /></div> : null}
          {vulns.isLoading ? <LoadingRows /> : !v || (v.top_cves || []).length === 0 ? (
            <EmptyState title="No CVE matches" description="Import an NVD/KEV/EPSS feed with orbitscale cves sync." icon={<Bug />} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  {["CVE", "Severity", "CVSS", "Services", ""].map((h) => (
                    <TableHead key={h} className={cn(TH, (h === "CVSS" || h === "Services") && "hidden sm:table-cell")}>{h}</TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {(v.top_cves || []).slice(0, 8).map((c) => {
                  const open = () => navigate(`/cves/${encodeURIComponent(c.id)}`);
                  return (
                    <TableRow key={c.id} tabIndex={0} role="link" aria-label={`Open ${c.id}`} className="cursor-pointer" onClick={open}
                      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } }}>
                      <TableCell className="font-mono text-[12px] font-medium text-foreground">{c.id}</TableCell>
                      <TableCell><div className="flex flex-wrap items-center gap-1.5"><SeverityChip severity={c.severity} />{c.kev && <StatusChip tone="kev">KEV</StatusChip>}</div></TableCell>
                      <TableCell className={cn("hidden text-[12px] font-medium tabular-nums sm:table-cell", cvssTone(c.cvss))}>{c.cvss.toFixed(1)}</TableCell>
                      <TableCell className="hidden text-[12px] tabular-nums text-muted sm:table-cell">{formatNumber(c.count)}</TableCell>
                      <TableCell className="text-right"><ChevronRight className="ml-auto size-4 text-muted-2" /></TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Orchestrator</CardTitle>
              <CardDescription>Cross-framework runs, validated findings, and chains.</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild><Link to="/ops/orchestrator">Open <ArrowRight /></Link></Button>
          </CardHeader>
          <CardContent>
            {orchestrator.isLoading ? (
              <div className="grid grid-cols-2 gap-3">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-20 rounded-xl" />)}</div>
            ) : orchestrator.isError || !o ? (
              <EmptyState icon={<Workflow />} title="Orchestrator status unavailable"
                description="The orchestrator endpoint did not respond. You can still launch frameworks directly."
                action={<Button variant="outline" size="sm" asChild><Link to="/ops/frameworks">Open frameworks</Link></Button>} />
            ) : (
              <>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    ["Runs", formatNumber(o.runs)], ["Active runs", formatNumber(o.active_runs)],
                    ["Findings", formatNumber(o.findings)], ["Confirmed", formatNumber(o.confirmed)],
                    ["Needs review", formatNumber(o.needs_review)], ["Chains", formatNumber(o.chains ?? 0)],
                  ].map(([label, value]) => (
                    <div key={label} className="rounded-xl border border-border bg-panel p-3.5">
                      <div className="text-[11px] text-muted-2">{label}</div>
                      <div className="mt-1.5 font-mono text-[20px] font-medium leading-none text-foreground tabular-nums">{value}</div>
                    </div>
                  ))}
                </div>
                {o.last_run ? (
                  <div className="mt-4 flex items-center justify-between gap-3 rounded-xl border border-border bg-panel px-3.5 py-2.5">
                    <div className="min-w-0">
                      <div className="truncate text-[12px] text-foreground">Last run {o.last_run.id}</div>
                      <div className="mt-0.5 text-[11px] text-muted-2">{relativeTime(o.last_run.created_at)}</div>
                    </div>
                    <StatusChip tone={o.last_run.status === "completed" ? "success" : o.last_run.status === "failed" ? "danger" : "info"}>{o.last_run.status}</StatusChip>
                  </div>
                ) : null}
              </>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid items-start gap-5 xl:grid-cols-[1fr_1.35fr]">
        <Card className="overflow-hidden">
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Scopes</CardTitle>
              <CardDescription>Authorized domains in this workspace.</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild><Link to="/onboarding">Manage <ArrowRight /></Link></Button>
          </CardHeader>
          {scopes.isError ? <div className="p-5"><ErrorPanel error={scopes.error} /></div> : null}
          {scopes.isLoading ? <LoadingRows /> : scopeList.length === 0 ? (
            <EmptyState icon={<Globe2 />} title="No scopes yet" description="Add an apex domain to start scanning your public surface."
              action={<Button variant="outline" size="sm" asChild><Link to="/onboarding">Add domain</Link></Button>} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className={TH}>Domain</TableHead>
                  <TableHead className={TH}>Status</TableHead>
                  <TableHead className={cn(TH, "hidden sm:table-cell")}>Added</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {scopeList.slice(0, 8).map((scope) => (
                  <TableRow key={scope.id}>
                    <TableCell className="font-mono text-[12px] text-foreground">{scope.domain}</TableCell>
                    <TableCell><StatusChip tone={SCOPE_TONE[scope.status] ?? "neutral"}>{scope.status || "pending"}</StatusChip></TableCell>
                    <TableCell className="hidden text-[11.5px] text-muted-2 sm:table-cell">{relativeTime(scope.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>

        <Card className="overflow-hidden">
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Recent scans</CardTitle>
              <CardDescription>Discovery and scan activity across the workspace.</CardDescription>
            </div>
            <StatusChip>{formatNumber(scanList.length)}</StatusChip>
          </CardHeader>
          {scans.isError ? <div className="p-5"><ErrorPanel error={scans.error} /></div> : null}
          {scans.isLoading ? <LoadingRows /> : scanList.length === 0 ? (
            <EmptyState icon={<Server />} title="No scans yet" description="Run a scan or ingest data to populate the recent scan list." />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  {["Scan", "Status", "Targets", "Started"].map((h) => (
                    <TableHead key={h} className={cn(TH, h === "Targets" && "hidden md:table-cell", h === "Started" && "hidden sm:table-cell")}>{h}</TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {scanList.map((scan) => (
                  <TableRow key={scan.id}>
                    <TableCell className="max-w-[220px] truncate font-mono text-[11.5px] text-foreground">{scan.name || scan.id}</TableCell>
                    <TableCell><StatusChip tone={SCAN_TONE[scan.status] ?? "neutral"}>{scan.status}</StatusChip></TableCell>
                    <TableCell className="hidden max-w-[220px] truncate text-[11.5px] text-muted md:table-cell">{(scan.targets || []).join(", ") || "-"}</TableCell>
                    <TableCell className="hidden text-[11.5px] text-muted-2 sm:table-cell">{relativeTime(scan.created_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>
      </div>
    </div>
  );
}
