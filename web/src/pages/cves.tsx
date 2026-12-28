import { useEffect, useMemo, useState, type ReactNode } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import {
  Bug, ChevronLeft, ChevronRight, Flame, Search, Server, ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { compact, cvssTone, dateTime, formatNumber } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

const severities = ["all", "critical", "high", "medium", "low"] as const;
const pageSize = 50;
const chipBadge = "normal-case tracking-normal text-[11px] px-2 py-1";
const headCell = "h-11 px-3 text-[11px] font-medium normal-case tracking-normal text-muted-2";

function StatCard({
  label, value, sub, icon, tone,
}: {
  label: string;
  value: string;
  sub?: string;
  icon: ReactNode;
  tone?: string;
}) {
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-3">
        <span className="text-[12px] leading-5 text-muted">{label}</span>
        <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-panel-2 text-muted-2 [&_svg]:size-4">
          {icon}
        </span>
      </div>
      <div className={cn("mt-3 font-mono text-[24px] font-medium leading-none tracking-[-0.03em] tabular-nums", tone || "text-foreground")}>
        {value}
      </div>
      {sub ? <div className="mt-1.5 text-[11px] leading-4 text-muted-2">{sub}</div> : null}
    </Card>
  );
}

function TableSkeleton() {
  return (
    <div>
      {Array.from({ length: 8 }).map((_, i) => (
        <div key={i} className="flex items-center gap-4 border-b border-border/60 px-4 py-3 last:border-0">
          <Skeleton className="h-4 w-28" />
          <Skeleton className="h-5 w-16" />
          <Skeleton className="h-4 w-9" />
          <Skeleton className="ml-auto hidden h-4 flex-1 max-w-md md:block" />
        </div>
      ))}
    </div>
  );
}

export function CVEsPage({ embedded = false }: { embedded?: boolean } = {}) {
  const [query, setQuery] = useState("");
  const [input, setInput] = useState("");
  const [severity, setSeverity] = useState<(typeof severities)[number]>("all");
  const [year, setYear] = useState<number | "all">("all");
  const [kev, setKev] = useState(false);
  const [sort, setSort] = useState<"recent" | "risk">("recent");
  const [offset, setOffset] = useState(0);
  const navigate = useNavigate();
  const stats = useQuery({ queryKey: ["vuln-stats"], queryFn: api.vulnStats });
  const q = useQuery({
    queryKey: ["cves", query, severity, year, kev, sort, offset],
    queryFn: () => api.cves({
      q: query, severity: severity === "all" ? undefined : severity,
      year: year === "all" ? undefined : year,
      kev: kev || undefined, sort, limit: pageSize, offset,
    }),
    placeholderData: keepPreviousData,
  });
  useEffect(() => { setOffset(0); }, [query, severity, year, kev, sort]);
  const v = stats.data;
  const total = q.data?.page.total ?? 0;
  const rows = q.data?.data || [];
  const yearFacets = useMemo(
    () => v?.by_year?.length ? v.by_year : q.data?.facets?.years ?? [],
    [v?.by_year, q.data?.facets?.years],
  );
  const filtersActive = Boolean(query || severity !== "all" || year !== "all" || kev);
  const page = Math.floor(offset / pageSize) + 1;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const range = v?.published_min && v?.published_max
    ? `${dateTime(v.published_min).slice(0, 4)}–${dateTime(v.published_max).slice(0, 4)}`
    : "NVD catalog";

  const clearFilters = () => {
    setInput("");
    setQuery("");
    setSeverity("all");
    setYear("all");
    setKev(false);
  };
  const openCVE = (id: string) => navigate(`/cves/${encodeURIComponent(id)}`);

  return (
    <div className="space-y-6 fade-in">
      {!embedded && (
        <PageHeader
          title="CVE catalog"
          description="NVD API, CISA KEV, and FIRST EPSS synced hourly, then matched against the service inventory by CPE and version."
          actions={
            <div className="flex flex-col items-start gap-1 text-[11.5px] text-muted-2 sm:items-end">
              {v?.last_sync ? (
                <span className="inline-flex items-center gap-2">
                  <span className="size-1.5 rounded-full bg-ok" />
                  Synced {dateTime(v.last_sync)}
                </span>
              ) : (
                <span className="inline-flex items-center gap-2">
                  <span className="size-1.5 rounded-full bg-medium" />
                  Awaiting first sync
                </span>
              )}
              {v?.published_min && v?.published_max ? (
                <span>Published {dateTime(v.published_min).slice(0, 10)} to {dateTime(v.published_max).slice(0, 10)}</span>
              ) : null}
            </div>
          }
        />
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {stats.isLoading ? (
          Array.from({ length: 4 }).map((_, i) => <Card key={i} className="p-4"><Skeleton className="h-20" /></Card>)
        ) : (
          <>
            <StatCard label="Catalog" value={formatNumber(v?.cves)} sub={range} icon={<Bug />} />
            <StatCard label="KEV CVEs" value={formatNumber(v?.kev_cves)} sub="known exploited" icon={<ShieldAlert />} tone="text-kev" />
            <StatCard
              label="Vulnerable services"
              value={formatNumber(v?.vulnerable_services)}
              sub={`${formatNumber(v?.critical_services)} critical · ${formatNumber(v?.high_services)} high`}
              icon={<Server />}
              tone="text-critical"
            />
            <StatCard label="KEV exposed" value={formatNumber(v?.kev_services)} sub="matched to KEV entries" icon={<Flame />} tone="text-critical" />
            <StatCard label="Critical" value={formatNumber(v?.critical_services)} sub={`${formatNumber(v?.high_services)} high`} icon={<ShieldAlert />} tone="text-critical" />
          </>
        )}
      </div>

      <div className="rounded-xl border border-border bg-panel p-3 shadow-[0_8px_28px_rgba(0,0,0,0.22)] lg:sticky lg:top-16 lg:z-10">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center">
          <form className="relative min-w-0 flex-1" onSubmit={(e) => { e.preventDefault(); setQuery(input.trim()); }}>
            <Search className="pointer-events-none absolute left-3.5 top-1/2 size-4 -translate-y-1/2 text-muted-2" />
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Search CVE id, description, CWE…"
              className="pl-10 font-sans"
              aria-label="Search CVEs"
            />
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center rounded-[10px] border border-border bg-panel p-1" aria-label="Severity filter">
              {severities.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSeverity(s)}
                  aria-pressed={severity === s}
                  className={cn(
                    "h-7 rounded-[8px] px-2.5 text-[11.5px] capitalize transition-colors",
                    severity === s ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground",
                  )}
                >
                  {s === "all" ? "All" : s}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setKev((x) => !x)}
              aria-pressed={kev}
              className={cn(
                "inline-flex h-9 items-center gap-1.5 rounded-[10px] border px-3 text-[11.5px] transition-colors",
                kev
                  ? "border-kev/40 bg-kev/[0.12] text-kev"
                  : "border-border bg-panel text-muted hover:border-border-strong hover:text-foreground",
              )}
            >
              <ShieldAlert className="size-3.5" /> Known exploited
            </button>

            <div className="inline-flex h-9 items-center rounded-[10px] border border-border bg-panel p-1" aria-label="Sort CVEs">
              <button type="button" onClick={() => setSort("recent")} aria-pressed={sort === "recent"} className={cn("h-7 rounded-[8px] px-2.5 text-[11px] transition-colors", sort === "recent" ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground")}>Recently updated</button>
              <button type="button" onClick={() => setSort("risk")} aria-pressed={sort === "risk"} className={cn("h-7 rounded-[8px] px-2.5 text-[11px] transition-colors", sort === "risk" ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground")}>Highest risk</button>
            </div>

            {filtersActive ? <Button variant="ghost" size="sm" onClick={clearFilters}>Clear</Button> : null}
          </div>
        </div>

        <div className="mt-3 flex items-start gap-2 pt-3">
          <span className="mt-1.5 shrink-0 text-[11.5px] text-muted-2">Year</span>
          <div className="-mb-1 flex flex-1 items-center gap-1.5 overflow-x-auto pb-1" aria-label="Published year filter">
            <button
              type="button"
              onClick={() => setYear("all")}
              aria-pressed={year === "all"}
              className={cn(
                "inline-flex h-7 shrink-0 items-center rounded-full border px-2.5 text-[11.5px] transition-colors",
                year === "all"
                  ? "border-border-strong bg-panel-2 text-foreground"
                  : "border-border text-muted hover:border-border-strong hover:text-foreground",
              )}
            >
              All years
            </button>
            {yearFacets.map((f) => (
              <button
                key={f.year}
                type="button"
                onClick={() => setYear(f.year)}
                aria-pressed={year === f.year}
                title={`${formatNumber(f.count)} CVEs published in ${f.year}`}
                className={cn(
                  "inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] tabular-nums transition-colors",
                  year === f.year
                    ? "border-border-strong bg-panel-2 text-foreground"
                    : "border-border text-muted hover:border-border-strong hover:text-foreground",
                )}
              >
                {f.year}
                <span className="font-mono text-[10px] text-muted-2">{compact(f.count)}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {q.isError ? <ErrorPanel error={q.error} /> : null}

      <Card className="overflow-hidden">
        <CardHeader className="border-b border-border py-4">
          <div className="min-w-0">
            <CardTitle>Vulnerability records</CardTitle>
            <div className="mt-1 text-[11.5px] text-muted">
              {q.isLoading ? "Loading the catalog…" : total > 0 ? `${formatNumber(total)} ${total === 1 ? "CVE" : "CVEs"} match these filters` : "No records match these filters"}
            </div>
          </div>
          {query ? (
            <span className="max-w-[40%] truncate rounded-md border border-border bg-panel px-2 py-1 font-mono text-[10.5px] text-muted" title={query}>
              “{query}”
            </span>
          ) : null}
        </CardHeader>

        {q.isLoading ? (
          <TableSkeleton />
        ) : rows.length === 0 ? (
          <EmptyState
            icon={<Bug />}
            title="No CVEs found"
            description={filtersActive
              ? "Broaden the search, remove the year or severity filter, or disable the KEV constraint."
              : "Import NVD, CISA KEV, and FIRST EPSS to populate the catalog."}
            action={filtersActive
              ? <Button variant="outline" size="sm" onClick={clearFilters}>Clear filters</Button>
              : <code className="rounded-md border border-border bg-panel px-2 py-1 font-mono text-[11px] text-muted">orbitscale cves sync</code>}
          />
        ) : (
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className={cn(headCell, "w-[150px] sm:w-[168px]")}>CVE</TableHead>
                  <TableHead className={cn(headCell, "w-[88px]")}>Severity</TableHead>
                  <TableHead className={cn(headCell, "w-[64px]")}>CVSS</TableHead>
                  <TableHead className={cn(headCell, "hidden w-[96px] sm:table-cell")}>EPSS</TableHead>
                  <TableHead className={cn(headCell, "hidden w-[64px] sm:table-cell")}>KEV</TableHead>
                  <TableHead className={cn(headCell, "hidden md:table-cell")}>Description</TableHead>
                  <TableHead className={cn(headCell, "hidden w-[82px] sm:table-cell")}>Exposed</TableHead>
                  <TableHead className={cn(headCell, "hidden w-[110px] lg:table-cell")}>Published</TableHead>
                  <TableHead className={cn(headCell, "hidden w-[110px] xl:table-cell")}>Updated</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((c, i) => (
                  <TableRow
                    key={c.id}
                    className="row-in cursor-pointer border-border/60 focus-visible:bg-panel-2 focus-visible:outline-none"
                    style={{ animationDelay: `${Math.min(i, 14) * 18}ms` }}
                    onClick={() => openCVE(c.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        openCVE(c.id);
                      }
                    }}
                    tabIndex={0}
                  >
                    <TableCell>
                      <Link
                        to={`/cves/${encodeURIComponent(c.id)}`}
                        onClick={(e) => e.stopPropagation()}
                        className="font-mono text-[12px] font-medium text-foreground underline-offset-4 hover:underline"
                      >
                        {c.id}
                      </Link>
                      {c.cwe && c.cwe.length > 0 ? (
                        <div className="mt-1 truncate font-mono text-[10px] text-muted-2">{c.cwe.slice(0, 2).join(" · ")}</div>
                      ) : null}
                      <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 sm:hidden">
                        {c.kev ? <Badge variant="kev" className="normal-case tracking-normal text-[10px] px-1.5 py-0.5">KEV</Badge> : null}
                        <span className="text-[10.5px] text-muted tabular-nums">EPSS {((c.epss ?? 0) * 100).toFixed(1)}%</span>
                        <span className="text-[10.5px] text-muted-2 tabular-nums">{formatNumber(c.service_count ?? 0)} svc</span>
                      </div>
                    </TableCell>
                    <TableCell><SeverityBadge severity={c.severity} className={chipBadge} /></TableCell>
                    <TableCell>
                      <span className={cn("font-mono text-[12.5px] font-medium tabular-nums", cvssTone(c.cvss_score))}>
                        {c.cvss_score?.toFixed(1) ?? "-"}
                      </span>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell">
                      <div className="w-16">
                        <span className="font-mono text-[11px] text-muted tabular-nums">{((c.epss ?? 0) * 100).toFixed(1)}%</span>
                        <div className="mt-1 h-1 overflow-hidden rounded-full bg-panel-2">
                          <div className="h-full rounded-full bg-medium" style={{ width: `${Math.min(100, Math.max(0, (c.epss ?? 0) * 100))}%` }} />
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell">
                      {c.kev ? <Badge variant="kev" className={chipBadge}>KEV</Badge> : <span className="text-[11px] text-muted-2">-</span>}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      <span className="line-clamp-2 max-w-[620px] text-[12px] leading-relaxed text-muted">{c.description || "No description."}</span>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell">
                      <span className="inline-flex items-baseline gap-1">
                        <span className="font-mono text-[12px] text-foreground tabular-nums">{formatNumber(c.service_count ?? 0)}</span>
                        <span className="text-[10.5px] text-muted-2">svc</span>
                      </span>
                    </TableCell>
                    <TableCell className="hidden lg:table-cell">
                      <span className="font-mono text-[11px] text-muted-2 tabular-nums">{c.published ? dateTime(c.published).slice(0, 10) : "-"}</span>
                    </TableCell>
                    <TableCell className="hidden xl:table-cell">
                      <span className="font-mono text-[11px] text-muted-2 tabular-nums">{c.modified ? dateTime(c.modified).slice(0, 10) : "-"}</span>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        )}

        <div className="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-5">
          <span className="text-[11.5px] text-muted-2 tabular-nums">
            {total === 0 ? "0 CVEs" : `${formatNumber(offset + 1)}–${formatNumber(Math.min(offset + rows.length, total))} of ${formatNumber(total)}`}
          </span>
          <div className="flex items-center justify-between gap-3 sm:justify-end">
            <span className="text-[11.5px] text-muted-2">Page {page} of {totalPages}</span>
            <div className="flex items-center gap-1.5">
              <Button
                variant="outline"
                size="icon-sm"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - pageSize))}
                aria-label="Previous page"
              >
                <ChevronLeft />
              </Button>
              <Button
                variant="outline"
                size="icon-sm"
                disabled={offset + rows.length >= total}
                onClick={() => setOffset(offset + pageSize)}
                aria-label="Next page"
              >
                <ChevronRight />
              </Button>
            </div>
          </div>
        </div>
      </Card>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-2">
        <span>{formatNumber(v?.cves)} records in the catalog · {formatNumber(v?.kev_cves)} known exploited</span>
        <Link to="/ops" className="inline-flex items-center gap-1 transition-colors hover:text-foreground">
          Open overview <ChevronRight className="size-3" />
        </Link>
      </div>
    </div>
  );
}
