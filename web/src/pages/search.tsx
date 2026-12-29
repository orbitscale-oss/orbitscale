import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import {
  ArrowLeft, ArrowRight, ChevronRight, ExternalLink, Info, Search,
  ShieldAlert, SlidersHorizontal,
} from "lucide-react";
import { api } from "@/lib/api";
import { cvssTone, formatNumber, relativeTime } from "@/lib/format";
import type { Host } from "@/lib/types";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CopyButton } from "@/components/copy-button";
import { SearchBar } from "@/components/pages/search-bar";
import { SearchFacets } from "@/components/pages/search-facets";
import { StatusChip } from "@/components/pages/status-chip";

function ServiceChips({ host }: { host: Host }) {
  const svcs = host.services || [];
  return (
    <div className="flex flex-wrap gap-1.5">
      {svcs.slice(0, 4).map((s) => (
        <span key={`${s.port}-${s.transport}`} className="inline-flex h-6 items-center gap-1 rounded-md border border-border bg-panel px-2 text-[11px]">
          <span className="font-medium text-foreground">{s.port}</span>
          {s.protocol && <span className="text-muted-2">{s.protocol}</span>}
        </span>
      ))}
      {svcs.length > 4 && <span className="inline-flex h-6 items-center px-1 text-[11px] text-muted-2">+{svcs.length - 4}</span>}
    </div>
  );
}

export function SearchPage() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const qParam = params.get("q") || "";
  const [cursor, setCursor] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [sort, setSort] = useState("last_seen");
  const [order, setOrder] = useState("desc");
  const [recent, setRecent] = useState<string[]>(() => {
    try { return JSON.parse(localStorage.getItem("orbitscale.recent") || "[]"); } catch { return []; }
  });

  useEffect(() => { setCursor(""); setHistory([]); }, [qParam, sort, order]);

  const q = useQuery({
    queryKey: ["search", qParam, cursor, sort, order],
    queryFn: () => api.search({ query: qParam, limit: 50, cursor: cursor || undefined, sort, order }),
    enabled: !!qParam,
    placeholderData: keepPreviousData,
  });
  const total = q.data?.page.total ?? 0;
  const products = useMemo(() => {
    const set = new Set<string>();
    for (const h of q.data?.data || []) for (const s of h.services || []) if (s.product) set.add(s.product);
    return set.size;
  }, [q.data]);

  const submit = (query: string) => {
    if (query) {
      const next = [query, ...recent.filter((x) => x !== query)].slice(0, 6);
      setRecent(next);
      localStorage.setItem("orbitscale.recent", JSON.stringify(next));
    }
    setParams(query ? { q: query } : {});
    setCursor("");
    setHistory([]);
  };
  const next = () => {
    const c = q.data?.page.next_cursor;
    if (!c) return;
    setHistory((h) => [...h, cursor]);
    setCursor(c);
  };
  const prev = () => {
    setHistory((h) => {
      const nextHistory = [...h];
      const prevCursor = nextHistory.pop() ?? "";
      setCursor(prevCursor);
      return nextHistory;
    });
  };
  const addFilter = (field: string, value: string | number) => {
    const raw = String(value);
    const rendered = /[\s"\\]/.test(raw)
      ? `${field}:"${raw.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
      : `${field}:${raw}`;
    const nextQuery = qParam ? `${qParam} ${rendered}` : rendered;
    setFiltersOpen(false);
    setParams({ q: nextQuery });
  };
  const clearQuery = () => {
    setParams({});
    setCursor("");
    setHistory([]);
  };

  return (
    <div className="space-y-7 fade-in">
      {!qParam ? (
        <>
          <section className="pt-2 sm:pt-8">
            <div className="flex flex-wrap items-center gap-2">
              <StatusChip tone="success" dot>Index live</StatusChip>
              <span className="text-[12px] text-muted-2">Updated continuously from the crawl fleet</span>
              <Button variant="ghost" size="sm" className="ml-auto" asChild>
                <a href="/v1/schema" target="_blank" rel="noreferrer">API schema <ExternalLink /></a>
              </Button>
            </div>
            <h1 className="mt-7 max-w-4xl text-[40px] font-semibold leading-[1.02] tracking-[-0.055em] text-foreground sm:text-[58px]">
              Search every exposed service.
            </h1>
            <p className="mt-5 max-w-2xl text-[14px] leading-relaxed text-muted">
              Hosts, ports, banners, certificates, favicons, HTTP fingerprints, and CVE matches - queryable in one place.
            </p>
            <div className="mt-8 max-w-3xl">
              <SearchBar defaultValue="" onSubmit={submit} autoFocus large />
            </div>
          </section>

          {recent.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11.5px] text-muted-2">Recent</span>
              {recent.map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => submit(r)}
                  className="max-w-[300px] truncate rounded-full border border-border bg-panel px-2.5 py-1 font-mono text-[11px] text-muted transition-colors hover:border-border-strong hover:text-foreground"
                >
                  {r}
                </button>
              ))}
              <button
                type="button"
                onClick={() => { setRecent([]); localStorage.removeItem("orbitscale.recent"); }}
                className="text-[11px] text-muted-2 transition-colors hover:text-foreground"
              >
                Clear
              </button>
            </div>
          )}

        </>
      ) : (
        <>
          <PageHeader
            eyebrow="Search"
            title="Results"
            description="One DSL over hosts, services, certificates, banners, and CVE exposure."
            actions={<Button variant="outline" size="sm" asChild><a href="/v1/schema" target="_blank" rel="noreferrer">Schema <ExternalLink /></a></Button>}
          />
          <SearchBar defaultValue={qParam} onSubmit={submit} />

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-panel px-4 py-3">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-2">
              <span className="font-medium text-foreground">{formatNumber(total)} {total === 1 ? "host" : "hosts"}</span>
              <span>{q.data?.query.took_ms ?? 0} ms</span>
              <span>{products} {products === 1 ? "product" : "products"} on page</span>
              {cursor && <span>Page {history.length + 1}</span>}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button variant="ghost" size="sm" className="lg:hidden" onClick={() => setFiltersOpen((v) => !v)} aria-expanded={filtersOpen}>
                <SlidersHorizontal /> Filters
              </Button>
              <CopyButton value={typeof window !== "undefined" ? window.location.href : ""} label="Copy link" />
              <select
                value={`${sort}:${order}`}
                onChange={(e) => { const [s, o] = e.target.value.split(":"); setSort(s); setOrder(o); }}
                className="h-9 rounded-[10px] border border-border bg-panel px-2.5 text-[12px] text-muted outline-none transition-colors hover:border-border-strong hover:text-foreground"
                aria-label="Sort results"
              >
                <option value="last_seen:desc">Last seen ↓</option>
                <option value="last_seen:asc">Last seen ↑</option>
                <option value="first_seen:desc">First seen ↓</option>
                <option value="ip:asc">IP ↑</option>
                <option value="ip:desc">IP ↓</option>
              </select>
              <Button variant="ghost" size="icon-sm" onClick={prev} disabled={history.length === 0} aria-label="Previous page"><ArrowLeft /></Button>
              <Button variant="ghost" size="icon-sm" onClick={next} disabled={!q.data?.page.next_cursor} aria-label="Next page"><ArrowRight /></Button>
            </div>
          </div>

          {filtersOpen && (
            <Card className="overflow-hidden lg:hidden">
              <SearchFacets query={qParam} onFilter={addFilter} onClear={clearQuery} />
            </Card>
          )}

          <div className="grid gap-5 lg:grid-cols-[236px_minmax(0,1fr)]">
            <aside className="hidden lg:block">
              <Card className="overflow-hidden">
                <SearchFacets query={qParam} onFilter={addFilter} onClear={clearQuery} />
              </Card>
            </aside>

            <div className="min-w-0 space-y-3">
              {q.isError ? <ErrorPanel error={q.error} /> : null}

              {q.isLoading ? (
                <Card className="space-y-3 p-5">
                  <Skeleton className="h-12 rounded-lg" />
                  <Skeleton className="h-12 rounded-lg" />
                  <Skeleton className="h-12 rounded-lg" />
                  <Skeleton className="h-12 rounded-lg" />
                </Card>
              ) : q.data && q.data.data.length === 0 ? (
                <Card>
                  <EmptyState
                    title="No hosts matched"
                    description="Remove a filter, widen the last_seen window, or check the schema for valid fields."
                    icon={<Search />}
                    action={<Button variant="outline" size="sm" onClick={clearQuery}>Clear query</Button>}
                  />
                </Card>
              ) : q.data ? (
                <Card className="overflow-hidden">
                  <Table>
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead className="h-11 w-[150px] font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2 sm:w-[210px]">Host</TableHead>
                        <TableHead className="h-11 font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2">Services</TableHead>
                        <TableHead className="hidden h-11 w-[210px] font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2 md:table-cell">Products</TableHead>
                        <TableHead className="h-11 w-[150px] font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2 sm:w-[170px]">Exposure</TableHead>
                        <TableHead className="hidden h-11 w-[140px] font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2 lg:table-cell">Origin</TableHead>
                        <TableHead className="hidden h-11 w-[110px] font-sans text-[11px] font-medium normal-case tracking-normal text-muted-2 sm:table-cell">Last seen</TableHead>
                        <TableHead className="hidden h-11 w-8 sm:table-cell" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {q.data.data.map((h, i) => {
                        const expiredTls = (h.services || []).some((s) => s.tls?.expired);
                        const productList = (h.services || []).filter((s) => s.product);
                        return (
                          <TableRow
                            key={h.ip}
                            tabIndex={0}
                            role="link"
                            aria-label={`Open host ${h.ip}`}
                            className="row-in cursor-pointer"
                            style={{ animationDelay: `${Math.min(i, 14) * 18}ms` }}
                            onClick={() => navigate(`/host/${encodeURIComponent(h.ip)}`)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                navigate(`/host/${encodeURIComponent(h.ip)}`);
                              }
                            }}
                          >
                            <TableCell className="py-4">
                              <div className="font-mono text-[12.5px] font-medium text-foreground">{h.ip}</div>
                              <div className="mt-0.5 truncate text-[11.5px] text-muted-2">{h.hostnames?.[0] || "No PTR record"}</div>
                            </TableCell>
                            <TableCell className="py-4"><ServiceChips host={h} /></TableCell>
                            <TableCell className="hidden py-4 md:table-cell">
                              <div className="flex flex-wrap gap-1.5">
                                {productList.slice(0, 3).map((s) => (
                                  <span key={`${s.port}-${s.product}`} className="inline-flex h-6 items-center rounded-md bg-panel px-2 text-[11.5px] text-muted">
                                    {s.product}{s.version ? ` ${s.version}` : ""}
                                  </span>
                                ))}
                                {productList.length > 3 && <span className="inline-flex h-6 items-center px-1 text-[11px] text-muted-2">+{productList.length - 3}</span>}
                                {productList.length === 0 && <span className="text-[11.5px] text-muted-2">-</span>}
                              </div>
                            </TableCell>
                            <TableCell className="py-4">
                              <div className="flex flex-wrap items-center gap-1.5">
                                {h.cve_count ? (
                                  <>
                                    <StatusChip tone="danger"><ShieldAlert className="size-3" /> {h.cve_count} {h.cve_count === 1 ? "CVE" : "CVEs"}</StatusChip>
                                    {h.cve_max_cvss ? <span className={cn("text-[11.5px] font-medium tabular-nums", cvssTone(h.cve_max_cvss))}>{h.cve_max_cvss.toFixed(1)}</span> : null}
                                    {h.cve_has_kev && <StatusChip tone="kev">KEV</StatusChip>}
                                  </>
                                ) : !expiredTls ? (
                                  <StatusChip tone="success" dot>Clean</StatusChip>
                                ) : null}
                                {expiredTls && <StatusChip tone="warning">TLS expired</StatusChip>}
                              </div>
                            </TableCell>
                            <TableCell className="hidden py-4 lg:table-cell">
                              <div className="text-[12px] text-muted">{h.country || "-"}{h.asn ? ` / AS${h.asn}` : ""}</div>
                              <div className="mt-0.5 truncate text-[11.5px] text-muted-2">{h.org || h.as_name || ""}</div>
                            </TableCell>
                            <TableCell className="hidden py-4 text-[11.5px] text-muted-2 sm:table-cell">{relativeTime(h.last_seen)}</TableCell>
                            <TableCell className="hidden py-4 sm:table-cell"><ChevronRight className="size-4 text-muted-2" /></TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </Card>
              ) : null}

              {q.data?.hints?.length ? (
                <div className="flex items-start gap-2.5 rounded-xl border border-border bg-panel px-4 py-3">
                  <Info className="mt-0.5 size-3.5 shrink-0 text-muted-2" />
                  <div className="min-w-0 space-y-1">
                    {q.data.hints.map((h) => <p key={h} className="text-[12px] leading-relaxed text-muted">{h}</p>)}
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
