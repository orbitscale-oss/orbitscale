import { useEffect, useMemo, useState, type ReactNode } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  ArrowRight, Bug, ChevronLeft, ChevronRight, Flame, Layers, Link2, RefreshCw, Rss, Search,
  ShieldAlert,
} from "lucide-react";
import { api } from "@/lib/api";
import { compact, cvssTone, dateTime, formatNumber, relativeTime } from "@/lib/format";
import type { IntelItem, IntelSource } from "@/lib/types";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { CVEsPage } from "@/pages/cves";

const severities = ["all", "critical", "high", "medium", "low"] as const;
const windows = [
  { id: "all", label: "All time", value: undefined },
  { id: "24h", label: "24h", value: "24h" },
  { id: "7d", label: "7d", value: "7d" },
  { id: "30d", label: "30d", value: "30d" },
] as const;

const chipBadge = "normal-case tracking-normal text-[11px] px-2 py-1";
const pageSize = 50;

function sinceValue(id: string): string | undefined {
  if (id === "all") return undefined;
  const d = new Date();
  if (id === "24h") d.setDate(d.getDate() - 1);
  if (id === "7d") d.setDate(d.getDate() - 7);
  if (id === "30d") d.setDate(d.getDate() - 30);
  return d.toISOString();
}

function sourceName(id: string, names: Record<string, string>) {
  return names[id] || id;
}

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

function SourceHealth({ source, active, count, onToggle }: {
  source: IntelSource;
  active: boolean;
  count: number;
  onToggle: () => void;
}) {
  const failing = source.consecutive_failures > 0;
  const status = !source.enabled
    ? { label: "Disabled", dot: "bg-muted-2", tone: "text-muted-2" }
    : failing
      ? { label: `${source.consecutive_failures} failed ${source.consecutive_failures === 1 ? "attempt" : "attempts"}`, dot: "bg-critical", tone: "text-critical" }
      : source.last_success_at
        ? { label: `Synced ${relativeTime(source.last_success_at)}`, dot: "bg-ok", tone: "text-muted-2" }
        : { label: "Awaiting first sync", dot: "bg-medium", tone: "text-muted-2" };

  return (
    <button
      type="button"
      onClick={onToggle}
      aria-pressed={active}
      className={cn(
        "flex w-full flex-col gap-1.5 border-b border-border/60 px-4 py-3 text-left transition-colors last:border-0 hover:bg-panel",
        active && "bg-panel",
      )}
    >
      <div className="flex items-center gap-2">
        <span className={cn("size-1.5 shrink-0 rounded-full", status.dot)} />
        <span className="min-w-0 flex-1 truncate text-[12.5px] text-foreground">{source.name}</span>
        <span className="font-mono text-[11px] tabular-nums text-muted-2">{formatNumber(count)}</span>
      </div>
      <div className="flex items-center gap-2 pl-3.5">
        <span className={cn("text-[11px]", status.tone)}>{status.label}</span>
        {source.last_error && failing ? (
          <span className="truncate text-[10.5px] text-muted-2" title={source.last_error}>{source.last_error}</span>
        ) : null}
      </div>
    </button>
  );
}

function FeedRow({ item, names }: { item: IntelItem; names: Record<string, string> }) {
  return (
    <article className="group relative flex flex-col gap-2.5 px-4 py-4 transition-colors hover:bg-panel sm:flex-row sm:gap-4 sm:px-5">
      <div className="flex shrink-0 items-center gap-2 sm:w-[92px] sm:flex-col sm:items-start sm:gap-1 sm:pt-0.5">
        <time
          className="text-[11.5px] leading-4 text-muted-2 tabular-nums"
          dateTime={item.published || item.first_seen}
          title={dateTime(item.published || item.first_seen)}
        >
          {relativeTime(item.published || item.first_seen)}
        </time>
        <span className="hidden text-[10.5px] leading-4 text-muted-2 sm:block">
          {dateTime(item.published || item.first_seen).slice(0, 10)}
        </span>
      </div>

      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
          <span className="text-[11.5px] text-muted">{sourceName(item.source, names)}</span>
          {item.severity ? <SeverityBadge severity={item.severity} className={chipBadge} /> : null}
          {item.exploit_available ? <Badge variant="high" className={chipBadge}>Exploit available</Badge> : null}
          {item.cvss ? <span className={cn("font-mono text-[11px] tabular-nums", cvssTone(item.cvss))}>CVSS {item.cvss.toFixed(1)}</span> : null}
          {item.merged_into ? <Badge variant="muted" className={chipBadge}>Merged</Badge> : null}
        </div>

        <h3 className="mt-1.5">
          <Link
            to={`/intel/${encodeURIComponent(item.id)}`}
            className="text-[14px] font-medium leading-5 text-foreground after:absolute after:inset-0 after:rounded-xl focus-visible:outline-none focus-visible:after:ring-1 focus-visible:after:ring-[#008efa]/30"
          >
            {item.title}
          </Link>
        </h3>

        {item.summary ? (
          <p className="mt-1 line-clamp-2 max-w-4xl text-[12.5px] leading-relaxed text-muted">{item.summary}</p>
        ) : null}

        {(item.cve_ids.length > 0 || item.tags.length > 0) ? (
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {item.cve_ids.slice(0, 4).map((cve) => (
              <Link
                key={cve}
                to={`/cves/${encodeURIComponent(cve)}`}
                onClick={(e) => e.stopPropagation()}
                className="relative z-10 rounded-md border border-border bg-panel px-2 py-1 font-mono text-[10.5px] leading-none text-muted transition-colors hover:border-border-strong hover:text-foreground"
              >
                {cve}
              </Link>
            ))}
            {item.cve_ids.length > 4 ? (
              <span className="px-1 font-mono text-[10.5px] text-muted-2">+{item.cve_ids.length - 4}</span>
            ) : null}
            {item.tags.slice(0, 3).map((tag) => (
              <Badge key={tag} variant="muted" className="normal-case tracking-normal text-[10.5px] px-2 py-1">{tag}</Badge>
            ))}
          </div>
        ) : null}
      </div>
    </article>
  );
}

function FeedSkeleton() {
  return (
    <div>
      {Array.from({ length: 6 }).map((_, i) => (
        <div key={i} className="flex gap-4 border-b border-border/60 px-5 py-4 last:border-0">
          <div className="hidden w-[92px] shrink-0 sm:block"><Skeleton className="h-4 w-14" /><Skeleton className="mt-2 h-3 w-16" /></div>
          <div className="min-w-0 flex-1">
            <Skeleton className="h-3 w-40" />
            <Skeleton className="mt-2.5 h-4 w-full max-w-xl" />
            <Skeleton className="mt-2 h-3 w-3/4 max-w-lg" />
          </div>
        </div>
      ))}
    </div>
  );
}

function IntelViewTabs({ view, onChange }: { view: "feed" | "cves"; onChange: (view: "feed" | "cves") => void }) {
  return (
    <div className="inline-flex items-center rounded-[10px] border border-border bg-panel p-1" role="tablist" aria-label="Intel views">
      {([
        ["feed", "Intel feed"],
        ["cves", "CVE catalog"],
      ] as const).map(([id, label]) => (
        <button
          key={id}
          type="button"
          role="tab"
          aria-selected={view === id}
          onClick={() => onChange(id)}
          className={cn(
            "h-7 rounded-[8px] px-3 text-[11.5px] transition-colors",
            view === id ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground",
          )}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function IntelPage() {
  const [input, setInput] = useState("");
  const [query, setQuery] = useState("");
  const [sources, setSources] = useState<string[]>([]);
  const [severity, setSeverity] = useState<(typeof severities)[number]>("all");
  const [exploit, setExploit] = useState(false);
  const [windowID, setWindowID] = useState<(typeof windows)[number]["id"]>("all");
  const [offset, setOffset] = useState(0);
  const [showAllSources, setShowAllSources] = useState(false);
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const view = params.get("view") === "cves" ? "cves" : "feed";
  const setView = (next: "feed" | "cves") => {
    const updated = new URLSearchParams(params);
    if (next === "feed") updated.delete("view");
    else updated.set("view", "cves");
    setParams(updated, { replace: true });
  };

  useEffect(() => { setOffset(0); }, [query, sources, severity, exploit, windowID]);

  const stats = useQuery({ queryKey: ["intel", "stats"], queryFn: api.intelStats, enabled: view === "feed", refetchInterval: 120000 });
  const registry = useQuery({ queryKey: ["intel", "sources"], queryFn: api.intelSources, enabled: view === "feed", refetchInterval: 120000 });
  const feed = useQuery({
    queryKey: ["intel", "feed", query, sources, severity, exploit, windowID, offset],
    queryFn: () => api.intel({
      q: query || undefined,
      source: sources.length ? sources.join(",") : undefined,
      severity: severity === "all" ? undefined : severity,
      exploit: exploit || undefined,
      since: sinceValue(windowID),
      limit: pageSize,
      offset,
    }),
    enabled: view === "feed",
    placeholderData: keepPreviousData,
    refetchInterval: 120000,
  });

  const names = useMemo(() => {
    const map: Record<string, string> = {};
    for (const source of registry.data || []) map[source.id] = source.name;
    return map;
  }, [registry.data]);
  const v = stats.data;
  const total = feed.data?.page.total ?? 0;
  const items = feed.data?.data || [];
  const sourceCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const row of v?.by_source || []) map[row.value] = row.count;
    return map;
  }, [v]);
  const sortedSources = useMemo(() => {
    return [...(registry.data || [])].sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      const ca = sourceCounts[a.id] ?? a.item_count;
      const cb = sourceCounts[b.id] ?? b.item_count;
      if (cb !== ca) return cb - ca;
      return a.name.localeCompare(b.name);
    });
  }, [registry.data, sourceCounts]);
  const visibleSourcePills = useMemo(() => {
    if (showAllSources || sortedSources.length <= 10) return sortedSources;
    const pinned = sortedSources.filter((s, idx) => idx < 9 || sources.includes(s.id));
    return pinned;
  }, [showAllSources, sortedSources, sources]);
  const severityCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const row of v?.by_severity || []) map[row.value] = row.count;
    return map;
  }, [v]);
  const filtersActive = Boolean(query || sources.length || severity !== "all" || exploit || windowID !== "all");
  const page = Math.floor(offset / pageSize) + 1;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const toggleSource = (id: string) => {
    setSources((current) => current.includes(id) ? current.filter((s) => s !== id) : [...current, id]);
  };
  const clearFilters = () => {
    setInput("");
    setQuery("");
    setSources([]);
    setSeverity("all");
    setExploit(false);
    setWindowID("all");
  };
  const refresh = () => { void feed.refetch(); void stats.refetch(); void registry.refetch(); };

  if (view === "cves") {
    return (
      <div className="space-y-6 fade-in">
        <PageHeader
          title="Intel feed"
          description="Public advisories and the CVE catalog in one place. Search either view without leaving the feed."
          actions={<IntelViewTabs view={view} onChange={setView} />}
        />
        <CVEsPage embedded />
      </div>
    );
  }

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Intel feed"
        description="Public advisories, mailing-list disclosures, and exploit archives normalized into one feed. Global intel is shared; org-scoped items stay inside their tenant."
        actions={
          <div className="flex items-center gap-3">
            <IntelViewTabs view={view} onChange={setView} />
            {v?.last_sync_at ? (
              <span className="hidden items-center gap-2 text-[11.5px] text-muted-2 sm:flex">
                <span className="size-1.5 rounded-full bg-ok" />
                Synced {relativeTime(v.last_sync_at)}
              </span>
            ) : null}
            <Button variant="outline" size="sm" onClick={refresh}>
              <RefreshCw /> Refresh
            </Button>
          </div>
        }
      />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {stats.isLoading ? (
          Array.from({ length: 5 }).map((_, i) => <Card key={i} className="p-4"><Skeleton className="h-20" /></Card>)
        ) : (
          <>
            <StatCard label="Total items" value={formatNumber(v?.total)} sub="all sources" icon={<Layers />} />
            <StatCard label="Last 24 hours" value={formatNumber(v?.last_24h)} sub={`${formatNumber(v?.last_7d)} this week`} icon={<Flame />} />
            <StatCard label="Exploit ready" value={formatNumber(v?.exploit)} sub="public exploit references" icon={<ShieldAlert />} tone="text-high" />
            <StatCard label="CVE linked" value={formatNumber(v?.with_cve)} sub="mapped to the catalog" icon={<Link2 />} />
            <StatCard
              label="Sources"
              value={formatNumber(v?.sources)}
              sub={v?.failing_sources ? `${compact(v.failing_sources)} failing · ${compact(v.disabled_sources)} disabled` : "all healthy"}
              icon={<Rss />}
              tone={v?.failing_sources ? "text-critical" : "text-foreground"}
            />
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
              placeholder="Search title, summary, CVE, author…"
              className="pl-10 font-sans"
              aria-label="Search intel"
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

            <div className="inline-flex items-center rounded-[10px] border border-border bg-panel p-1" aria-label="Time window">
              {windows.map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => setWindowID(w.id)}
                  aria-pressed={windowID === w.id}
                  className={cn(
                    "h-7 rounded-[8px] px-2.5 text-[11.5px] transition-colors",
                    windowID === w.id ? "bg-panel-2 text-foreground" : "text-muted hover:text-foreground",
                  )}
                >
                  {w.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setExploit((x) => !x)}
              aria-pressed={exploit}
              className={cn(
                "inline-flex h-9 items-center gap-1.5 rounded-[10px] border px-3 text-[11.5px] transition-colors",
                exploit
                  ? "border-high/40 bg-high/[0.12] text-high"
                  : "border-border bg-panel text-muted hover:border-border-strong hover:text-foreground",
              )}
            >
              <ShieldAlert className="size-3.5" /> Exploit only
            </button>

            {filtersActive ? (
              <Button variant="ghost" size="sm" onClick={clearFilters}>Clear</Button>
            ) : null}
          </div>
        </div>

        <div className="mt-3 flex items-start gap-2 pt-3">
          <span className="mt-1.5 shrink-0 text-[11.5px] text-muted-2">Sources</span>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSources([])}
              aria-pressed={sources.length === 0}
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] transition-colors",
                sources.length === 0
                  ? "border-border-strong bg-panel-2 text-foreground"
                  : "border-border text-muted hover:border-border-strong hover:text-foreground",
              )}
            >
              All sources
              <span className="font-mono text-[10px] text-muted-2 tabular-nums">{formatNumber(v?.total)}</span>
            </button>
            {visibleSourcePills.map((source) => {
              const selected = sources.includes(source.id);
              const count = sourceCounts[source.id] ?? source.item_count;
              return (
                <button
                  key={source.id}
                  type="button"
                  onClick={() => toggleSource(source.id)}
                  aria-pressed={selected}
                  title={source.last_error || source.description || source.url}
                  className={cn(
                    "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] transition-colors",
                    selected
                      ? "border-border-strong bg-panel-2 text-foreground"
                      : "border-border text-muted hover:border-border-strong hover:text-foreground",
                    !source.enabled && "opacity-50",
                  )}
                >
                  <span className={cn("size-1.5 rounded-full", source.consecutive_failures > 0 ? "bg-critical" : source.enabled ? "bg-ok" : "bg-muted-2")} />
                  {source.name}
                  <span className="font-mono text-[10px] text-muted-2 tabular-nums">{formatNumber(count)}</span>
                </button>
              );
            })}
            {sortedSources.length > visibleSourcePills.length || (showAllSources && sortedSources.length > 10) ? (
              <button
                type="button"
                onClick={() => setShowAllSources((prev) => !prev)}
                className="inline-flex h-7 items-center rounded-full border border-dashed border-border px-2.5 text-[11px] text-muted transition-colors hover:border-border-strong hover:text-foreground"
              >
                {showAllSources ? "Show fewer" : `+${sortedSources.length - visibleSourcePills.length} more`}
              </button>
            ) : null}
          </div>
        </div>
      </div>

      {feed.isError ? <ErrorPanel error={feed.error} /> : null}

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_300px]">
        <Card className="overflow-hidden">
          <CardHeader className="py-4">
            <div className="min-w-0">
              <CardTitle>Latest intelligence</CardTitle>
              <div className="mt-1 text-[11.5px] text-muted">
                {feed.isLoading ? "Loading the feed…" : total > 0 ? `${formatNumber(total)} ${total === 1 ? "item" : "items"} match these filters` : "No items match these filters"}
              </div>
            </div>
            {query ? (
              <span className="max-w-[42%] truncate rounded-md border border-border bg-panel px-2 py-1 font-mono text-[10.5px] text-muted" title={query}>
                “{query}”
              </span>
            ) : null}
          </CardHeader>

          {feed.isLoading ? (
            <FeedSkeleton />
          ) : items.length === 0 ? (
            <EmptyState
              icon={<Bug />}
              title="No intel items"
              description={filtersActive
                ? "The feed is empty for this filter. Widen the time window, clear the search, or refresh a source."
                : "No intelligence has been ingested yet. Refresh the feed or check source health for sync errors."}
              action={filtersActive
                ? <Button variant="outline" size="sm" onClick={clearFilters}>Clear filters</Button>
                : <Button variant="outline" size="sm" onClick={refresh}>Refresh feed</Button>}
            />
          ) : (
            <CardContent className="p-0">
              {items.map((item) => <FeedRow key={item.id} item={item} names={names} />)}
            </CardContent>
          )}

          <div className="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between sm:px-5">
            <span className="text-[11.5px] text-muted-2 tabular-nums">
              {total === 0 ? "0 items" : `${formatNumber(offset + 1)}–${formatNumber(Math.min(offset + items.length, total))} of ${formatNumber(total)}`}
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
                  disabled={offset + items.length >= total}
                  onClick={() => setOffset(offset + pageSize)}
                  aria-label="Next page"
                >
                  <ChevronRight />
                </Button>
              </div>
            </div>
          </div>
        </Card>

        <aside className="space-y-4">
          <Card className="overflow-hidden">
            <CardHeader className="py-4">
              <div>
                <CardTitle>Source health</CardTitle>
                <div className="mt-1 text-[11.5px] text-muted">
                  {v?.failing_sources ? `${compact(v.failing_sources)} backing off` : "Feeds syncing normally"}
                </div>
              </div>
              {v?.failing_sources ? <span className="size-1.5 self-center rounded-full bg-critical" /> : <span className="size-1.5 self-center rounded-full bg-ok" />}
            </CardHeader>
            <CardContent className="max-h-[480px] overflow-y-auto p-0">
              {registry.isLoading ? (
                <div className="space-y-2 p-4"><Skeleton className="h-8" /><Skeleton className="h-8" /><Skeleton className="h-8" /></div>
              ) : sortedSources.length === 0 ? (
                <div className="px-4 py-6 text-[12px] text-muted">No sources registered.</div>
              ) : (
                sortedSources.map((source) => (
                  <SourceHealth
                    key={source.id}
                    source={source}
                    active={sources.includes(source.id)}
                    count={sourceCounts[source.id] ?? source.item_count}
                    onToggle={() => toggleSource(source.id)}
                  />
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle>Severity mix</CardTitle>
              <span className="font-mono text-[10.5px] text-muted-2 tabular-nums">{formatNumber(v?.total)}</span>
            </CardHeader>
            <CardContent className="space-y-3">
              {(["critical", "high", "medium", "low"] as const).map((level) => {
                const count = severityCounts[level] ?? 0;
                const share = v?.total ? Math.round((count / v.total) * 100) : 0;
                const bar = level === "critical" ? "bg-critical" : level === "high" ? "bg-high" : level === "medium" ? "bg-medium" : "bg-muted-2";
                return (
                  <div key={level} className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11.5px]">
                      <button
                        type="button"
                        onClick={() => setSeverity(level)}
                        className={cn("capitalize transition-colors hover:text-foreground", severity === level ? "text-foreground" : "text-muted")}
                      >
                        {level}
                      </button>
                      <span className="font-mono text-[10.5px] text-muted-2 tabular-nums">{formatNumber(count)}</span>
                    </div>
                    <div className="h-1 overflow-hidden rounded-full bg-panel-2">
                      <div className={cn("h-full rounded-full", bar)} style={{ width: `${Math.max(share, count > 0 ? 2 : 0)}%` }} />
                    </div>
                  </div>
                );
              })}
            </CardContent>
          </Card>

          <button
            type="button"
            onClick={() => navigate("/cves")}
            className="flex w-full items-center justify-between gap-3 rounded-xl border border-border bg-panel px-4 py-3.5 text-left transition-colors hover:border-border-strong hover:bg-panel"
          >
            <span>
              <span className="block text-[12.5px] font-medium text-foreground">Open CVE catalog</span>
              <span className="mt-0.5 block text-[11px] text-muted">Severity, KEV, and exposure</span>
            </span>
            <ArrowRight className="size-4 shrink-0 text-muted-2" />
          </button>
        </aside>
      </div>

      <div className="flex items-center justify-between gap-3 text-[11px] text-muted-2">
        <span>
          {v?.disabled_sources ? `${compact(v.disabled_sources)} disabled source${v.disabled_sources === 1 ? "" : "s"}` : "All sources enabled"}
        </span>
        <Link to="/cves" className="inline-flex items-center gap-1 transition-colors hover:text-foreground">
          Browse vulnerabilities <ArrowRight className="size-3" />
        </Link>
      </div>
    </div>
  );
}
