import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import {
  ArrowRight, ArrowUpRight, Bug, CalendarDays, Copy, ExternalLink, Link2, Tag,
} from "lucide-react";
import { api } from "@/lib/api";
import { cvssTone, dateTime, relativeTime } from "@/lib/format";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { CopyButton } from "@/components/copy-button";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

const chipBadge = "normal-case tracking-normal text-[11px] px-2 py-1";

function safeExternal(url?: string) {
  if (!url || !/^https?:\/\//i.test(url)) return undefined;
  return url;
}

function DetailRow({ label, value, mono }: { label: string; value?: string; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4">
      <dt className="shrink-0 text-[11.5px] text-muted-2">{label}</dt>
      <dd className={cn("min-w-0 break-words text-right text-[12px] text-foreground", mono && "font-mono text-[11px]")}>
        {value || "-"}
      </dd>
    </div>
  );
}

export function IntelDetailPage() {
  const { id = "" } = useParams();
  const q = useQuery({ queryKey: ["intel", "item", id], queryFn: () => api.intelItem(id), enabled: Boolean(id), retry: false });
  const item = q.data;
  const href = safeExternal(item?.url);

  return (
    <div className="space-y-6 fade-in">
      {q.isLoading ? (
        <div className="space-y-4">
          <Skeleton className="h-52 rounded-xl" />
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
            <Skeleton className="h-72 rounded-xl" />
            <Skeleton className="h-72 rounded-xl" />
          </div>
        </div>
      ) : q.isError ? (
        <ErrorPanel error={q.error} />
      ) : !item ? (
        <EmptyState title="Intel item not found" description="The item may have been merged or removed from the feed." />
      ) : (
        <>
          <Card className="overflow-hidden">
            <div className="flex flex-col gap-5 p-5 sm:p-6 lg:flex-row lg:items-start lg:justify-between">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-muted-2">
                  <span className="size-1.5 rounded-full bg-ok" />
                  <span>Security intelligence</span>
                  <span className="text-border-strong">/</span>
                  <span className="text-muted">{item.source}</span>
                  {item.merged_into ? <Badge variant="muted" className={chipBadge}>Merged record</Badge> : null}
                </div>

                <h1 className="mt-2.5 max-w-4xl text-[24px] font-semibold leading-[1.15] tracking-[-0.035em] text-foreground sm:text-[27px]">
                  {item.title}
                </h1>

                <div className="mt-3.5 flex flex-wrap items-center gap-2">
                  {item.severity ? <SeverityBadge severity={item.severity} className={chipBadge} /> : null}
                  {item.exploit_available ? <Badge variant="high" className={chipBadge}>Exploit available</Badge> : null}
                  {item.cvss ? (
                    <span className={cn("inline-flex items-center rounded-md border border-border px-2 py-1 font-mono text-[11px] leading-none", cvssTone(item.cvss))}>
                      CVSS {item.cvss.toFixed(1)}
                    </span>
                  ) : null}
                  {item.cve_ids.length > 0 ? <Badge variant="outline" className={chipBadge}>{item.cve_ids.length} CVE{item.cve_ids.length === 1 ? "" : "s"}</Badge> : null}
                </div>

                <div className="mt-3.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-muted-2">
                  <span title={dateTime(item.published || item.first_seen)}>
                    Published {dateTime(item.published || item.first_seen).slice(0, 10)}
                  </span>
                  <span className="hidden size-1 rounded-full bg-border-strong sm:inline-block" />
                  <span>{relativeTime(item.published || item.first_seen)}</span>
                  {item.author ? <><span className="hidden size-1 rounded-full bg-border-strong sm:inline-block" /><span>{item.author}</span></> : null}
                </div>
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-2">
                {href ? <CopyButton value={href} label="Copy source" className="text-muted" /> : null}
                {href ? (
                  <Button asChild variant="outline" size="sm">
                    <a href={href} target="_blank" rel="noopener noreferrer">Read source <ExternalLink /></a>
                  </Button>
                ) : null}
              </div>
            </div>
          </Card>

          {item.merged_into ? (
            <Link
              to={`/intel/${encodeURIComponent(item.merged_into)}`}
              className="flex items-center justify-between gap-3 rounded-xl border border-border bg-panel px-4 py-3 text-[12px] text-muted transition-colors hover:border-border-strong hover:text-foreground"
            >
              <span className="flex items-center gap-2"><Link2 className="size-4 text-muted-2" /> This item has been merged into a canonical record.</span>
              <span className="inline-flex shrink-0 items-center gap-1 text-foreground">Open record <ArrowRight className="size-3.5" /></span>
            </Link>
          ) : null}

          <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_320px]">
            <div className="min-w-0 space-y-5">
              <Card>
                <CardHeader className="border-b border-border py-4">
                  <div>
                    <CardTitle>Summary</CardTitle>
                    <div className="mt-1 text-[11.5px] text-muted">As published by the source</div>
                  </div>
                </CardHeader>
                <CardContent className="px-5 py-5">
                  {item.summary ? (
                    <p className="max-w-4xl whitespace-pre-line text-[13.5px] leading-7 text-foreground/90">{item.summary}</p>
                  ) : (
                    <p className="text-[12.5px] text-muted">No summary was published by the source.</p>
                  )}
                </CardContent>
              </Card>

              {item.refs.length > 0 ? (
                <Card className="overflow-hidden">
                  <CardHeader className="border-b border-border py-4">
                    <div>
                      <CardTitle>References</CardTitle>
                      <div className="mt-1 text-[11.5px] text-muted">{item.refs.length} linked {item.refs.length === 1 ? "resource" : "resources"}</div>
                    </div>
                  </CardHeader>
                  <CardContent className="p-0">
                    {item.refs.map((ref) => {
                      const refHref = safeExternal(ref.url);
                      const body = (
                        <>
                          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-panel-2 text-muted-2">
                            <ArrowUpRight className="size-4" />
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[12.5px] text-foreground">{ref.title || ref.url}</span>
                            {ref.title ? <span className="mt-0.5 block truncate font-mono text-[10.5px] text-muted-2">{ref.url}</span> : null}
                          </span>
                          {ref.tags && ref.tags.length > 0 ? (
                            <span className="hidden shrink-0 items-center gap-1 sm:flex">
                              {ref.tags.slice(0, 2).map((tag) => <Badge key={tag} variant="muted" className="normal-case tracking-normal text-[10px] px-1.5 py-0.5">{tag}</Badge>)}
                            </span>
                          ) : null}
                        </>
                      );
                      return refHref ? (
                        <a
                          key={ref.url}
                          href={refHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="flex items-center gap-3 border-b border-border/60 px-5 py-3 transition-colors last:border-0 hover:bg-panel"
                        >
                          {body}
                        </a>
                      ) : (
                        <div key={ref.url} className="flex items-center gap-3 border-b border-border/60 px-5 py-3 last:border-0">
                          {body}
                        </div>
                      );
                    })}
                  </CardContent>
                </Card>
              ) : null}

              {item.related && item.related.length > 0 ? (
                <Card className="overflow-hidden">
                  <CardHeader className="border-b border-border py-4">
                    <div>
                      <CardTitle>Cross-source duplicates</CardTitle>
                      <div className="mt-1 text-[11.5px] text-muted">The same disclosure covered by other sources</div>
                    </div>
                  </CardHeader>
                  <CardContent className="p-0">
                    {item.related.map((rel) => (
                      <Link
                        key={rel.id}
                        to={`/intel/${encodeURIComponent(rel.id)}`}
                        className="group flex items-start gap-3 border-b border-border/60 px-5 py-3.5 transition-colors last:border-0 hover:bg-panel"
                      >
                        <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-panel-2 text-muted-2">
                          <Copy className="size-4" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-2">
                            <Badge variant="muted" className={chipBadge}>{rel.source}</Badge>
                            <span className="text-[11px] text-muted-2">{dateTime(rel.published).slice(0, 10)}</span>
                          </span>
                          <span className="mt-1 block text-[12.5px] leading-5 text-foreground/90">{rel.title}</span>
                        </span>
                        <ArrowRight className="mt-1 size-3.5 shrink-0 text-muted-2 transition-transform group-hover:translate-x-0.5" />
                      </Link>
                    ))}
                  </CardContent>
                </Card>
              ) : null}
            </div>

            <aside className="min-w-0 space-y-4 lg:sticky lg:top-20">
              {item.cve_ids.length > 0 ? (
                <Card className="overflow-hidden">
                  <CardHeader className="border-b border-border py-4">
                    <div>
                      <CardTitle>Linked CVEs</CardTitle>
                      <div className="mt-1 text-[11.5px] text-muted">{item.catalog_cves?.length ?? 0} in the catalog</div>
                    </div>
                    <Bug className="size-4 text-muted-2" />
                  </CardHeader>
                  <CardContent className="p-0">
                    {item.cve_ids.map((cve) => {
                      const catalogued = item.catalog_cves?.includes(cve);
                      return (
                        <Link
                          key={cve}
                          to={`/cves/${encodeURIComponent(cve)}`}
                          className="group flex items-center gap-2.5 border-b border-border/60 px-4 py-2.5 transition-colors last:border-0 hover:bg-panel"
                        >
                          <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-foreground">{cve}</span>
                          {catalogued ? (
                            <Badge variant="ok" className="normal-case tracking-normal text-[10px] px-1.5 py-0.5">Catalog</Badge>
                          ) : (
                            <span className="text-[10.5px] text-muted-2">Uncatalogued</span>
                          )}
                          <ArrowUpRight className="size-3 text-muted-2 opacity-0 transition-opacity group-hover:opacity-100" />
                        </Link>
                      );
                    })}
                  </CardContent>
                </Card>
              ) : null}

              {item.tags.length > 0 ? (
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle>Tags</CardTitle>
                    <Tag className="size-4 text-muted-2" />
                  </CardHeader>
                  <CardContent className="flex flex-wrap gap-1.5">
                    {item.tags.map((tag) => (
                      <Badge key={tag} variant="muted" className="normal-case tracking-normal text-[11px] px-2 py-1">{tag}</Badge>
                    ))}
                  </CardContent>
                </Card>
              ) : null}

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle>Record</CardTitle>
                  <CalendarDays className="size-4 text-muted-2" />
                </CardHeader>
                <CardContent>
                  <dl className="space-y-3">
                    <DetailRow label="Source" value={item.source} />
                    {item.author ? <DetailRow label="Author" value={item.author} /> : null}
                    {item.source_id ? <DetailRow label="Source ID" value={item.source_id} mono /> : null}
                    <DetailRow label="Published" value={dateTime(item.published).slice(0, 10)} />
                    <DetailRow label="First seen" value={dateTime(item.first_seen).slice(0, 10)} />
                    <DetailRow label="Last seen" value={dateTime(item.last_seen).slice(0, 10)} />
                    <DetailRow label="Modified" value={dateTime(item.modified).slice(0, 10)} />
                  </dl>
                </CardContent>
              </Card>
            </aside>
          </div>
        </>
      )}
    </div>
  );
}
