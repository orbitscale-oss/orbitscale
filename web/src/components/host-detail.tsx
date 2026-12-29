import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { ArrowUpRight, Globe2, Network, Search, ShieldAlert, Terminal } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import { dateTime, cvssTone, relativeTime, truncate } from "@/lib/format";
import type { Host, Service } from "@/lib/types";
import { Badge, SeverityBadge } from "./ui/badge";
import { Button } from "./ui/button";
import { Skeleton } from "./ui/skeleton";
import { CopyButton } from "./copy-button";
import { EmptyState } from "./empty-state";

function ServiceCard({ svc }: { svc: Service }) {
  return (
    <article className="overflow-hidden rounded-[5px] border border-border bg-panel">
      <div className="flex flex-wrap items-start justify-between gap-3 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[20px] leading-none tracking-[-0.03em] text-foreground">{svc.port}</span>
          <Badge variant="muted">{svc.transport || "tcp"}</Badge>
          {svc.protocol && <Badge variant="outline">{svc.protocol}</Badge>}
          {svc.cve_has_kev && <Badge variant="kev">KEV</Badge>}
          {svc.cve_count ? (
            <Badge variant="critical">
              {svc.cve_count} CVE{svc.cve_count === 1 ? "" : "s"}
            </Badge>
          ) : null}
        </div>
        <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-2">
          confidence {svc.confidence ?? 0}
        </span>
      </div>

      <div className="grid gap-x-6 gap-y-2 px-4 py-3 text-[11px] sm:grid-cols-2">
        {[
          ["product", svc.product || "-"],
          ["version", svc.version || "-"],
          ["source", svc.source || "-"],
          ["last seen", relativeTime(svc.last_seen)],
        ].map(([k, v]) => (
          <div key={k} className="flex gap-2">
            <span className="w-16 shrink-0 text-muted-2">{k}</span>
            <span className="truncate font-mono text-foreground">{v}</span>
          </div>
        ))}
      </div>

      {svc.cves && svc.cves.length > 0 && (
        <div className="space-y-1.5 px-4 py-3">
          <div className="micro mb-2 text-muted-2">matching vulnerabilities</div>
          {svc.cves.map((c) => (
            <Link
              key={c.id}
              to={`/cves/${encodeURIComponent(c.id)}`}
              className="flex w-full flex-wrap items-center gap-2 rounded-[5px] border border-border px-2.5 py-1.5 text-left transition-colors hover:border-border-strong hover:bg-panel"
            >
              <ShieldAlert className="size-3 text-critical" />
              <span className="font-mono text-[11px] text-foreground">{c.id}</span>
              <SeverityBadge severity={c.severity} />
              {c.kev && <Badge variant="kev">KEV</Badge>}
              <span className={`ml-auto font-mono text-[10px] ${cvssTone(c.cvss)}`}>CVSS {c.cvss?.toFixed(1) ?? "-"}</span>
              <span className="font-mono text-[9px] text-muted-2">EPSS {((c.epss ?? 0) * 100).toFixed(1)}%</span>
            </Link>
          ))}
        </div>
      )}

      {(svc.tls || svc.http || svc.ssh) && (
        <div className="space-y-2 px-4 py-3 text-[11px]">
          {svc.tls && (
            <div className="rounded-[5px] border border-border bg-panel p-3">
              <div className="mb-1.5 flex items-center gap-1.5 text-muted-2"><ShieldAlert className="size-3" /> TLS</div>
              <div className="grid gap-1.5 font-mono text-[10px] text-muted sm:grid-cols-2">
                <span>CN {svc.tls.subject_cn || "-"}</span>
                <span>issuer {svc.tls.issuer_cn || "-"}</span>
                <span>{svc.tls.version || "-"} / {svc.tls.cipher || "-"}</span>
                <span>expires {svc.tls.not_after ? dateTime(svc.tls.not_after) : "-"}</span>
                <span className={svc.tls.expired ? "text-critical" : ""}>{svc.tls.expired ? "EXPIRED" : "valid"} {svc.tls.self_signed ? "/ self-signed" : ""}</span>
                <span>sha256 {truncate(svc.tls.sha256, 24)}</span>
              </div>
            </div>
          )}
          {svc.http && (
            <div className="rounded-[5px] border border-border bg-panel p-3">
              <div className="mb-1.5 flex items-center gap-1.5 text-muted-2"><Globe2 className="size-3" /> HTTP</div>
              <div className="font-mono text-[10px] text-muted">
                <span className="text-foreground">{svc.http.status || "-"}</span> {svc.http.title || svc.http.server || "-"}
              </div>
              {svc.http.server && <div className="mt-1 font-mono text-[10px] text-muted-2">server {svc.http.server}</div>}
              {svc.http.body_preview && <p className="mt-2 line-clamp-3 text-[11px] leading-relaxed text-muted">{truncate(svc.http.body_preview, 220)}</p>}
            </div>
          )}
          {svc.ssh && (
            <div className="rounded-[5px] border border-border bg-panel p-3">
              <div className="mb-1.5 flex items-center gap-1.5 text-muted-2"><Terminal className="size-3" /> SSH</div>
              <div className="font-mono text-[10px] text-muted">{svc.ssh.product || "-"} {svc.ssh.version || ""} {svc.ssh.os ? `// ${svc.ssh.os}` : ""}</div>
              {svc.ssh.banner && <div className="mt-1 break-all font-mono text-[10px] text-muted-2">{truncate(svc.ssh.banner, 180)}</div>}
              {svc.ssh.hassh && <div className="mt-1 break-all font-mono text-[9px] text-muted-2">hassh {svc.ssh.hassh}</div>}
            </div>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5 font-mono text-[9px] text-muted-2">
        {svc.jarm && <span className="break-all">jarm {svc.jarm}</span>}
        {svc.hassh && <span className="break-all">hassh {svc.hassh}</span>}
        {svc.favicon_hash != null && <span>favicon {svc.favicon_hash}</span>}
        {svc.cpe && <span className="break-all">cpe {svc.cpe}</span>}
      </div>

    </article>
  );
}

export function HostDetail({ ip }: { ip: string }) {
  const [showRaw, setShowRaw] = useState(false);
  const q = useQuery({ queryKey: ["host", ip], queryFn: () => api.host(ip), enabled: !!ip });
  const host: Host | undefined = q.data;

  return (
    <div className="space-y-6 fade-in">
      <div className="pb-5">
        <div className="mb-2 font-mono text-[9px] uppercase tracking-[0.2em] text-muted-2">host intelligence / live record</div>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="min-w-0">
            <h1 className="font-mono text-[27px] font-medium leading-none tracking-[-0.04em] text-foreground sm:text-[34px]">{ip}</h1>
            <p className="mt-2 truncate font-mono text-[11px] text-muted">
              {host?.hostnames?.length ? host.hostnames.join(" · ") : "no hostnames"}
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              {host?.cve_has_kev && <Badge variant="kev">KEV exposed</Badge>}
              {host?.cve_count ? <Badge variant="critical">{host.cve_count} {host.cve_count === 1 ? "CVE" : "CVEs"}</Badge> : null}
              {host?.country && <Badge variant="muted">{host.country}{host.city ? ` / ${host.city}` : ""}</Badge>}
              {host?.asn && <Badge variant="muted">AS{host.asn}</Badge>}
              {host?.os && <Badge variant="outline">{host.os}</Badge>}
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            <CopyButton value={ip} label="copy ip" />
            <Button asChild variant="outline" size="sm">
              <Link to={`/search?q=${encodeURIComponent(`ip:${ip}`)}`}><Search /> search host</Link>
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setShowRaw((v) => !v)}>
              {showRaw ? "raw off" : "raw on"}
            </Button>
          </div>
        </div>
      </div>

      {q.isLoading ? (
        <div className="space-y-3"><Skeleton className="h-20" /><Skeleton className="h-32" /><Skeleton className="h-56" /></div>
      ) : q.isError ? (
        <EmptyState title="failed to load host" description={String(q.error)} />
      ) : !host ? (
        <EmptyState title="no host" />
      ) : (
        <>
          <div className="grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4">
            {[
              ["cves", host.cve_count ?? 0],
              ["max cvss", host.cve_max_cvss?.toFixed(1) ?? "-"],
              ["country", host.country || "-"],
              ["asn", host.asn ? `AS${host.asn}` : "-"],
            ].map(([k, v]) => (
              <div key={String(k)} className="bg-panel px-4 py-3.5">
                <div className="micro text-muted-2">{k}</div>
                <div className={`mt-2 font-mono text-[18px] leading-none ${k === "max cvss" ? cvssTone(host.cve_max_cvss) : "text-foreground"}`}>{String(v)}</div>
              </div>
            ))}
          </div>

          <div className="grid gap-px border border-border bg-border sm:grid-cols-2 lg:grid-cols-4">
            {[
              { label: "organisation", value: host.org || host.as_name || "-", icon: Network },
              { label: "location", value: [host.city, host.region, host.country_name].filter(Boolean).join(", ") || host.country || "-", icon: Globe2 },
              { label: "first seen", value: dateTime(host.first_seen), icon: null },
              { label: "last seen", value: dateTime(host.last_seen), icon: null },
            ].map(({ label, value, icon: Icon }) => (
              <div key={label} className="bg-panel px-4 py-3">
                <div className="flex items-center justify-between">
                  <span className="micro text-muted-2">{label}</span>
                  {Icon ? <Icon className="size-3 text-muted-2" /> : null}
                </div>
                <div className="mt-2 truncate font-mono text-[11px] text-foreground">{value}</div>
              </div>
            ))}
          </div>

          {host.tags && host.tags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="micro text-muted-2">tags</span>
              {host.tags.map((t) => <Badge key={t} variant="muted">{t}</Badge>)}
            </div>
          )}

          {showRaw && (
            <div className="border border-border bg-panel">
              <div className="px-4 py-2"><span className="micro text-muted-2">raw record</span></div>
              <pre className="max-h-96 overflow-auto p-4 font-mono text-[10px] leading-relaxed text-muted">{JSON.stringify(host, null, 2)}</pre>
            </div>
          )}

          <div>
            <div className="mb-3 flex items-center justify-between pb-2">
              <div>
                <span className="micro text-muted-2">open services</span>
                <span className="ml-2 font-mono text-[11px] text-foreground">{host.services?.length ?? 0}</span>
              </div>
              <Link to={`/search?q=${encodeURIComponent(`ip:${ip}`)}`} className="inline-flex items-center gap-1 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-2 transition-colors hover:text-foreground">
                open in search <ArrowUpRight className="size-3" />
              </Link>
            </div>
            {host.services?.length ? (
              <div className={host.services.length > 1 ? "grid gap-4 xl:grid-cols-2" : "grid gap-4"}>
                {host.services.map((svc) => <ServiceCard key={`${svc.port}-${svc.transport}`} svc={svc} />)}
              </div>
            ) : (
              <EmptyState title="no services" description="This host has no open services in the current index." />
            )}
          </div>
        </>
      )}
    </div>
  );
}
