import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Copy, ExternalLink, KeyRound, LogOut, Save, Server, Terminal } from "lucide-react";
import { CheckMarkButtonIcon } from "@/components/icons/check-mark-button";
import { toast } from "sonner";
import { api, getApiKey, setApiKey } from "@/lib/api";
import { useActiveOrg, useSignOut } from "@/lib/auth";
import { formatNumber } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { StatusChip } from "@/components/pages/status-chip";
import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

type SettingsSection = "general" | "developer";

function Notice({ tone = "neutral", children }: { tone?: "neutral" | "bad" | "ok"; children: ReactNode }) {
  const cls = tone === "bad"
    ? "border-critical/30 bg-critical/[0.06] text-critical"
    : tone === "ok"
      ? "border-ok/30 bg-ok/[0.06] text-ok"
      : "border-border bg-panel text-muted";
  return <div className={`rounded-lg border px-3.5 py-2.5 text-[12px] leading-relaxed ${cls}`}>{children}</div>;
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="grid gap-1.5">
      <span className="text-[12px] font-medium text-muted">{label}</span>
      {children}
    </label>
  );
}

function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-border/60 py-2 last:border-0">
      <span className="shrink-0 text-[12px] text-muted">{label}</span>
      <span className="min-w-0 break-words text-right font-mono text-[11.5px] leading-relaxed text-foreground">{children}</span>
    </div>
  );
}

function CopyTile({ label, value }: { label: string; value: string }) {
  return (
    <div className="overflow-hidden rounded-lg border border-border">
      <div className="flex items-center justify-between border-b border-border/70 px-3.5 py-2">
        <span className="text-[12px] font-medium text-muted">{label}</span>
        <CopyButton value={value} label="" aria-label={`Copy ${label} command`} />
      </div>
      <code className="block overflow-x-auto px-3.5 py-2.5 font-mono text-[11.5px] text-muted">{value}</code>
    </div>
  );
}

function splitCSV(value: string) {
  return value.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);
}

export function SettingsPage() {
  const [section, setSection] = useState<SettingsSection>("general");
  const [nextKey, setNextKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const schema = useQuery({ queryKey: ["schema"], queryFn: api.schema });
  const stats = useQuery({ queryKey: ["stats"], queryFn: api.stats });
  const signOut = useSignOut();
  const { org } = useActiveOrg();
  const key = getApiKey();
  const masked = key ? `${key.slice(0, 9)}${"•".repeat(Math.max(8, key.length - 13))}${key.slice(-4)}` : "";
  const base = window.location.origin;
  const limits = schema.data?.limits ?? {};
  const limitRows: Array<[string, unknown]> = [
    ["Search limit default", limits.limit_default],
    ["Search limit max", limits.limit_max],
    ["Facet max", limits.facet_max],
    ["Max scan hosts", limits.max_scan_hosts],
  ];
  const mcp = `{
  "mcpServers": {
    "orbitscale": {
      "command": "orbitscale",
      "args": ["mcp", "--server", "${base}", "--key", "orbitscale_..."]
    }
  }
}`;

  async function rotate(e: React.FormEvent) {
    e.preventDefault();
    const k = nextKey.trim();
    if (!k) return;
    setBusy(true); setError("");
    const old = getApiKey();
    setApiKey(k);
    try {
      await api.stats();
      setNextKey("");
      window.location.reload();
    } catch (err) {
      setApiKey(old);
      setError(err instanceof Error ? err.message : "key rejected");
    } finally { setBusy(false); }
  }

  async function openMetrics() {
    try {
      const headers = new Headers();
      const currentKey = getApiKey();
      if (currentKey) headers.set("Authorization", `Bearer ${currentKey}`);
      const res = await fetch("/metrics", { headers, credentials: "same-origin" });
      if (!res.ok) {
        const msg = res.status === 403 ? "Metrics require a global operator key." : `Metrics failed (${res.status})`;
        toast.error(msg);
        return;
      }
      const text = await res.text();
      const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
      window.open(url, "_blank", "noopener,noreferrer");
      window.setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load metrics");
    }
  }

  const tabs: Array<{ value: SettingsSection; label: string }> = [
    { value: "general", label: "General" },
    { value: "developer", label: "Developer" },
  ];

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Settings"
        description="Connection, workspace, and the API surface."
      />

      <div role="tablist" aria-label="Settings sections" className="flex flex-wrap items-center gap-1 border-b border-border">
        {tabs.map((tab) => (
          <button
            key={tab.value}
            type="button"
            role="tab"
            aria-selected={tab.value === section}
            onClick={() => setSection(tab.value)}
            className={
              tab.value === section
                ? "relative -mb-px inline-flex h-10 items-center border-b-2 border-foreground px-3.5 text-[13px] font-medium text-foreground"
                : "relative -mb-px inline-flex h-10 items-center border-b-2 border-transparent px-3.5 text-[13px] text-muted hover:text-foreground"
            }
          >
            {tab.label}
          </button>
        ))}
      </div>

      {section === "general" && (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <div>
                <CardTitle className="text-[15px]">Connection</CardTitle>
                <CardDescription>Browser-local credentials and session context.</CardDescription>
              </div>
              <StatusChip tone="success">Connected</StatusChip>
            </CardHeader>
            <CardContent>
              <div className="grid gap-0.5">
                <KeyValue label="Endpoint">{base}</KeyValue>
                <KeyValue label="Auth">{key ? "API key" : "-"}</KeyValue>
                <KeyValue label="Workspace">{org?.name || "-"}</KeyValue>
                <KeyValue label="API key">{masked || "none"}</KeyValue>
                <KeyValue label="Version">{schema.data?.version || "0.1.0"}</KeyValue>
                <KeyValue label="Indexed hosts">{stats.data?.hosts ?? "-"}</KeyValue>
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                <Button variant="ghost" size="sm" asChild><a href="/v1/schema" target="_blank" rel="noreferrer"><ExternalLink /> Schema</a></Button>
                <Button variant="ghost" size="sm" onClick={() => { void openMetrics(); }}><ExternalLink /> Metrics</Button>
                <Button variant="ghost" size="sm" onClick={() => { void signOut(); }}><LogOut /> Sign out</Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div>
                <CardTitle className="text-[15px]">Rotate API key</CardTitle>
                <CardDescription>The new key is validated before it replaces the session.</CardDescription>
              </div>
              <KeyRound className="size-4 text-muted-2" />
            </CardHeader>
            <CardContent>
              <form onSubmit={rotate} className="space-y-3">
                <Field label="New API key">
                  <Input type="password" value={nextKey} onChange={(e) => setNextKey(e.target.value)} placeholder="64-character API key" autoComplete="off" className="font-mono text-[12.5px]" />
                </Field>
                {error && <Notice tone="bad">{error}</Notice>}
                <Button type="submit" size="sm" disabled={busy || !nextKey.trim()}><Save /> {busy ? "Validating…" : "Replace key"}</Button>
              </form>
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <div>
                <CardTitle className="text-[15px]">Platform guardrails</CardTitle>
                <CardDescription>Read-only server limits exposed by <span className="font-mono">/v1/schema</span>. Per-org quotas are enforced server-side and are not editable here.</CardDescription>
              </div>
              <CheckMarkButtonIcon className="size-4 text-muted-2" />
            </CardHeader>
            <CardContent>
              <div className="grid gap-x-8 md:grid-cols-2">
                {limitRows.map(([label, value]) => (
                  <KeyValue key={label} label={label}>
                    {typeof value === "number" ? formatNumber(value) : value === undefined || value === null ? "not exposed" : String(value)}
                  </KeyValue>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {section === "developer" && (
        <div className="grid gap-4">
          <Card>
            <CardHeader>
              <div>
                <CardTitle className="text-[15px]">MCP bridge</CardTitle>
                <CardDescription>Stdio bridge for Claude Code, Cursor, Codex, and any MCP client.</CardDescription>
              </div>
              <CopyButton value={mcp} label="Copy JSON" />
            </CardHeader>
            <CardContent>
              <pre className="overflow-x-auto rounded-lg border border-border bg-panel p-3.5 font-mono text-[11.5px] leading-relaxed text-foreground">{mcp}</pre>
              <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 text-[12px] text-muted-2">
                <span className="flex items-center gap-1.5"><Terminal className="size-3.5" /> orbitscale mcp</span>
                <span className="flex items-center gap-1.5"><Server className="size-3.5" /> Streamable HTTP /mcp</span>
                <span className="flex items-center gap-1.5"><CheckMarkButtonIcon className="size-3.5" /> Bearer auth</span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div>
                <CardTitle className="text-[15px]">Terminal cheat sheet</CardTitle>
                <CardDescription>The UI is a view over the same API, MCP tools, and CLI.</CardDescription>
              </div>
              <Copy className="size-4 text-muted-2" />
            </CardHeader>
            <CardContent>
              <div className="grid gap-3 md:grid-cols-2">
                {[
                  ["Query", `orbitscale search --q 'vuln:true cve.kev:true'`],
                  ["Scan", `orbitscale scan --target 10.0.0.0/16 --ports top100 --chunk-size 256 --egress-id vpn-de-1`],
                  ["CVE sync", `orbitscale cves sync --days 7 --kev --epss --rematch`],
                  ["Enrich", `orbitscale enrich 192.0.2.10`],
                ].map(([label, cmd]) => <CopyTile key={label} label={label} value={cmd} />)}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
