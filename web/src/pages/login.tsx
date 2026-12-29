import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Loader2 } from "lucide-react";
import { api, clearApiKey, setActiveOrgID, setApiKey } from "@/lib/api";
import { SESSION_KEY } from "@/lib/auth";
import type { Org } from "@/lib/types";
import { OrbitscaleLogotype } from "@/components/brand";
import { StatusChip } from "@/components/pages/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export function Login({ onApiKey }: { onApiKey: (key: string) => void }) {
  const queryClient = useQueryClient();
  const [key, setKeyValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [health, setHealth] = useState<{ status?: string; version?: string; database?: string } | null>(null);

  useEffect(() => {
    fetch("/v1/health").then((r) => r.json()).then(setHealth).catch(() => null);
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const value = key.trim();
    if (!value) return;
    setBusy(true);
    setError("");
    setOrgs([]);
    setApiKey(value);
    try {
      const session = await api.session();
      if (!session?.authenticated) throw new Error("This API key was rejected.");
      const available = session.orgs ?? [];
      if (available.length > 1) {
        setOrgs(available);
        return;
      }
      const orgID = available[0]?.id || "";
      if (orgID) setActiveOrgID(orgID);
      await queryClient.invalidateQueries({ queryKey: SESSION_KEY });
      onApiKey(value);
    } catch (err) {
      clearApiKey();
      setOrgs([]);
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setBusy(false);
    }
  }

  async function selectOrg(orgID: string) {
    setActiveOrgID(orgID);
    setOrgs([]);
    setError("");
    await queryClient.invalidateQueries({ queryKey: SESSION_KEY });
    onApiKey(key.trim());
  }

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <header className="flex h-16 items-center justify-between border-b border-border px-5 sm:px-8">
        <OrbitscaleLogotype className="text-[#f1efe8]" />
        <div className="flex items-center gap-2.5">
          <StatusChip tone={health?.status === "ok" ? "success" : "neutral"} dot>{health?.status || "Checking"}</StatusChip>
          <span className="hidden text-[11.5px] text-muted-2 sm:inline">DB {health?.database || "-"}</span>
          <span className="text-[11.5px] text-muted-2">v{health?.version || "0.1.0"}</span>
        </div>
      </header>

      <main className="flex flex-1 items-center justify-center px-5 py-10">
        <div className="w-full max-w-[440px]">
          <div className="mb-5 text-center">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-[#008efa]">API key access</div>
            <h1 className="mt-2 text-[28px] font-normal leading-[1.1] tracking-[-0.03em] text-foreground">Sign in to Orbitscale</h1>
            <p className="mt-2 text-[12.5px] text-muted">Paste a workspace or operator key to continue.</p>
          </div>
          <div className="rounded-[16px] border border-border bg-panel p-6 shadow-[0_1px_0_rgba(255,255,255,0.04),0_24px_64px_rgba(0,0,0,0.5)] sm:p-8">
            {orgs.length > 0 ? (
              <div className="space-y-2" role="group" aria-label="Choose workspace">
                <div className="text-[11.5px] text-muted-2">This key can access multiple workspaces.</div>
                {orgs.map((candidate) => (
                  <button
                    key={candidate.id}
                    type="button"
                    onClick={() => { void selectOrg(candidate.id); }}
                    className="flex w-full items-center justify-between gap-3 rounded-[10px] border border-border bg-panel px-3 py-2.5 text-left transition-colors hover:border-border-strong hover:bg-panel-2"
                  >
                    <span className="min-w-0 truncate text-[12.5px] text-foreground">{candidate.name}</span>
                    <span className="shrink-0 text-[11px] text-muted-2">{candidate.slug || "Workspace"}</span>
                  </button>
                ))}
                <Button type="button" variant="ghost" size="sm" onClick={() => { setOrgs([]); setError(""); }}>
                  Use a different key
                </Button>
              </div>
            ) : (
              <form onSubmit={submit} className="space-y-4">
                <div className="space-y-2">
                  <label className="block text-[12px] font-medium text-muted" htmlFor="key">API key</label>
                  <Input
                    id="key"
                    type="password"
                    autoFocus
                    value={key}
                    onChange={(e) => setKeyValue(e.target.value)}
                    placeholder="64-character API key"
                    autoComplete="off"
                    spellCheck={false}
                    className="h-11 font-mono text-[12.5px]"
                    required
                  />
                </div>
                <Button type="submit" variant="default" className="w-full" size="lg" disabled={busy || !key.trim()}>
                  {busy ? <><Loader2 className="animate-spin" /> Connecting…</> : <>Connect with API key <ArrowRight /></>}
                </Button>
                {error && <div role="alert" className="border border-critical/25 bg-critical/[0.06] px-3.5 py-3 text-[12px] leading-relaxed text-critical">{error}</div>}
              </form>
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
