import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Check, Globe2, Loader2, Plus } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { SESSION_KEY, useActiveOrg, useSession } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { relativeTime } from "@/lib/format";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { StatusChip } from "@/components/pages/status-chip";

const STEPS = [
  { key: "org", label: "Workspace", desc: "Name your organisation" },
  { key: "domain", label: "Domain", desc: "Add the apex domain to watch" },
] as const;

function domainLooksValid(value: string) {
  const d = value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/\.$/, "");
  return /^(?=.{1,253}$)(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d) && !d.includes("..");
}

function StepRail({ current }: { current: number }) {
  const step = Math.min(current + 1, STEPS.length);
  return (
    <div className="rounded-xl border border-border bg-panel p-4">
      <div className="flex items-center justify-between gap-3">
        <span className="text-[12px] font-medium text-muted">Setup progress</span>
        <span className="text-[11.5px] text-muted-2">Step {step} of {STEPS.length}</span>
      </div>
      <Progress value={(step / STEPS.length) * 100} className="mt-3" />
      <ol className="mt-4 space-y-1" aria-label="Setup progress">
        {STEPS.map((s, i) => {
          const state = i < current ? "done" : i === current ? "active" : "todo";
          return (
            <li key={s.key} aria-current={state === "active" ? "step" : undefined} className={cn("flex items-start gap-3 rounded-lg px-2.5 py-2.5", state === "active" && "bg-panel-2")}>
              <span className={cn(
                "mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border text-[11px] font-medium",
                state === "done" ? "border-ok/30 bg-ok/[0.1] text-ok"
                  : state === "active" ? "border-foreground/40 bg-panel-2 text-foreground"
                    : "border-border text-muted-2",
              )}>
                {state === "done" ? <Check className="size-3.5" /> : i + 1}
              </span>
              <div className="min-w-0">
                <div className={cn("text-[12.5px] font-medium", state === "todo" ? "text-muted-2" : "text-foreground")}>{s.label}</div>
                <div className="mt-0.5 text-[11.5px] leading-snug text-muted-2">{s.desc}</div>
              </div>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

export function OnboardingPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const session = useSession();
  const { org } = useActiveOrg();
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: api.orgs, retry: false });
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false, enabled: Boolean(org || orgs.data?.length) });

  const [orgName, setOrgName] = useState("");
  const [domain, setDomain] = useState("");
  const [domainError, setDomainError] = useState("");
  const scopeList = useMemo(
    () => [...(scopes.data || [])].sort((a, b) => (b.created_at || "").localeCompare(a.created_at || "")),
    [scopes.data],
  );
  const hasOrg = Boolean(org || (orgs.data?.length ?? 0));
  const current = hasOrg ? 1 : 0;

  const createOrg = useMutation({
    mutationFn: (name: string) => api.createOrg(name),
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["orgs"] });
      await queryClient.invalidateQueries({ queryKey: SESSION_KEY });
      if (created?.name) toast.success(`Created ${created.name}`);
    },
  });

  const createScope = useMutation({
    mutationFn: (value: string) => api.createScope(value),
    onSuccess: async (created) => {
      setDomain("");
      setDomainError("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["scopes"] }),
        queryClient.invalidateQueries({ queryKey: ["orgs"] }),
      ]);
      toast.success(created?.domain ? `${created.domain} added` : "Domain added");
    },
  });

  useEffect(() => {
    if (domainError) setDomainError("");
  }, [domain]); // clear stale validation when typing

  async function submitOrg(e: React.FormEvent) {
    e.preventDefault();
    if (!orgName.trim()) return;
    try {
      await createOrg.mutateAsync(orgName.trim());
      setOrgName("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not create the workspace");
    }
  }

  async function submitDomain(e: React.FormEvent) {
    e.preventDefault();
    const value = domain.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!domainLooksValid(value)) {
      setDomainError("Enter an apex domain such as acme.com.");
      return;
    }
    setDomainError("");
    try {
      await createScope.mutateAsync(value);
    } catch (err) {
      setDomainError(err instanceof Error ? err.message : "Could not add the domain");
    }
  }

  const loading = session.isLoading || (orgs.isLoading && !orgs.data);

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Add domain"
        description="Add an apex domain to your workspace."
        actions={<Button variant="outline" size="sm" onClick={() => navigate("/ops")}>Dashboard <ArrowRight /></Button>}
      />

      {loading ? (
        <div className="grid gap-5 lg:grid-cols-[240px_minmax(0,1fr)]">
          <Skeleton className="h-64 rounded-xl" />
          <Skeleton className="h-80 rounded-xl" />
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[240px_minmax(0,1fr)]">
          <StepRail current={current} />
          <div className="min-w-0 space-y-5">
            {orgs.isError && <ErrorPanel error={orgs.error} />}
            {scopes.isError && <ErrorPanel error={scopes.error} />}

            {!hasOrg && (
              <Card>
                <CardHeader>
                  <div><CardTitle className="text-[14px]">Create workspace</CardTitle></div>
                </CardHeader>
                <CardContent>
                  <form onSubmit={submitOrg} className="max-w-lg space-y-4">
                    <div className="space-y-2">
                      <label className="block text-[12px] font-medium text-muted" htmlFor="org-name">Workspace name</label>
                      <Input id="org-name" value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Acme" autoFocus required className="h-10 font-sans text-[13px]" />
                    </div>
                    <Button type="submit" size="sm" disabled={createOrg.isPending || !orgName.trim()}>
                      {createOrg.isPending ? <><Loader2 className="animate-spin" /> Creating…</> : <>Create workspace <ArrowRight /></>}
                    </Button>
                    {createOrg.isError && <ErrorPanel error={createOrg.error} />}
                  </form>
                </CardContent>
              </Card>
            )}

            {hasOrg && (
              <Card>
                <CardHeader>
                  <div>
                    <CardTitle className="text-[14px]">Add a domain</CardTitle>
                    <CardDescription>Use the apex domain, for example acme.com.</CardDescription>
                  </div>
                  <Globe2 className="size-4 text-muted" />
                </CardHeader>
                <CardContent>
                  <form onSubmit={submitDomain} className="max-w-lg space-y-4">
                    <div className="space-y-2">
                      <label className="block text-[12px] font-medium text-muted" htmlFor="domain">Apex domain</label>
                      <Input id="domain" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="acme.com" autoFocus autoComplete="off" spellCheck={false} inputMode="url" className="h-10 font-sans text-[13px]" />
                    </div>
                    {domainError && <div role="alert" className="rounded-lg border border-critical/25 bg-critical/[0.06] px-3.5 py-2.5 text-[12px] text-critical">{domainError}</div>}
                    <Button type="submit" size="sm" disabled={createScope.isPending || !domain.trim()}>
                      {createScope.isPending ? <><Loader2 className="animate-spin" /> Adding…</> : <><Plus /> Add domain</>}
                    </Button>
                    {createScope.isError && <ErrorPanel error={createScope.error} />}
                  </form>
                </CardContent>
              </Card>
            )}

            {hasOrg && scopeList.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-[13px]">Domains</CardTitle>
                  <span className="font-mono text-[10px] text-muted-2">{scopeList.length}</span>
                </CardHeader>
                <CardContent className="p-0">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Domain</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Added</TableHead>
                        <TableHead className="text-right">Dashboard</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {scopeList.map((scope) => (
                        <TableRow key={scope.id}>
                          <TableCell className="font-mono text-[11.5px] text-foreground">{scope.domain}</TableCell>
                          <TableCell><StatusChip tone={scope.status === "verified" ? "success" : scope.status === "revoked" ? "danger" : "neutral"}>{scope.status || "pending"}</StatusChip></TableCell>
                          <TableCell className="text-[10.5px] text-muted-2">{relativeTime(scope.created_at)}</TableCell>
                          <TableCell className="text-right">
                            <Button variant="ghost" size="sm" asChild><Link to="/ops">Open</Link></Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </Card>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
