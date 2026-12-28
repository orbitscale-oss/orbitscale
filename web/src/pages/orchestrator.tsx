import { useMemo } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Workflow } from "lucide-react";
import { api, orchestratorApi } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { humanizeOrchestratorValue, orchestratorFrameworkLabel } from "@/lib/orchestrator";
import type { Scope } from "@/lib/types";
import { BranchIcon } from "@/components/icons/branch";
import { CheckMarkButtonIcon } from "@/components/icons/check-mark-button";
import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusChip, type ChipTone } from "@/components/pages/status-chip";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const options = [
  {
    href: "/ops/orchestrator/validate",
    icon: CheckMarkButtonIcon,
    title: "Validate findings",
    description: "Pick an authorized scope and live-validate the findings already produced by your framework tasks.",
    steps: [
      "Select a verified scope (or all scopes)",
      "Optionally add a validation goal",
      "Reproduce every finding live and record the verdict",
    ],
    tag: "Existing findings",
  },
  {
    href: "/ops/orchestrator/chains",
    icon: BranchIcon,
    title: "Evaluate chains",
    description: "Scan all framework traces for the selected scope, build the evidence graph, and evaluate multi-step attack chains.",
    steps: [
      "Pick an authorized scope",
      "Read every framework trace and finding",
      "Evaluate directional chains and rank by impact",
    ],
    tag: "Trace chaining",
  },
  {
    href: "/ops/orchestrator/orchestrate",
    icon: Workflow,
    title: "Orchestrate frameworks",
    description: "Select frameworks and prompts, launch scans on all of them together, then optionally validate the results automatically.",
    steps: [
      "Choose a verified scope and the frameworks to run",
      "Give each selected framework a prompt",
      "Start the scans and optionally queue live validation when they finish",
    ],
    tag: "Scans + validation",
  },
];

function orchestrationTone(status: string): ChipTone {
  switch (status.toLowerCase()) {
    case "completed": return "success";
    case "validating": return "info";
    case "failed": return "danger";
    default: return "warning";
  }
}

export function OrchestratorPage() {
  const navigate = useNavigate();
  const scopes = useQuery({ queryKey: ["scopes"], queryFn: api.scopes, retry: false });
  const orchestrationsQuery = useQuery({
    queryKey: ["orchestrator-orchestrations"],
    queryFn: orchestratorApi.orchestrations,
    retry: false,
    refetchInterval: (query) => {
      const items = query.state.data ?? [];
      return items.some((item) => item.status === "waiting" || item.status === "validating") ? 5000 : false;
    },
  });

  const scopeByID = useMemo(() => {
    const map = new Map<string, Scope>();
    for (const s of scopes.data ?? []) map.set(s.id, s);
    return map;
  }, [scopes.data]);

  const orchestrations = orchestrationsQuery.data ?? [];

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        eyebrow="Cross-framework harness"
        title="Orchestrator"
        description="Choose how to run the orchestrator. All workflows stay scoped to targets you select."
      />

      <div className="grid gap-4 md:grid-cols-3">
        {options.map((option) => {
          const Icon = option.icon;
          return (
            <Link key={option.href} to={option.href} className="group block focus-visible:outline-none">
              <Card className="flex h-full flex-col transition-colors group-hover:border-border-strong group-focus-visible:border-border-strong">
                <CardHeader className="items-start">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-[9px] border border-border bg-panel-2 text-muted">
                      <Icon className="size-4" />
                    </span>
                    <div className="min-w-0">
                      <CardTitle className="text-[15px]">{option.title}</CardTitle>
                      <CardDescription>{option.description}</CardDescription>
                    </div>
                  </div>
                  <ArrowRight className="mt-1 size-4 shrink-0 text-muted-2 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground" />
                </CardHeader>
                <CardContent className="mt-auto space-y-4">
                  <div className="space-y-2 rounded-[9px] border border-border bg-panel-2/30 px-3.5 py-3">
                    {option.steps.map((step, index) => (
                      <div key={step} className="flex items-start gap-2.5 text-[11.5px] leading-relaxed text-muted">
                        <span className="mt-px font-mono text-[10px] text-muted-2">{index + 1}.</span>
                        <span>{step}</span>
                      </div>
                    ))}
                  </div>
                  <div className="flex items-center justify-between">
                    <StatusChip tone="neutral">{option.tag}</StatusChip>
                    <span className="text-[11px] font-medium text-muted transition-colors group-hover:text-foreground">Open →</span>
                  </div>
                </CardContent>
              </Card>
            </Link>
          );
        })}
      </div>

      {orchestrations.length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="text-[14px]">Active &amp; recent orchestrations</CardTitle>
              <CardDescription>All running and previous framework orchestrations remain accessible here.</CardDescription>
            </div>
            <StatusChip tone="neutral">{orchestrations.length}</StatusChip>
          </CardHeader>
          <CardContent>
            <div className="overflow-hidden rounded-[10px] border border-border">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>Scope</TableHead>
                    <TableHead>Frameworks</TableHead>
                    <TableHead className="w-24">Scans</TableHead>
                    <TableHead className="w-32">Status</TableHead>
                    <TableHead className="w-28 text-right">Started</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {orchestrations.map((item) => {
                    const scope = item.scope_id ? scopeByID.get(item.scope_id) : undefined;
                    const label = scope?.domain || scope?.value || item.scope_id || item.id;
                    const states = item.task_states ?? [];
                    const done = states.filter((t) => t.terminal).length;
                    const total = states.length || item.tasks.length;
                    const isLive = item.status === "waiting" || item.status === "validating";
                    const fws = (states.length > 0 ? states : item.tasks)
                      .map((t) => orchestratorFrameworkLabel(t.framework))
                      .join(", ");
                    const href = `/ops/orchestrator/orchestrate?id=${encodeURIComponent(item.id)}`;
                    return (
                      <TableRow
                        key={item.id}
                        role="link"
                        tabIndex={0}
                        onClick={() => navigate(href)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            navigate(href);
                          }
                        }}
                        className="cursor-pointer"
                      >
                        <TableCell className="font-medium text-foreground">
                          <Link to={href} onClick={(e) => e.stopPropagation()} className="hover:underline">{label}</Link>
                        </TableCell>
                        <TableCell className="max-w-[360px] truncate text-[11.5px] text-muted">{fws || "—"}</TableCell>
                        <TableCell className="font-mono text-[11px] text-muted">{done}/{total}</TableCell>
                        <TableCell>
                          <StatusChip tone={orchestrationTone(item.status)} dot={isLive}>
                            {humanizeOrchestratorValue(item.status)}
                          </StatusChip>
                        </TableCell>
                        <TableCell className="text-right font-mono text-[11px] text-muted-2">
                          {relativeTime(item.created_at)}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
