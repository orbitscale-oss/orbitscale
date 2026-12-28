import { Fragment, useDeferredValue, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowUpRight, CheckCheck, CheckCircle2, ChevronRight, History,
  RefreshCw, Search, ShieldAlert,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { campaignFrameworkLabel, campaignValidationTone } from "@/lib/campaigns";
import { dateTime, formatNumber, relativeTime } from "@/lib/format";
import type {
  ExposureFinding,
  ExposureFindingEvent,
  ExposureFindingUpdate,
  ExposureFindingValidationState,
  FindingStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { ErrorPanel } from "@/components/error-panel";
import { EmptyState } from "@/components/empty-state";
import { SeverityChip, StatusChip, statusLabel } from "@/components/pages/status-chip";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { isJsonRecord } from "@/components/json-record";

type FeedFilter = "all" | "confirmed" | "needs_review" | "critical" | "open";

const FILTERS: Array<{ id: FeedFilter; label: string; validation_state?: string; severity?: string; status?: string }> = [
  { id: "all", label: "All" },
  { id: "confirmed", label: "Confirmed", validation_state: "confirmed" },
  { id: "needs_review", label: "Needs review", validation_state: "needs_review" },
  { id: "critical", label: "Critical", severity: "critical" },
  { id: "open", label: "Open", status: "open" },
];

const SOURCE_OPTIONS = [
  { value: "", label: "All sources" },
  { value: "checkup", label: "Checkups" },
  { value: "artex", label: "ARTEX" },
  { value: "pentagi", label: "PentAGI" },
  { value: "strix", label: "Strix" },
  { value: "shannon", label: "Shannon" },
  { value: "cairn", label: "Cairn" },
  { value: "deepsec", label: "DeepSec" },
  { value: "deepaudit", label: "DeepAudit" },
  { value: "metis", label: "Metis" },
  { value: "orbverify", label: "OrbVerify" },
  { value: "orchestrator", label: "Orchestrator" },
];

const STATUS_OPTIONS: Array<{ value: FindingStatus; label: string }> = [
  { value: "open", label: "Open" },
  { value: "acknowledged", label: "Acknowledged" },
  { value: "resolved", label: "Resolved" },
  { value: "accepted_risk", label: "Accepted risk" },
  { value: "false_positive", label: "False positive" },
];

const VALIDATION_OPTIONS: Array<{ value: ExposureFindingValidationState; label: string }> = [
  { value: "candidate", label: "Candidate" },
  { value: "confirmed", label: "Confirmed" },
  { value: "unconfirmed", label: "Unconfirmed" },
  { value: "needs_review", label: "Needs review" },
  { value: "false_positive", label: "False positive" },
];

const headClass = "h-10 px-4 font-sans text-[11.5px] font-medium normal-case tracking-normal text-muted-2";
const cellClass = "px-4 py-3";
const selectClass = "h-8 rounded-[5px] border border-border bg-panel-2 px-2 text-[11.5px] text-foreground outline-none focus:border-border-strong";

type SourceEntry = {
  label: string;
  raw?: Record<string, unknown>;
};

function valueText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function parseJSONish(value: unknown): unknown {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed || !["{", "["].includes(trimmed[0])) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

function sourceLabel(source: string): string {
  const value = source.trim();
  if (!value) return "source";
  if (value.toLowerCase() === "checkup") return "Checkup";
  return campaignFrameworkLabel(value);
}

function sourceEntries(finding: ExposureFinding): SourceEntry[] {
  const entries: SourceEntry[] = [];
  const addValue = (value: unknown, hint = "") => {
    const parsed = parseJSONish(value);
    if (Array.isArray(parsed)) {
      for (const item of parsed) addValue(item, hint);
      return;
    }
    if (typeof parsed === "string" || typeof parsed === "number") {
      const label = valueText(parsed);
      if (label) entries.push({ label: sourceLabel(label) });
      return;
    }
    if (!isJsonRecord(parsed)) return;
    const row = parsed;
    const label = valueText(row.source ?? row.source_kind ?? row.framework ?? row.kind ?? row.type ?? row.name) || hint;
    if (label) {
      entries.push({ label: sourceLabel(label), raw: row });
      return;
    }
    for (const [key, child] of Object.entries(row)) {
      if (Array.isArray(child)) {
        for (const item of child) addValue(item, key);
      } else if (child && typeof child === "object") {
        addValue(child, key);
      } else {
        const detail = valueText(child);
        entries.push({ label: sourceLabel(key), raw: detail ? { source: key, detail } : { source: key } });
      }
    }
  };

  addValue(finding.sources);
  if (!entries.length && finding.source) entries.push({ label: sourceLabel(finding.source) });

  const seen = new Set<string>();
  return entries.filter((entry) => {
    const key = `${entry.label}:${valueText(entry.raw?.source_finding_id ?? entry.raw?.source_id ?? entry.raw?.campaign_id ?? entry.raw?.checkup_id)}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function SourceBadges({ finding }: { finding: ExposureFinding }) {
  const entries = sourceEntries(finding);
  if (!entries.length) return <span className="text-[11px] text-muted-2">Unknown</span>;
  return (
    <div className="flex max-w-[260px] flex-wrap gap-1">
      {entries.slice(0, 3).map((entry, index) => (
        <StatusChip key={`${entry.label}-${index}`} tone="neutral" className="h-5 px-2 text-[9.5px]">
          {entry.label}
        </StatusChip>
      ))}
      {entries.length > 3 && <span className="self-center text-[9.5px] text-muted-2">+{entries.length - 3}</span>}
    </div>
  );
}

function confidenceText(confidence: number): string {
  if (!Number.isFinite(confidence)) return "-";
  const percent = confidence > 0 && confidence <= 1 ? confidence * 100 : confidence;
  return `${Math.round(Math.max(0, Math.min(100, percent)))}%`;
}

function jsonText(value: unknown): string {
  const parsed = parseJSONish(value);
  if (parsed === null || parsed === undefined || parsed === "") return "No data recorded.";
  if (typeof parsed === "string") return parsed;
  try {
    return JSON.stringify(parsed, null, 2);
  } catch {
    return String(parsed);
  }
}

function SourceCard({ entry }: { entry: SourceEntry }) {
  const raw = entry.raw ?? {};
  const campaignID = valueText(raw.campaign_id);
  const checkupID = valueText(raw.checkup_id ?? raw.checkupId);
  const sourceFindingID = valueText(raw.source_finding_id ?? raw.source_id ?? raw.id);
  const kind = valueText(raw.kind ?? raw.type ?? raw.framework);
  const firstSeen = valueText(raw.first_seen);
  const lastSeen = valueText(raw.last_seen);

  return (
    <div className="border border-border bg-panel-2 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <StatusChip tone="neutral">{entry.label}</StatusChip>
        {kind && kind.toLowerCase() !== entry.label.toLowerCase() && (
          <span className="font-mono text-[9.5px] text-muted-2">{kind}</span>
        )}
        {campaignID && (
          <span className="ml-auto font-mono text-[10px] text-muted-2">legacy campaign source</span>
        )}
        {checkupID && <span className="ml-auto font-mono text-[10px] text-muted-2">checkup {checkupID}</span>}
      </div>
      {sourceFindingID && <div className="mt-2 break-all font-mono text-[9.5px] text-muted-2">finding {sourceFindingID}</div>}
      {firstSeen && <div className="mt-1 text-[10px] text-muted-2">first seen {relativeTime(firstSeen)}</div>}
      {lastSeen && <div className="mt-1 text-[10px] text-muted-2">last seen {relativeTime(lastSeen)}</div>}
    </div>
  );
}

function LifecycleEvents({ findingID }: { findingID: string }) {
  const events = useQuery({
    queryKey: ["exposure-finding-events", findingID],
    queryFn: () => api.exposureFindingEvents(findingID),
    retry: false,
    staleTime: 30_000,
  });

  if (events.isLoading) return <Skeleton className="h-20 w-full" />;
  if (events.isError) return <ErrorPanel error={events.error} />;
  if (!events.data?.length) return <div className="px-3 py-4 text-[11.5px] text-muted-2">No lifecycle events recorded.</div>;

  return (
    <div className="divide-y divide-border">
      {events.data.map((event: ExposureFindingEvent) => (
        <div key={event.id} className="px-3 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <StatusChip tone="neutral" className="h-5 px-2 text-[9.5px]">{statusLabel(event.kind)}</StatusChip>
            {(event.from || event.to) && (
              <span className="font-mono text-[9.5px] text-muted-2">
                {statusLabel(event.from)} → {statusLabel(event.to)}
              </span>
            )}
            <span className="ml-auto text-[9.5px] text-muted-2">{relativeTime(event.created_at)}</span>
          </div>
          {event.note && <p className="mt-1.5 text-[11px] leading-relaxed text-muted">{event.note}</p>}
          {event.actor && <div className="mt-1 font-mono text-[9px] text-muted-2">by {event.actor}</div>}
        </div>
      ))}
    </div>
  );
}

function FindingDetailPanel({
  finding,
  updating,
  onUpdate,
}: {
  finding: ExposureFinding;
  updating: boolean;
  onUpdate: (body: ExposureFindingUpdate) => void;
}) {
  const [status, setStatus] = useState<FindingStatus>(finding.status || "open");
  const [validation, setValidation] = useState<ExposureFindingValidationState>(finding.validation_state || "candidate");
  const [confidence, setConfidence] = useState(finding.confidence ?? 0);
  const sources = useMemo(() => sourceEntries(finding), [finding]);

  useEffect(() => {
    setStatus(finding.status || "open");
    setValidation(finding.validation_state || "candidate");
    setConfidence(finding.confidence ?? 0);
  }, [finding.id, finding.status, finding.validation_state, finding.confidence]);

  const changed = status !== finding.status
    || validation !== finding.validation_state
    || Number(confidence) !== Number(finding.confidence ?? 0);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <SeverityChip severity={finding.severity} />
        <StatusChip tone={campaignValidationTone(finding.validation_state)}>{statusLabel(finding.validation_state)}</StatusChip>
        <StatusChip tone="neutral">{statusLabel(finding.status)}</StatusChip>
        {finding.cvss ? <span className="font-mono text-[10.5px] text-muted">CVSS {finding.cvss}</span> : null}
        {finding.cve_id && <span className="font-mono text-[10.5px] text-muted-2">{finding.cve_id}</span>}
        {finding.cwe && <span className="font-mono text-[10.5px] text-muted-2">{finding.cwe}</span>}
        {finding.kind && <span className="text-[10.5px] text-muted-2">{finding.kind.replace(/_/g, " ")}</span>}
        <span className="ml-auto text-[10.5px] text-muted-2">confidence {confidenceText(finding.confidence)}</span>
      </div>

      {finding.summary && <p className="max-w-4xl text-[12px] leading-relaxed text-muted">{finding.summary}</p>}

      <div className="grid gap-3 lg:grid-cols-2">
        <div className="min-w-0 overflow-hidden border border-border bg-panel-2">
          <div className="flex items-center justify-between px-3 py-2">
            <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">Evidence</span>
            <span className="text-[9.5px] text-muted-2">captured observation</span>
          </div>
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[10px] leading-relaxed text-muted">
            {jsonText(finding.evidence)}
          </pre>
        </div>

        <div className="min-w-0 overflow-hidden border border-border bg-panel-2">
          <div className="flex items-center justify-between px-3 py-2">
            <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">Sources</span>
            <span className="text-[9.5px] text-muted-2">{sources.length || "no"} source{sources.length === 1 ? "" : "s"}</span>
          </div>
          {sources.length ? (
            <div className="grid max-h-72 gap-2 overflow-auto p-3">
              {sources.map((source, index) => <SourceCard key={`${source.label}-${index}`} entry={source} />)}
            </div>
          ) : (
            <div className="px-3 py-4 text-[11.5px] text-muted-2">No source records were attached.</div>
          )}
        </div>
      </div>

      <details className="overflow-hidden border border-border bg-panel-2">
        <summary className="cursor-pointer px-3 py-2 font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">
          Native framework data
        </summary>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[10px] leading-relaxed text-muted">
          {jsonText(finding.native)}
        </pre>
      </details>

      <div className="overflow-hidden border border-border">
        <div className="flex items-center gap-2 bg-panel px-3 py-2.5">
          <History className="size-3.5 text-muted-2" />
          <span className="text-[11.5px] font-medium text-foreground">Lifecycle</span>
        </div>
        <LifecycleEvents findingID={finding.id} />
      </div>

      <div className="flex flex-col gap-3 pt-3.5 lg:flex-row lg:items-end">
        <label className="space-y-1 text-[10.5px] text-muted-2">
          <span className="block">Canonical status</span>
          <select value={status} onChange={(event) => setStatus(event.target.value)} className={cn(selectClass, "block min-w-40")}>
            {STATUS_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </label>
        <label className="space-y-1 text-[10.5px] text-muted-2">
          <span className="block">Validation</span>
          <select value={validation} onChange={(event) => setValidation(event.target.value)} className={cn(selectClass, "block min-w-40")}>
            {VALIDATION_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </label>
        <label className="space-y-1 text-[10.5px] text-muted-2">
          <span className="block">Confidence</span>
          <Input
            type="number"
            min={0}
            max={100}
            value={confidence}
            onChange={(event) => setConfidence(Number(event.target.value) || 0)}
            className="h-8 w-28 rounded-[5px] font-mono text-[11px]"
          />
        </label>
        <Button
          size="sm"
          disabled={updating || !changed}
          onClick={() => onUpdate({
            status,
            validation_state: validation,
            confidence: Number(confidence),
          })}
        >
          <CheckCircle2 /> {updating ? "Saving…" : "Save canonical state"}
        </Button>
        <span className="text-[10px] text-muted-2 lg:ml-auto">
          Fingerprint <span className="break-all font-mono">{finding.fingerprint || "not available"}</span>
        </span>
      </div>
    </div>
  );
}

function useExposureFindingUpdate() {
  const queryClient = useQueryClient();
  const [updatingID, setUpdatingID] = useState("");
  const mutation = useMutation({
    mutationFn: ({ id, body }: { id: string; body: ExposureFindingUpdate }) => {
      setUpdatingID(id);
      return api.updateExposureFinding(id, body);
    },
    onSuccess: async (_updated, variables) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["exposure-findings"] }),
        queryClient.invalidateQueries({ queryKey: ["exposure-finding", variables.id] }),
        queryClient.invalidateQueries({ queryKey: ["exposure-finding-events", variables.id] }),
        queryClient.invalidateQueries({ queryKey: ["campaign-findings"] }),
        queryClient.invalidateQueries({ queryKey: ["findings"] }),
      ]);
      toast.success("Canonical finding updated");
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : "Could not update the finding"),
    onSettled: () => setUpdatingID(""),
  });
  return { mutation, updatingID };
}

export function FindingsPage() {
  const navigate = useNavigate();
  const [filter, setFilter] = useState<FeedFilter>("all");
  const [source, setSource] = useState("");
  const [search, setSearch] = useState("");
  const deferredSearch = useDeferredValue(search.trim());
  const [offset, setOffset] = useState(0);
  const [openID, setOpenID] = useState("");
  const pageSize = 100;
  const active = FILTERS.find((candidate) => candidate.id === filter) ?? FILTERS[0];
  const { mutation: update, updatingID } = useExposureFindingUpdate();

  const query = useQuery({
    queryKey: ["exposure-findings", active.id, source, deferredSearch, offset],
    queryFn: () => api.exposureFindings({
      source: source || undefined,
      validation_state: active.validation_state,
      severity: active.severity,
      status: active.status,
      q: deferredSearch || undefined,
      limit: pageSize,
      offset,
    }),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });

  const items = query.data?.data ?? [];
  const total = query.data?.page.total ?? items.length;
  const confirmed = items.filter((finding) => finding.validation_state === "confirmed").length;
  const review = items.filter((finding) => finding.validation_state === "needs_review" || finding.validation_state === "candidate").length;
  const critical = items.filter((finding) => finding.severity === "critical").length;

  const chooseFilter = (next: FeedFilter) => {
    setFilter(next);
    setOffset(0);
  };

  return (
    <div className="space-y-6 fade-in">
      <PageHeader
        title="Findings"
        description="One canonical finding stream across framework tasks and checkups. Source evidence converges here while the lifecycle stays authoritative."
        actions={<Button variant="ghost" size="sm" onClick={() => query.refetch()}><RefreshCw className={cn(query.isFetching && "animate-spin")} /> Refresh</Button>}
      />

      <Card className="p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-1 rounded-lg border border-border bg-panel p-1" role="group" aria-label="Finding filter">
            {FILTERS.map((candidate) => (
              <button
                key={candidate.id}
                type="button"
                onClick={() => chooseFilter(candidate.id)}
                aria-pressed={filter === candidate.id}
                className={cn(
                  "h-8 rounded-md px-3 text-[12px] font-medium transition-colors",
                  filter === candidate.id ? "bg-panel-2 text-foreground" : "text-muted hover:bg-panel-2 hover:text-foreground",
                )}
              >
                {candidate.label}
              </button>
            ))}
          </div>
          <select
            value={source}
            onChange={(event) => {
              setSource(event.target.value);
              setOffset(0);
            }}
            aria-label="Filter findings by source"
            className="h-9 rounded-[5px] border border-border bg-panel-2 px-2.5 text-[12px] text-foreground outline-none focus:border-border-strong"
          >
            {SOURCE_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
          <div className="relative ml-auto w-full sm:w-[280px]">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-muted-2" />
            <Input
              value={search}
              onChange={(event) => {
                setSearch(event.target.value);
                setOffset(0);
              }}
              placeholder="Search title, asset, CVE, or target"
              aria-label="Search findings"
              className="h-9 pl-8 font-sans text-[12px]"
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 pt-3 text-[11px] text-muted-2">
          <span><span className="font-mono text-foreground">{formatNumber(total)}</span> matching</span>
          <span>{formatNumber(critical)} critical</span>
          <span>{formatNumber(confirmed)} confirmed</span>
          <span>{formatNumber(review)} awaiting review</span>
          <span className="ml-auto">Canonical status and validation changes apply across every source.</span>
        </div>
      </Card>

      {query.isError ? <ErrorPanel error={query.error} /> : null}

      <Card className="overflow-hidden">
        {query.isLoading ? (
          <div className="space-y-2 p-4"><Skeleton className="h-12" /><Skeleton className="h-12" /><Skeleton className="h-12" /></div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<ShieldAlert />}
            title="No findings in this view"
            description="Run a checkup or framework task, clear a filter, or wait for a new canonical finding."
          />
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className={cn(headClass, "w-[96px]")}>Severity</TableHead>
                  <TableHead className={headClass}>Finding</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[180px] lg:table-cell")}>Sources</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[110px] md:table-cell")}>Status</TableHead>
                  <TableHead className={headClass}>Validation</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[90px] sm:table-cell")}>Confidence</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[190px] xl:table-cell")}>Asset</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[120px] 2xl:table-cell")}>First seen</TableHead>
                  <TableHead className={cn(headClass, "hidden w-[120px] lg:table-cell")}>Last seen</TableHead>
                  <TableHead className={cn(headClass, "w-[130px] text-right")}>Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((finding) => {
                  const open = openID === finding.id;
                  const busy = updatingID === finding.id && update.isPending;
                  return (
                    <Fragment key={finding.id}>
                      <TableRow className={cn(open && "bg-panel")}>
                        <TableCell><SeverityChip severity={finding.severity} /></TableCell>
                        <TableCell>
                          <button
                            type="button"
                            onClick={() => setOpenID(open ? "" : finding.id)}
                            aria-expanded={open}
                            aria-controls={`canonical-finding-${finding.id}`}
                            className="group max-w-full text-left"
                          >
                            <span className="block text-[12.5px] font-medium leading-snug text-foreground transition-colors group-hover:text-foreground">
                              {finding.title}
                            </span>
                            <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[10px] text-muted-2">
                              {finding.kind && <span>{finding.kind.replace(/_/g, " ")}</span>}
                              {finding.cve_id && <span className="font-mono">{finding.cve_id}</span>}
                              {finding.target && <span className="font-mono">{finding.target}</span>}
                            </span>
                          </button>
                          <div className="mt-1.5 flex flex-wrap items-center gap-1 lg:hidden">
                            <SourceBadges finding={finding} />
                            <StatusChip tone="neutral" className="h-5 px-2 text-[9.5px]">{statusLabel(finding.status)}</StatusChip>
                          </div>
                        </TableCell>
                        <TableCell className={cn(cellClass, "hidden lg:table-cell")}><SourceBadges finding={finding} /></TableCell>
                        <TableCell className={cn(cellClass, "hidden md:table-cell")}>
                          <StatusChip tone="neutral">{statusLabel(finding.status)}</StatusChip>
                        </TableCell>
                        <TableCell>
                          <StatusChip tone={campaignValidationTone(finding.validation_state)}>
                            {statusLabel(finding.validation_state)}
                          </StatusChip>
                        </TableCell>
                        <TableCell className={cn(cellClass, "hidden font-mono text-[10.5px] text-muted sm:table-cell")}>
                          {confidenceText(finding.confidence)}
                        </TableCell>
                        <TableCell className={cn(cellClass, "hidden xl:table-cell")}>
                          <span className="block max-w-[190px] truncate font-mono text-[10.5px] text-muted" title={finding.asset || finding.target || finding.url || ""}>
                            {finding.asset || finding.target || finding.url || "-"}
                          </span>
                        </TableCell>
                        <TableCell className={cn(cellClass, "hidden whitespace-nowrap text-[10px] text-muted-2 2xl:table-cell")}>
                          <span title={dateTime(finding.first_seen)}>{relativeTime(finding.first_seen)}</span>
                        </TableCell>
                        <TableCell className={cn(cellClass, "hidden whitespace-nowrap text-[10px] text-muted-2 lg:table-cell")}>
                          <span title={dateTime(finding.last_seen)}>{relativeTime(finding.last_seen)}</span>
                        </TableCell>
                        <TableCell className={cn(cellClass, "text-right")}>
                          <div className="flex items-center justify-end gap-0.5">
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className="hidden 2xl:inline-flex"
                              title="Acknowledge"
                              aria-label={`Acknowledge ${finding.title}`}
                              disabled={busy || finding.status === "acknowledged" || finding.status === "resolved"}
                              onClick={() => update.mutate({ id: finding.id, body: { status: "acknowledged" } })}
                            >
                              <CheckCheck />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className="hidden 2xl:inline-flex"
                              title="Resolve"
                              aria-label={`Resolve ${finding.title}`}
                              disabled={busy || finding.status === "resolved"}
                              onClick={() => update.mutate({ id: finding.id, body: { status: "resolved" } })}
                            >
                              <CheckCircle2 />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              title="Open canonical finding"
                              aria-label={`Open ${finding.title}`}
                              onClick={() => navigate(`/findings/${encodeURIComponent(finding.id)}`)}
                            >
                              <ArrowUpRight />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              onClick={() => setOpenID(open ? "" : finding.id)}
                              aria-expanded={open}
                              aria-controls={`canonical-finding-${finding.id}`}
                              aria-label={`${open ? "Hide" : "Show"} details for ${finding.title}`}
                            >
                              <ChevronRight className={cn("transition-transform", open && "rotate-90")} />
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                      {open && (
                        <TableRow className="hover:bg-transparent">
                          <TableCell colSpan={10} className="p-0">
                            <div id={`canonical-finding-${finding.id}`} className="bg-panel px-4 py-4 sm:px-5">
                              <FindingDetailPanel
                                finding={finding}
                                updating={busy}
                                onUpdate={(body) => update.mutate({ id: finding.id, body })}
                              />
                            </div>
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  );
                })}
              </TableBody>
            </Table>
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-[10.5px] text-muted-2">
              <span>{total === 0 ? "0 findings" : `${formatNumber(offset + 1)}–${formatNumber(offset + items.length)} of ${formatNumber(total)}`}</span>
              <div className="flex gap-1">
                <Button variant="ghost" size="sm" onClick={() => setOffset(Math.max(0, offset - pageSize))} disabled={offset === 0 || query.isFetching}>
                  Previous
                </Button>
                <Button variant="ghost" size="sm" onClick={() => setOffset(offset + pageSize)} disabled={offset + items.length >= total || query.isFetching}>
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

export function ExposureFindingDetailPage() {
  const { id = "" } = useParams();
  const { mutation: update, updatingID } = useExposureFindingUpdate();
  const query = useQuery({
    queryKey: ["exposure-finding", id],
    queryFn: () => api.exposureFinding(id),
    enabled: Boolean(id),
    retry: false,
    staleTime: 15_000,
  });

  if (query.isLoading) {
    return <div className="space-y-5"><Skeleton className="h-28" /><Skeleton className="h-96" /></div>;
  }
  if (query.isError) {
    return (
      <div className="space-y-5">
        <ErrorPanel error={query.error} />
      </div>
    );
  }
  if (!query.data) {
    return (
      <div className="space-y-5">
        <EmptyState title="Finding not found" description="The canonical finding may have been removed, or you do not have access to it." />
      </div>
    );
  }

  const finding = query.data;
  return (
    <div className="space-y-5 fade-in">
      <PageHeader
        eyebrow="Canonical exposure finding"
        title={finding.title}
        description={finding.summary || "Evidence-backed finding shared across every contributing framework task and checkup."}
        actions={(
          <>
            <SeverityChip severity={finding.severity} />
            <StatusChip tone={campaignValidationTone(finding.validation_state)}>{statusLabel(finding.validation_state)}</StatusChip>
            <StatusChip tone="neutral">{statusLabel(finding.status)}</StatusChip>
              </>
        )}
      />

      <Card className="grid gap-x-6 gap-y-3 p-4 sm:grid-cols-2 xl:grid-cols-4">
        <div>
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">Asset</div>
          <div className="mt-2 break-all font-mono text-[11px] text-foreground">{finding.asset || finding.target || finding.url || "-"}</div>
        </div>
        <div>
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">Confidence</div>
          <div className="mt-2 font-mono text-[16px] text-foreground">{confidenceText(finding.confidence)}</div>
        </div>
        <div>
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">First seen</div>
          <div className="mt-2 text-[11px] text-muted" title={dateTime(finding.first_seen)}>{relativeTime(finding.first_seen)}</div>
        </div>
        <div className="p-4">
          <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-2">Last seen</div>
          <div className="mt-2 text-[11px] text-muted" title={dateTime(finding.last_seen)}>{relativeTime(finding.last_seen)}</div>
        </div>
      </Card>

      <Card className="p-4 sm:p-5">
        <FindingDetailPanel
          finding={finding}
          updating={updatingID === finding.id && update.isPending}
          onUpdate={(body) => update.mutate({ id: finding.id, body })}
        />
      </Card>
    </div>
  );
}

export default FindingsPage;
