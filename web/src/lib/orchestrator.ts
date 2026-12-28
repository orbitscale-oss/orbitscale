type OrchestratorTone = "neutral" | "info" | "success" | "warning" | "danger";

export function orchestratorRunTone(status?: string | null): OrchestratorTone {
  switch ((status || "").toLowerCase()) {
    case "completed": return "success";
    case "running":
    case "queued": return "warning";
    case "failed": return "danger";
    default: return "neutral";
  }
}

export function orchestratorValidationTone(state?: string | null): OrchestratorTone {
  switch ((state || "").toLowerCase()) {
    case "confirmed": return "success";
    case "needs_review": return "warning";
    case "candidate": return "info";
    case "unconfirmed": return "warning";
    default: return "neutral";
  }
}

export function orchestratorVerdictTone(verdict?: string | null): OrchestratorTone {
  switch ((verdict || "").toLowerCase()) {
    case "confirmed": return "success";
    case "needs_review": return "warning";
    case "inconclusive": return "danger";
    case "false_positive": return "neutral";
    case "needs_environment":
    case "out_of_scope":
    case "duplicate": return "warning";
    default: return "neutral";
  }
}

export function orchestratorChainTone(status?: string | null): OrchestratorTone {
  switch ((status || "").toLowerCase()) {
    case "validated": return "success";
    case "partially_validated": return "info";
    case "candidate": return "warning";
    case "rejected": return "danger";
    default: return "neutral";
  }
}

export function humanizeOrchestratorValue(value?: string | null): string {
  return (value || "unknown").replace(/_/g, " ");
}

export function orchestratorStageLabel(stage?: string | null): string {
  switch ((stage || "").toLowerCase()) {
    case "validate": return "Live validation";
    case "chains": return "Chain evaluation";
    default: return humanizeOrchestratorValue(stage);
  }
}

export function orchestratorFrameworkLabel(framework?: string | null): string {
  switch ((framework || "").toLowerCase()) {
    case "artex": return "ARTEX";
    case "pentagi": return "PentAGI";
    case "strix": return "Strix";
    case "shannon": return "Shannon";
    case "cairn": return "Cairn";
    case "deepsec": return "DeepSec";
    case "deepaudit": return "DeepAudit";
    case "metis": return "Metis";
    case "checkup": return "Checkup";
    case "campaign": return "Campaign";
    case "orchestrator": return "Orchestrator";
    default: return framework || "unknown";
  }
}

export function orchestratorRunSummaryNumber(run: { summary?: Record<string, unknown> } | undefined, key: string): number {
  const value = run?.summary?.[key];
  return typeof value === "number" ? value : 0;
}

export type RepositoryOption = {
  value: string;
  label: string;
};

export function inferRepoNameFromURL(rawURL: string): string {
  const trimmed = rawURL.trim().replace(/\/+$/, "");
  if (!trimmed) return "repository";
  const last = trimmed.split(/[/:]/).pop() || "";
  const cleaned = last.replace(/\.git$/i, "").trim();
  return cleaned || "repository";
}

export function normalizeRepositoryOptions(raw: unknown): RepositoryOption[] {
  if (!Array.isArray(raw)) return [];
  const entries: RepositoryOption[] = [];
  for (const item of raw) {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      const row = item as Record<string, unknown>;
      const str = (v: unknown) => (typeof v === "string" || typeof v === "number" ? String(v).trim() : "");
      const value = str(row.project_id) || str(row.id) || str(row.name);
      if (!value) continue;
      const url = str(row.repository_url) || str(row.url);
      const name = str(row.name) || (url ? inferRepoNameFromURL(url) : "") || value;
      entries.push({ value, label: name });
    } else if (typeof item === "string" || typeof item === "number") {
      const value = String(item).trim();
      if (value) entries.push({ value, label: value });
    }
  }
  const labelCounts = new Map<string, number>();
  for (const entry of entries) {
    labelCounts.set(entry.label, (labelCounts.get(entry.label) ?? 0) + 1);
  }
  return entries.map((entry) => {
    if ((labelCounts.get(entry.label) ?? 0) > 1 && entry.value !== entry.label) {
      return { ...entry, label: `${entry.label} (${entry.value.slice(0, 8)})` };
    }
    return entry;
  });
}
