export type TaskMetricItem = {
  label: string;
  value: string;
  hint?: string;
};

export function formatTaskTokenCount(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  const one = (v: number) => v.toFixed(1).replace(/\.0$/, "");
  if (n >= 999_950) return `${one(n / 1_000_000)}M`;
  if (n >= 1000) return `${one(n / 1000)}K`;
  return String(Math.round(n));
}

export function buildTaskMetrics({
  egressIP, egressInterface, egressID, model, modelEmptyLabel = "no LLM", tokens,
}: {
  egressIP?: string;
  egressInterface?: string;
  egressID?: string;
  model?: string;
  modelEmptyLabel?: string;
  tokens?: { input: number; output: number; cacheRead: number; cacheWrite: number };
}): TaskMetricItem[] {
  const egressValue = (egressIP || "").trim() || "-";
  const egressHint = egressIP
    ? `Public egress IP${egressInterface ? ` via ${egressInterface}` : ""}${egressID ? ` · ${egressID}` : ""}`
    : "Public egress IP";
  const modelValue = (model || "").trim() || modelEmptyLabel;
  const items: TaskMetricItem[] = [
    { label: "egress", value: egressValue, hint: egressHint },
    { label: "model", value: modelValue, hint: modelValue },
  ];
  if (tokens) {
    const input = Math.max(0, Number(tokens.input) || 0);
    const output = Math.max(0, Number(tokens.output) || 0);
    const cacheRead = Math.max(0, Number(tokens.cacheRead) || 0);
    items.push(
      { label: "input tokens", value: formatTaskTokenCount(input), hint: `${input.toLocaleString()} input tokens` },
      { label: "output tokens", value: formatTaskTokenCount(output), hint: `${output.toLocaleString()} output tokens` },
      { label: "cache read", value: formatTaskTokenCount(cacheRead), hint: `${cacheRead.toLocaleString()} cache read tokens` },
    );
  }
  return items;
}
