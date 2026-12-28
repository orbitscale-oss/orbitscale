type AnyMap = Record<string, unknown>;

const TERMINAL_STATUSES = new Set([
  "completed",
  "failed",
  "cancelled",
  "stopped",
  "interrupted",
  "timed_out",
  "budget_exceeded",
]);

function isObject(value: unknown): value is AnyMap {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asObject(value: unknown): AnyMap {
  return isObject(value) ? value : {};
}

export function isTerminalFrameworkStatus(status: unknown): boolean {
  return TERMINAL_STATUSES.has(String(status ?? "").toLowerCase());
}

/**
 * ARTEX reports token counters under `total`, while the shared ledger uses
 * `total_tokens`. Cache counters are tracked separately and are not added to
 * the input/output total.
 */
export function totalFrameworkTokens(value: unknown): number | undefined {
  const tokens = asObject(value);
  if (typeof tokens.total_tokens === "number") return tokens.total_tokens;
  const total = asObject(tokens.total);
  if (typeof total.input_tokens === "number" || typeof total.output_tokens === "number") {
    return (typeof total.input_tokens === "number" ? total.input_tokens : 0)
      + (typeof total.output_tokens === "number" ? total.output_tokens : 0);
  }
  if (typeof tokens.input_tokens === "number" || typeof tokens.output_tokens === "number") {
    return (typeof tokens.input_tokens === "number" ? tokens.input_tokens : 0)
      + (typeof tokens.output_tokens === "number" ? tokens.output_tokens : 0);
  }
  return undefined;
}
