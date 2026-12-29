export function formatNumber(n: number | null | undefined): string {
  if (n === null || n === undefined) return "-";
  return new Intl.NumberFormat("en-US").format(n);
}

export function compact(n: number | null | undefined): string {
  if (n === null || n === undefined) return "-";
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

export function relativeTime(value?: string | null): string {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  const diff = Date.now() - d.getTime();
  const abs = Math.abs(diff);
  const future = diff < 0;
  const units: [number, string][] = [
    [1000 * 60 * 60 * 24 * 365, "y"],
    [1000 * 60 * 60 * 24 * 30, "mo"],
    [1000 * 60 * 60 * 24 * 7, "w"],
    [1000 * 60 * 60 * 24, "d"],
    [1000 * 60 * 60, "h"],
    [1000 * 60, "m"],
    [1000, "s"],
  ];
  for (const [ms, label] of units) {
    if (abs >= ms) {
      const n = Math.floor(abs / ms);
      return `${future ? "in " : ""}${n}${label}${future ? "" : " ago"}`;
    }
  }
  return "just now";
}

export function dateTime(value?: string | null): string {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toISOString().replace("T", " ").replace(".000Z", "Z").slice(0, 19) + "Z";
}

export function truncate(value?: string | null, n = 120): string {
  if (!value) return "";
  return value.length > n ? value.slice(0, n - 1) + "…" : value;
}

export function cvssTone(score?: number | null): string {
  if (!score) return "text-muted";
  if (score >= 9) return "text-critical";
  if (score >= 7) return "text-high";
  if (score >= 4) return "text-medium";
  return "text-low";
}
