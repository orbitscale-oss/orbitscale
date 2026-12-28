type AnyMap = Record<string, unknown>;

function isObject(value: unknown): value is AnyMap {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function asObject(value: unknown): AnyMap {
  return isObject(value) ? value : {};
}
function text(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  return JSON.stringify(value, null, 2);
}
function first(...values: unknown[]): unknown {
  for (const value of values) {
    if (value !== undefined && value !== null && value !== "") return value;
  }
  return "";
}

/**
 * Picks a human-readable title for a finding row. ARTEX omits `name` for some
 * findings and only populates `vulnclass` (sometimes a readable phrase, sometimes
 * a snake_case identifier), so fall back to the category and then the summary
 * instead of rendering the generic word "Finding".
 */
export function findingDisplayTitle(row: AnyMap, fallback = "Finding"): string {
  const data = asObject(row.data);
  const explicit = text(first(row.name, row.title, data.name, data.title)).trim();
  if (explicit) return explicit;

  const categoryValue = text(first(
    row.vulnclass, row.vuln_class, row.category,
    data.vulnclass, data.vuln_class, data.category, data.finding_class,
  )).trim();
  if (categoryValue) {
    if (categoryValue.includes("_") && !/\s/.test(categoryValue)) {
      const words = categoryValue.replace(/_+/g, " ").replace(/\s+/g, " ").trim();
      return words.charAt(0).toUpperCase() + words.slice(1);
    }
    return categoryValue;
  }

  const summary = text(first(row.summary, data.summary, row.description, data.description))
    .replace(/\s+/g, " ").trim();
  if (summary) {
    const sentence = summary.split(/(?<=[.!?])\s/, 1)[0].trim();
    return sentence.length > 140 ? `${sentence.slice(0, 137).trimEnd()}…` : sentence;
  }
  return fallback;
}

