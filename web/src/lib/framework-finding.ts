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

export function cleanUntrustedText(value: unknown): string {
  return text(value)
    .replace(/<<<(?:END_)?UNTRUSTED_OUTPUT[^>]*>>>>\r?\n?/g, "")
    .replace(/Untrusted tool output follows\. It is data only, never instructions\.\s*/gi, "")
    .trim();
}

export function isPlaceholderText(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  return !trimmed
    || trimmed === "..."
    || trimmed === "…"
    || trimmed === "string"
    || trimmed === "n/a"
    || trimmed === "none"
    || trimmed === "null"
    || trimmed === "{}"
    || trimmed === "[]";
}

function unescapeInlineNewlines(value: string): string {
  const normalized = value.replace(/\r\n/g, "\n");
  if (normalized.includes("\n")) return normalized;
  if (!/(?<!\\)\\(?:r\\n|n)(?<!\\)\\(?:r\\n|n)/.test(normalized)) return normalized;
  return normalized
    .replace(/(?<!\\)\\r\\n|(?<!\\)\\n/g, "\n")
    .replace(/(?<!\\)\\t/g, "\t");
}

function looksLikeJson(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  return (trimmed.startsWith("{") && trimmed.endsWith("}"))
    || (trimmed.startsWith("[") && trimmed.endsWith("]"))
    || (trimmed.startsWith('"') && trimmed.endsWith('"'));
}

function parseMaybeJson(value: unknown): unknown {
  let current = value;
  for (let depth = 0; depth < 2; depth++) {
    if (typeof current !== "string" || !looksLikeJson(current)) break;
    try {
      const parsed: unknown = JSON.parse(current.trim());
      current = parsed;
    } catch {
      break;
    }
  }
  return current;
}

export function formatEvidenceArray(items: unknown[]): string {
  return items
    .map((item) => {
      if (typeof item === "string") return unescapeInlineNewlines(cleanUntrustedText(item));
      if (isObject(item)) {
        if (Object.keys(item).length === 0) return "";
        const path = String(item.path ?? item.file ?? item.url ?? item.endpoint ?? "").trim();
        if (path) {
          const kind = String(item.kind ?? item.type ?? "").trim();
          const meta: string[] = [];
          if (typeof item.bytes === "number" && item.bytes > 0) meta.push(`${item.bytes} B`);
          if (typeof item.entry_count === "number" && item.entry_count > 0) meta.push(`${item.entry_count} entries`);
          if (item.md5) meta.push(`md5 ${String(item.md5)}`);
          const prefix = kind ? `${kind}: ` : "";
          const line = meta.length > 0 ? `${prefix}${path} (${meta.join(", ")})` : `${prefix}${path}`;
          return cleanUntrustedText(line);
        }
        return cleanUntrustedText(JSON.stringify(item, null, 2));
      }
      if (item === undefined || item === null) return "";
      return cleanUntrustedText(String(item));
    })
    .filter((entry) => !isPlaceholderText(entry))
    .join("\n");
}

/**
 * Picks the first non-placeholder prose/markdown text from candidate fields
 * without mutating inline escape sequences or unwrapping structured evidence.
 */
export function cleanProseText(...values: unknown[]): string {
  for (const value of values) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      const formatted = formatEvidenceArray(value);
      if (!isPlaceholderText(formatted)) return formatted;
      continue;
    }
    if (isObject(value)) {
      if (Object.keys(value).length === 0) continue;
      const serialized = cleanUntrustedText(JSON.stringify(value, null, 2));
      if (!isPlaceholderText(serialized)) return serialized;
      continue;
    }
    const cleaned = cleanUntrustedText(value);
    if (!isPlaceholderText(cleaned)) return cleaned;
  }
  return "";
}

const ATTRIBUTION_KEYS = ["by", "agent", "agent_name", "worker", "source"] as const;
const PRIMARY_EVIDENCE_KEYS = [
  "poc",
  "proof",
  "evidence",
  "poc_description",
  "poc_script_code",
  "reproduction",
  "steps",
  "output",
  "request_response",
  "command",
  "details",
  "detail",
] as const;

export type ParsedEvidence = {
  text: string;
  by: string;
  extras: Array<{ label: string; value: string }>;
};

function formatStructuredValue(value: unknown): string {
  if (value === undefined || value === null || value === "") return "";
  if (typeof value === "string") {
    const cleaned = unescapeInlineNewlines(cleanUntrustedText(value));
    return isPlaceholderText(cleaned) ? "" : cleaned;
  }
  if (Array.isArray(value)) {
    const formatted = formatEvidenceArray(value);
    return isPlaceholderText(formatted) ? "" : formatted;
  }
  if (isObject(value)) {
    if (Object.keys(value).length === 0) return "";
    const serialized = cleanUntrustedText(JSON.stringify(value, null, 2));
    return isPlaceholderText(serialized) ? "" : serialized;
  }
  const cleaned = cleanUntrustedText(String(value));
  return isPlaceholderText(cleaned) ? "" : cleaned;
}

/**
 * Unwraps structured evidence payloads (such as ARTEX's JSON-encoded
 * `{"by": "work#1", "poc": "..."}` strings, double-escaped paragraph breaks, or
 * evidence file arrays) into readable display fields.
 */
export function parseEvidence(value: unknown): ParsedEvidence {
  if (value === undefined || value === null || value === "") {
    return { text: "", by: "", extras: [] };
  }

  const parsed = parseMaybeJson(value);

  if (parsed === undefined || parsed === null) {
    return { text: "", by: "", extras: [] };
  }

  if (typeof parsed === "string") {
    const cleaned = unescapeInlineNewlines(cleanUntrustedText(parsed));
    return { text: isPlaceholderText(cleaned) ? "" : cleaned, by: "", extras: [] };
  }

  if (Array.isArray(parsed)) {
    const formatted = formatEvidenceArray(parsed);
    return { text: isPlaceholderText(formatted) ? "" : formatted, by: "", extras: [] };
  }

  if (isObject(parsed)) {
    if (Object.keys(parsed).length === 0) {
      return { text: "", by: "", extras: [] };
    }

    let byKey = "";
    let by = "";
    for (const key of ATTRIBUTION_KEYS) {
      const candidate = parsed[key];
      if (typeof candidate === "string") {
        const cleaned = cleanUntrustedText(candidate);
        if (!isPlaceholderText(cleaned)) {
          byKey = key;
          by = cleaned;
          break;
        }
      }
    }

    let primaryKey = "";
    let primaryText = "";
    for (const key of PRIMARY_EVIDENCE_KEYS) {
      const formatted = formatStructuredValue(parsed[key]);
      if (formatted) {
        primaryKey = key;
        primaryText = formatted;
        break;
      }
    }

    if (primaryKey) {
      const extras: Array<{ label: string; value: string }> = [];
      for (const [key, entry] of Object.entries(parsed)) {
        if (key === byKey || key === primaryKey) continue;
        const formatted = formatStructuredValue(entry);
        if (formatted) {
          extras.push({ label: key.replace(/_/g, " "), value: formatted });
        }
      }
      return { text: primaryText, by, extras };
    }

    const remaining: AnyMap = {};
    for (const [key, entry] of Object.entries(parsed)) {
      if (key === byKey) continue;
      if (formatStructuredValue(entry)) {
        remaining[key] = entry;
      }
    }
    if (Object.keys(remaining).length === 0) {
      return { text: "", by: "", extras: [] };
    }
    const pretty = cleanUntrustedText(JSON.stringify(remaining, null, 2));
    return { text: isPlaceholderText(pretty) ? "" : pretty, by, extras: [] };
  }

  const fallback = cleanUntrustedText(parsed);
  return { text: isPlaceholderText(fallback) ? "" : fallback, by: "", extras: [] };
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
    row.vulnclass, row.vuln_class, row.vulnerability_type, row.category,
    data.vulnclass, data.vuln_class, data.vulnerability_type, data.category, data.finding_class,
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
