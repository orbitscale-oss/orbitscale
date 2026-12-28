type PrettyCodeBlock = { label?: string; code: string };
type PrettyBlock =
  | { kind: "code"; label?: string; code: string }
  | { kind: "field"; key: string; value: unknown };

type PrettyResult =
  | { kind: "code"; blocks: PrettyCodeBlock[] }
  | { kind: "structured"; blocks: PrettyBlock[] }
  | { kind: "json"; value: unknown }
  | { kind: "text"; text: string };

const CODE_KEY = /^(command|cmd|script|code|content|source|file_?content|body|stdin|stdout|stderr|query|sql|payload|poc|evidence|output|result|text)$/i;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function looksJson(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  return (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'));
}

function isCodeLike(key: string, value: unknown): value is string {
  return typeof value === "string" && (CODE_KEY.test(key) || value.includes("\n") || value.length > 180);
}

function parseMaybeJSON(raw: string): { ok: boolean; value?: unknown } {
  let value: unknown = raw.trim();
  for (let depth = 0; depth < 3; depth++) {
    if (typeof value !== "string" || !looksJson(value)) break;
    try {
      const parsed: unknown = JSON.parse(value);
      value = parsed;
    } catch {
      return { ok: false };
    }
    if (typeof value !== "string") return { ok: true, value };
  }
  if (typeof value === "string" && looksJson(value)) {
    try {
      const parsed: unknown = JSON.parse(value);
      return { ok: true, value: parsed };
    } catch { /* keep below */ }
  }
  return { ok: true, value };
}

/** Turn raw console/tool text into a readable rendering model. */
export function parsePrettyText(raw: string): PrettyResult {
  const source = String(raw ?? "");
  const trimmed = source.trim();
  if (!trimmed) return { kind: "text", text: source };

  // Markdown fenced blocks become code blocks.
  const fence = trimmed.match(/^```([^\n]*)\n([\s\S]*?)\n```$/);
  if (fence) {
    return { kind: "code", blocks: [{ label: fence[1].trim() || undefined, code: fence[2] }] };
  }

  if (!looksJson(trimmed)) return { kind: "text", text: source };

  const parsedResult = parseMaybeJSON(trimmed);
  if (!parsedResult.ok) return { kind: "text", text: source };
  const parsed = parsedResult.value;
  if (!isPlainObject(parsed)) {
    if (typeof parsed === "string") {
      return parsed.includes("\n") || parsed.length > 180
        ? { kind: "code", blocks: [{ code: parsed }] }
        : { kind: "text", text: parsed };
    }
    return { kind: "json", value: parsed };
  }

  const entries = Object.entries(parsed);
  if (entries.length === 0) return { kind: "json", value: parsed };
  if (!entries.some(([key, value]) => isCodeLike(key, value))) {
    return { kind: "json", value: parsed };
  }

  const blocks: PrettyBlock[] = entries.map(([key, value]) => (
    isCodeLike(key, value)
      ? { kind: "code" as const, label: key, code: value }
      : { kind: "field" as const, key, value }
  ));
  return { kind: "structured", blocks };
}
