type StrixWorkspaceFileInput = { path: string; content: string };

export function splitList(value: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of value.split(/[\n,]/)) {
    const item = part.trim();
    if (!item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function splitLines(value: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of value.split(/\r?\n/)) {
    const item = part.trim();
    if (!item || item.startsWith("#") || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function optionalNumber(value: string): number | undefined {
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) throw new Error(`Invalid number: ${value}`);
  return parsed;
}

export function optionalInteger(value: string): number | undefined {
  const parsed = optionalNumber(value);
  if (parsed === undefined) return undefined;
  if (!Number.isInteger(parsed)) throw new Error(`Invalid integer: ${value}`);
  return parsed;
}

export function compactWorkspaceFiles(files: StrixWorkspaceFileInput[]): StrixWorkspaceFileInput[] {
  return files
    .map((file) => ({ path: file.path.trim(), content: file.content }))
    .filter((file) => file.path.length > 0);
}
