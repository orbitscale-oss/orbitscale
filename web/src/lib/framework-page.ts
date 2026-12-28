import type { Scope } from "./types";

export function authorizedScopes(scopes?: Scope[]): Scope[] {
  const now = Date.now();
  return (scopes ?? []).filter((scope) => (
    scope.status === "verified"
    && scope.enabled !== false
    && (!scope.expires_at || new Date(scope.expires_at).getTime() > now)
  ));
}

export function scopeLabel(scope?: Pick<Scope, "domain" | "value" | "id">): string {
  if (!scope) return "-";
  return scope.domain || scope.value || scope.id;
}

export function splitList(value: string): string[] {
  return Array.from(new Set(value.split(/[\n,]/).map((item) => item.trim()).filter(Boolean)));
}

export function splitLines(value: string): string[] {
  return Array.from(new Set(value.split(/\r?\n/).map((item) => item.trim()).filter((item) => item && !item.startsWith("#"))));
}

export function errorText(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}
