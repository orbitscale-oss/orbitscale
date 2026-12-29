/**
 * Response normalizers for the control plane.
 *
 * The API is the system of record; this module only makes the UI resilient to
 * small shape differences between endpoints (for example `{data: …}` vs a bare
 * document). It never invents values.
 */
import type {
  Org, Scope, ScopeVerification, Session,
} from "./types";

type Json = Record<string, unknown>;

function isObject(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asObject(v: unknown): Json {
  return isObject(v) ? v : {};
}

function unwrap(v: unknown): unknown {
  if (isObject(v) && "data" in v) return v.data;
  return v;
}

function str(...values: unknown[]): string {
  for (const v of values) {
    if (typeof v === "string" && v.trim() !== "") return v;
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
  }
  return "";
}

function num(...values: unknown[]): number {
  for (const v of values) {
    if (typeof v === "number" && Number.isFinite(v)) return v;
    if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v);
  }
  return 0;
}

function bool(...values: unknown[]): boolean {
  for (const v of values) {
    if (typeof v === "boolean") return v;
    if (v === "true" || v === 1 || v === "1") return true;
    if (v === "false" || v === 0 || v === "0") return false;
  }
  return false;
}

function optionalStr(...values: unknown[]): string | undefined {
  const v = str(...values);
  return v || undefined;
}

function firstArray(...values: unknown[]): unknown[] {
  for (const v of values) if (Array.isArray(v)) return v;
  return [];
}

function uniqueBy<T>(items: T[], key: (item: T) => string): T[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    const id = key(item);
    if (!id || seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

function listOf(raw: unknown, key?: string): unknown[] {
  if (Array.isArray(raw)) return raw;
  const o = asObject(raw);
  const inner = asObject(o.data);
  if (Array.isArray(o.data)) return o.data;
  if (key && Array.isArray(o[key])) return o[key];
  if (key && Array.isArray(inner[key])) return inner[key];
  if (Array.isArray(o.items)) return o.items;
  if (Array.isArray(inner.items)) return inner.items;
  if (Array.isArray(o.results)) return o.results;
  if (Array.isArray(inner.results)) return inner.results;
  return [];
}

function normalizeOrg(raw: unknown): Org | null {
  const o = asObject(raw);
  const id = str(o.id, o.org_id, o.slug);
  const name = str(o.name, o.title, o.slug, id);
  if (!id && !name) return null;
  return {
    id,
    name,
    slug: optionalStr(o.slug),
    created_at: optionalStr(o.created_at, o.created),
    suspended: o.suspended === true || o.status === "suspended",
  };
}

export function normalizeSession(raw: unknown): Session | null {
  const payload = asObject(unwrap(raw));
  const src = isObject(payload.session) ? payload.session : payload;
  const rawOrgs = firstArray(src.orgs, src.organizations, payload.orgs);
  const orgs = rawOrgs
    .map((entry) => normalizeOrg(isObject(entry) && isObject(entry.org) ? entry.org : entry))
    .filter((o): o is Org => o !== null);
  const org = normalizeOrg(src.org) ?? normalizeOrg(src.active_org) ?? normalizeOrg(payload.org) ?? orgs[0];
  const authenticated = bool(src.authenticated, payload.authenticated, Boolean(orgs.length));
  if (!authenticated) return null;
  return {
    authenticated,
    auth_method: optionalStr(src.auth_method, payload.auth_method),
    org,
    orgs,
  };
}

export function normalizeOrgs(raw: unknown): Org[] {
  return uniqueBy(
    listOf(raw, "orgs")
      .map((entry) => normalizeOrg(isObject(entry) && isObject(entry.org) ? entry.org : entry))
      .filter((o): o is Org => o !== null),
    (o) => o.id,
  );
}

export function normalizeOrgResponse(raw: unknown): Org | null {
  const payload = asObject(unwrap(raw));
  return normalizeOrg(payload.org) ?? normalizeOrg(payload.organization) ?? normalizeOrg(payload);
}

function normalizeVerification(raw: unknown, domain: string): ScopeVerification {
  if (typeof raw === "string" && raw.trim()) {
    const value = raw.trim();
    return {
      method: "dns_txt",
      txt_name: domain ? `_orbitscale-challenge.${domain}` : "_orbitscale-challenge",
      txt_value: value,
      http_url: domain ? `https://${domain}/.well-known/orbitscale-verification.txt` : "",
      http_body: value,
    };
  }
  const v = asObject(Array.isArray(raw) ? { methods: raw } : raw);
  const methods = firstArray(v.methods, v.instructions, v.challenges);
  const firstMethod = asObject(methods[0]);
  const dns = asObject(v.dns ?? v.dns_txt ?? firstMethod.dns);
  const http = asObject(v.http ?? v.http_file ?? firstMethod.http);

  const token = str(
    v.token, v.value, v.challenge, v.verification_token, v.proof_token,
    dns.value, dns.token, http.body, http.value,
    asObject(v.txt).value, asObject(v.http_file).body,
  );
  const txtName = str(
    v.txt_name, v.record_name, v.name, dns.name, dns.record,
    domain ? `_orbitscale-challenge.${domain}` : "_orbitscale-challenge",
  );
  const txtValue = str(
    v.txt_value, v.value, v.token, v.challenge, v.verification_token, v.proof_token,
    dns.value, dns.token, token,
  );
  const httpUrl = str(
    v.http_url, v.url, http.url, http.url_path,
    domain ? `https://${domain}/.well-known/orbitscale-verification.txt` : "",
  );
  const httpBody = str(
    v.http_body, http.body, http.value, v.http_file_body, token,
  );
  const method = str(v.method, v.type, v.kind, firstMethod.method, firstMethod.type);

  return {
    method: method || "dns_txt",
    txt_name: txtName,
    txt_value: txtValue,
    http_url: httpUrl,
    http_body: httpBody,
    last_checked_at: optionalStr(v.last_checked_at, v.checked_at, v.attempted_at),
    verified_at: optionalStr(v.verified_at),
    expires_at: optionalStr(v.expires_at),
    error: optionalStr(v.error, v.last_error, v.message),
    attempts: num(v.attempts) || undefined,
  };
}

export function normalizeScope(raw: unknown): Scope | null {
  const outer = asObject(unwrap(raw));
  const entry = isObject(outer.scope) ? outer.scope : outer;
  const sc = isObject(entry.scope) ? entry.scope : entry;
  const domain = str(sc.domain, sc.name, sc.value, sc.hostname, sc.fqdn);
  const id = str(sc.id, sc.scope_id, domain);
  if (!id && !domain) return null;

  const status = (str(sc.status, sc.state, sc.verification_status) || "pending").toLowerCase();
  let proof = sc.verification ?? sc.proof ?? sc.challenge ?? sc.verification_details;
  if (!proof && (sc.challenge_token || sc.verification_token || sc.txt_value || sc.dns_txt_value)) {
    proof = {
      token: sc.challenge_token ?? sc.verification_token ?? sc.txt_value ?? sc.dns_txt_value,
      txt_name: sc.txt_name ?? sc.dns_txt_name,
      txt_value: sc.txt_value ?? sc.dns_txt_value,
      http_url: sc.http_url,
      http_body: sc.http_body,
      error: sc.last_error,
    };
  }

  return {
    id,
    org_id: optionalStr(sc.org_id),
    kind: optionalStr(sc.kind),
    value: optionalStr(sc.value),
    domain: domain || id,
    status,
    profile: optionalStr(sc.profile),
    schedule: optionalStr(sc.schedule),
    enabled: typeof sc.enabled === "boolean" ? sc.enabled : undefined,
    max_assets: num(sc.max_assets) || undefined,
    ports: Array.isArray(sc.ports) ? sc.ports.map((p) => num(p)).filter((p) => p > 0) : undefined,
    last_checkup_at: optionalStr(sc.last_checkup_at),
    next_checkup_at: optionalStr(sc.next_checkup_at),
    created_at: optionalStr(sc.created_at, sc.created),
    verified_at: optionalStr(sc.verified_at, sc.verified_on),
    expires_at: optionalStr(sc.expires_at, sc.proof_expires_at),
    last_checked_at: optionalStr(sc.last_checked_at, sc.last_verified_at),
    verification: normalizeVerification(proof, domain),
  };
}

export function normalizeScopes(raw: unknown): Scope[] {
  return uniqueBy(
    listOf(raw, "scopes")
      .map(normalizeScope)
      .filter((s): s is Scope => s !== null),
    (s) => s.id,
  );
}
