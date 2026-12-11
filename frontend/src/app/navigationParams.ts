import { isSafeIdentifier, type Page } from "./urlState";
import { isSafeTime } from "../data/timeBounds";
import { isImpactScope } from "../impact/url";

const SHARED_KEYS = [
  "mode",
  "earliest",
  "latest",
  "scope",
  "ip",
  "host",
  "service",
  "environment",
  "cluster",
  "namespace",
  "trace_src",
  "trace_dst",
  "trace_scope",
] as const;

const WORKSPACE_PREFIX: Partial<Record<Page, string>> = {
  protocols: "p_",
  multicast: "mc_",
  agents: "ag_",
};

function setSafe(
  target: URLSearchParams,
  key: string,
  value: string | null,
): void {
  if (!value) return;
  if (
    key === "earliest" ||
    key === "latest" ||
    key.endsWith("_earliest") ||
    key.endsWith("_latest")
  ) {
    if (isSafeTime(value)) target.set(key, value);
    return;
  }
  if (key === "mode" && (value === "demo" || value === "live")) {
    target.set(key, value);
    return;
  }
  if (
    (key === "scope" || key.endsWith("_scope") || key === "trace_scope") &&
    isImpactScope(value)
  ) {
    target.set(key, value);
    return;
  }
  if (isSafeIdentifier(value)) target.set(key, value);
}

function copyShared(from: URLSearchParams, to: URLSearchParams): void {
  for (const key of SHARED_KEYS) setSafe(to, key, from.get(key));
}

function workspaceKey(
  page: Page,
  shared: (typeof SHARED_KEYS)[number],
): string | undefined {
  const prefix = WORKSPACE_PREFIX[page];
  if (!prefix) return undefined;
  if (shared === "earliest") return `${prefix}earliest`;
  if (shared === "latest") return `${prefix}latest`;
  if (shared === "scope") return `${prefix}scope`;
  if (shared === "ip" && page === "protocols") return `${prefix}src`;
  return undefined;
}

function copyWorkspace(
  from: URLSearchParams,
  to: URLSearchParams,
  page: Page,
): void {
  const prefix = WORKSPACE_PREFIX[page];
  if (!prefix) return;
  from.forEach((value, key) => {
    if (key.startsWith(prefix)) setSafe(to, key, value);
  });
}

function liftWorkspace(from: URLSearchParams, page: Page): URLSearchParams {
  const lifted = new URLSearchParams(from);
  const prefix = WORKSPACE_PREFIX[page];
  if (!prefix) return lifted;
  const earliest = from.get(`${prefix}earliest`);
  const latest = from.get(`${prefix}latest`);
  const scope = from.get(`${prefix}scope`);
  const src = from.get(`${prefix}src`);
  if (earliest && !lifted.get("earliest"))
    setSafe(lifted, "earliest", earliest);
  if (latest && !lifted.get("latest")) setSafe(lifted, "latest", latest);
  if (scope && !lifted.get("scope")) setSafe(lifted, "scope", scope);
  if (src && !lifted.get("ip")) setSafe(lifted, "ip", src);
  return lifted;
}

/**
 * Preserve shared investigation context across Map, Protocols, Multicast,
 * Agents, and Impact. Page-owned prefixes stay on the same workspace and
 * translate to shared keys when leaving.
 */
export function navigationParams(
  search: string,
  page: Page,
  target: Page,
): URLSearchParams {
  const raw = new URLSearchParams(
    search.startsWith("?") ? search.slice(1) : search,
  );
  const source = liftWorkspace(raw, page);
  const selected = new URLSearchParams();
  copyShared(source, selected);
  if (page === target) copyWorkspace(raw, selected, page);
  const prefix = WORKSPACE_PREFIX[target];
  if (prefix && page !== target) {
    for (const key of SHARED_KEYS) {
      const mapped = workspaceKey(target, key);
      const value = selected.get(key);
      if (mapped && value) setSafe(selected, mapped, value);
    }
  }
  return selected;
}
