import { literal } from "../../data/evidence";
import type { ProtocolFilter } from "./contract";

type ValueVariants = (value: string) => readonly string[];

const IP_LITERAL = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]*)$/;

function orFields(
  fields: readonly string[],
  rawValue: string,
  variants?: ValueVariants,
  routeDomainSuffix = false,
): string {
  const values = [...new Set([rawValue, ...(variants?.(rawValue) ?? [])])].map(
    (v) => literal(v, 128),
  );
  const quoted = values.flatMap((v) =>
    routeDomainSuffix && IP_LITERAL.test(v) ? [v, `${v}%*`] : [v],
  );
  const terms = fields.flatMap((f) => quoted.map((v) => `${f}="${v}"`));
  if (terms.length === 1) return terms[0];
  return `(${terms.join(" OR ")})`;
}

/**
 * IPv4-mapped IPv6 spellings (`0:0:0:0:0:FFFF:0A2A:0014`, `0:0:0:0:0:ffff:a2a:14`)
 * of a dotted IPv4 literal, for sources such as Nexus Dashboard flows that
 * store IPv4 endpoints in mapped form. Returns [] for anything else.
 */
export function ipv4MappedVariants(value: string): string[] {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value);
  if (!m) return [];
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) return [];
  const hi = (octets[0] << 8) | octets[1];
  const lo = (octets[2] << 8) | octets[3];
  const pad = (n: number) => n.toString(16).toUpperCase().padStart(4, "0");
  return [
    `0:0:0:0:0:FFFF:${pad(hi)}:${pad(lo)}`,
    `0:0:0:0:0:ffff:${hi.toString(16)}:${lo.toString(16)}`,
  ];
}

/**
 * Builds literal-quoted SPL predicates for flow endpoints (`src`, `dst`) and
 * optional L4 `port`, supporting directional (`src -> dst`) and bidirectional
 * (`A <-> B`) matching so request and reply flows can be inspected together.
 */
export function buildFlowEndpointPredicates(options: {
  filter?: ProtocolFilter;
  srcFields: readonly string[];
  dstFields: readonly string[];
  portFields?: readonly string[];
  /** Extra spellings of an endpoint value, OR'd with the value itself. */
  endpointVariants?: ValueVariants;
  /** Also match IP endpoints carrying an F5 route-domain suffix (`ip%<id>`). */
  routeDomainSuffix?: boolean;
}): string[] {
  const {
    filter,
    srcFields,
    dstFields,
    portFields,
    endpointVariants,
    routeDomainSuffix,
  } = options;
  if (!filter) return [];
  const predicates: string[] = [];
  const endpoint = (fields: readonly string[], value: string) =>
    orFields(fields, value, endpointVariants, routeDomainSuffix);

  if (filter.bidirectional) {
    if (filter.src && filter.dst) {
      const fwd = `(${endpoint(srcFields, filter.src)} AND ${endpoint(dstFields, filter.dst)})`;
      const rev = `(${endpoint(srcFields, filter.dst)} AND ${endpoint(dstFields, filter.src)})`;
      predicates.push(`(${fwd} OR ${rev})`);
    } else if (filter.src || filter.dst) {
      const value = (filter.src ?? filter.dst)!;
      const allFields = [...new Set([...srcFields, ...dstFields])];
      predicates.push(endpoint(allFields, value));
    }
  } else {
    if (filter.src) predicates.push(endpoint(srcFields, filter.src));
    if (filter.dst) predicates.push(endpoint(dstFields, filter.dst));
  }

  if (filter.port && portFields && portFields.length > 0) {
    predicates.push(orFields(portFields, filter.port));
  }

  return predicates;
}

/**
 * Client-side bidirectional/directional check matching `buildFlowEndpointPredicates`.
 */
export function matchesFlowEndpoints(
  filter: ProtocolFilter | undefined,
  srcValue: string | undefined,
  dstValue: string | undefined,
  ports?: readonly (number | string | undefined)[],
): boolean {
  if (!filter) return true;
  const s = srcValue?.toLowerCase();
  const d = dstValue?.toLowerCase();
  const wantSrc = filter.src?.toLowerCase();
  const wantDst = filter.dst?.toLowerCase();

  if (filter.bidirectional) {
    if (wantSrc && wantDst) {
      const fwd = s === wantSrc && d === wantDst;
      const rev = s === wantDst && d === wantSrc;
      if (!fwd && !rev) return false;
    } else if (wantSrc || wantDst) {
      const target = (wantSrc ?? wantDst)!;
      if (s !== target && d !== target) return false;
    }
  } else {
    if (wantSrc && s !== wantSrc) return false;
    if (wantDst && d !== wantDst) return false;
  }

  if (filter.port && ports && ports.length > 0) {
    const matched = ports.some(
      (p) => p !== undefined && String(p) === filter.port,
    );
    if (!matched) return false;
  }
  return true;
}

/**
 * Collects unique non-empty values for `<datalist>` filter autocomplete,
 * capped to keep DOM compact.
 */
export function collectFilterSuggestions(
  values: Iterable<string | number | undefined | null>,
  limit = 24,
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    if (raw === undefined || raw === null) continue;
    const s = String(raw).trim();
    if (!s || s === "—" || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
    if (out.length >= limit) break;
  }
  return out;
}

/**
 * Builds a Splunk Web search URL for the `splunk_adm` app while preserving any
 * configured `root_endpoint` prefix and locale segment from the current path
 * (e.g. `/splunk/en-US/app/splunk_adm/protocols` -> `/splunk/en-US/app/splunk_adm/search?...`).
 * Falls back to `/app/splunk_adm/search?...` when outside Splunk Web.
 */
export function buildProtocolSearchUrl(
  params: URLSearchParams,
  pathname = typeof location === "undefined"
    ? "/app/splunk_adm/protocols"
    : location.pathname,
): string {
  const safePath = pathname.startsWith("//")
    ? `/${pathname.replace(/^\/+/, "")}`
    : pathname;
  const match = /^(.*\/app\/splunk_adm\/)[^/]+\/?$/.exec(safePath);
  const base = match?.[1] ?? "/app/splunk_adm/";
  return `${base}search?${params.toString()}`;
}
