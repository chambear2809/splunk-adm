import { useEffect, useRef, useState } from "react";
import type { Row } from "../rows";
import { isImpactScope } from "../impact/url";
import { requireNoSearchErrors, type SearchClient } from "./searchClient";

export const SUGGEST_MIN_CHARS = 3;
export const SUGGEST_DEBOUNCE_MS = 300;
export const SUGGEST_LIMIT = 20;
export const LOCAL_SUGGEST_LIMIT = 8;
const PREFIX = /^[A-Za-z0-9][A-Za-z0-9.:-]{2,62}$/;
const EMPTY_SUMMARY_INDEXES: readonly string[] = [];

export interface EndpointSuggestion {
  value: string;
  label?: string;
  kind?: string;
  source: "page" | "server";
}
export interface EndpointSuggestResult {
  suggestions: EndpointSuggestion[];
  truncated: boolean;
}
export type EndpointSuggestState =
  | { status: "idle" }
  | { status: "loading" }
  | ({ status: "ready" } & EndpointSuggestResult)
  | { status: "error"; error: string };

/** Normalized prefix accepted by `adm_ip_suggest`, or undefined. */
export function suggestPrefix(query: string): string | undefined {
  const value = query.trim();
  if (!PREFIX.test(value)) return undefined;
  return value.includes(":") ? value.toLowerCase() : value;
}

export const suggestScope = (scope: string): string | undefined => {
  const value = scope.trim();
  return isImpactScope(value) &&
    !/^(unknown|reserved)$/i.test(value) &&
    !/^unmapped:/i.test(value)
    ? value
    : undefined;
};

export function endpointSuggestSearch(prefix: string, scope: string): string {
  const safePrefix = suggestPrefix(prefix);
  const safeScope = suggestScope(scope);
  if (!safePrefix || !safeScope)
    throw new Error("Endpoint suggestions need a valid prefix and scope.");
  return `| \`adm_ip_suggest(${safePrefix},${safeScope})\``;
}

export function endpointSuggestSnapshotSearch(
  prefix: string,
  scope: string,
): string {
  const safePrefix = suggestPrefix(prefix);
  const safeScope = suggestScope(scope);
  if (!safePrefix || !safeScope)
    throw new Error("Endpoint suggestions need a valid prefix and scope.");
  return `| \`adm_ip_suggest_from_summary(${safePrefix},${safeScope})\``;
}

/** Snapshot-backed suggestions for IP-first lookup before a scope is known. */
export function endpointSuggestIdentitySearch(
  prefix: string,
  scope = "",
  start?: number,
  end?: number,
): string {
  const safePrefix = suggestPrefix(prefix);
  if (!safePrefix)
    throw new Error("Endpoint suggestions need a valid address prefix.");
  const safeScope = scope ? suggestScope(scope) : undefined;
  if (scope && !safeScope)
    throw new Error("Invalid endpoint suggestion scope.");
  const interval =
    Number.isFinite(start) &&
    Number.isFinite(end) &&
    (end as number) > (start as number)
      ? ` AND tonumber(valid_from)<${end} AND (isnull(valid_end) OR tonumber(valid_end)>${start})`
      : "";
  const scopeFilter = safeScope ? ` AND scope="${safeScope}"` : "";
  return `search \`adm_identity_snapshot_read\` | where like(address,"${safePrefix}%")${scopeFilter}${interval} | eval ip=address, label=entity_name, row_type="suggestion", truncated=0 | table row_type ip label entity_kind truncated | head ${SUGGEST_LIMIT + 1}`;
}

export const endpointSuggestUnscopedSearch = (prefix: string) =>
  endpointSuggestIdentitySearch(prefix);

const text = (value: unknown): string | undefined =>
  typeof value === "string" && value.trim() ? value.trim() : undefined;

export function parseEndpointSuggestions(
  rows: readonly Row[],
): EndpointSuggestResult {
  const seen = new Set<string>();
  const suggestions: EndpointSuggestion[] = [];
  let truncated = false;
  for (const row of rows) {
    if (row.truncated === "1" || row.truncated === 1) truncated = true;
    if (row.row_type !== "suggestion") continue;
    const value = text(row.ip);
    if (!value || seen.has(value) || !PREFIX.test(value)) continue;
    seen.add(value);
    const label = text(row.label);
    const kind = text(row.entity_kind);
    suggestions.push({
      value,
      source: "server",
      ...(label ? { label } : {}),
      ...(kind ? { kind } : {}),
    });
  }
  if (suggestions.length > SUGGEST_LIMIT) {
    suggestions.length = SUGGEST_LIMIT;
    truncated = true;
  }
  return { suggestions, truncated };
}

export async function fetchEndpointSuggestions(
  client: SearchClient,
  scope: string,
  prefix: string,
  signal: AbortSignal,
  start?: number,
  end?: number,
  summaryIndexes: readonly string[] = EMPTY_SUMMARY_INDEXES,
): Promise<EndpointSuggestResult> {
  const run = async (
    search: string,
    earliest: number | string = "-24h",
    latest: number | string = "now",
  ) =>
    parseEndpointSuggestions(
      requireNoSearchErrors(
        await client.search({
          search,
          earliest: String(earliest),
          latest: String(latest),
          maxRows: SUGGEST_LIMIT + 1,
          overflow: "truncate",
          allowEmpty: true,
          signal,
          budget: { serverSeconds: 10, clientMilliseconds: 12000 },
        }),
        "Endpoint suggestions",
      ).rows,
    );
  const identityQuery = endpointSuggestIdentitySearch(
    prefix,
    scope,
    start,
    end,
  );
  const safePrefix = suggestPrefix(prefix)!;
  const selectors = summaryIndexes.map((name) => {
    if (!/^[a-z][a-z0-9_-]{0,79}$/.test(name))
      throw new Error("Invalid configured summary index.");
    return `index=${name}`;
  });
  const identity = run(identityQuery);
  let conversation: Promise<EndpointSuggestResult> | undefined;
  if (
    selectors.length &&
    typeof start === "number" &&
    typeof end === "number" &&
    Number.isFinite(start) &&
    Number.isFinite(end) &&
    start >= 0 &&
    end > start &&
    end - start <= 86400
  ) {
    const network = scope ? ` AND scope="${suggestScope(scope)}"` : "";
    const query = [
      `search (${selectors.join(" OR ")}) source="adm:conversation" adm_record="conversation"`,
      `where coalesce(tonumber(contract_version),1)=\`adm_data_contract_version\` AND (scope!="default" OR tostring(scope_mapping_verified)="1")${network} AND tonumber(first_seen)<${end} AND tonumber(last_seen)>=${start}`,
      `eval ip=mvappend(if(like(client_ip,"${safePrefix}%"),client_ip,null()),if(like(server_ip,"${safePrefix}%"),server_ip,null()))`,
      "mvexpand ip",
      "where isnotnull(ip)",
      "dedup ip",
      'eval row_type="suggestion", truncated=0',
      `head ${SUGGEST_LIMIT + 1}`,
      "table row_type ip truncated",
    ].join(" | ");
    conversation = run(
      query,
      Math.floor(start / 300) * 300,
      Math.floor(end / 300) * 300 + 300,
    );
  }
  const results = await Promise.allSettled(
    [identity, conversation].filter(
      (value): value is Promise<EndpointSuggestResult> => !!value,
    ),
  );
  const successful = results.flatMap((result) =>
    result.status === "fulfilled" ? [result.value] : [],
  );
  if (!successful.length) {
    const failure = results.find((result) => result.status === "rejected");
    throw failure?.status === "rejected"
      ? failure.reason
      : new Error("Endpoint suggestions are unavailable.");
  }
  const merged = new Map<string, EndpointSuggestion>();
  let truncated = false;
  for (const result of successful) {
    truncated ||= result.truncated;
    for (const suggestion of result.suggestions)
      if (!merged.has(suggestion.value))
        merged.set(suggestion.value, suggestion);
  }
  return {
    suggestions: [...merged.values()].slice(0, SUGGEST_LIMIT),
    truncated: truncated || merged.size > SUGGEST_LIMIT,
  };
}

/**
 * Debounces typed input and aborts the superseded request. One instance serves one input.
 */
export class EndpointSuggester {
  private timer: ReturnType<typeof setTimeout> | undefined;
  private controller: AbortController | undefined;
  private last = "";
  constructor(
    private readonly client: SearchClient,
    private readonly onChange: (state: EndpointSuggestState) => void,
    private readonly delay = SUGGEST_DEBOUNCE_MS,
  ) {}
  private cancel() {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.controller?.abort();
    this.controller = undefined;
  }
  update(
    scope: string,
    query: string,
    start?: number,
    end?: number,
    summaryIndexes: readonly string[] = EMPTY_SUMMARY_INDEXES,
  ) {
    const safeScope = suggestScope(scope);
    const prefix = suggestPrefix(query);
    const effectiveScope = safeScope ?? "";
    const key = prefix
      ? JSON.stringify([effectiveScope, prefix, start, end, summaryIndexes])
      : "";
    if (key && key === this.last) return;
    this.last = key;
    this.cancel();
    if ((scope && !safeScope) || !prefix) {
      this.onChange({ status: "idle" });
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      const controller = new AbortController();
      this.controller = controller;
      this.onChange({ status: "loading" });
      fetchEndpointSuggestions(
        this.client,
        effectiveScope,
        prefix,
        controller.signal,
        start,
        end,
        summaryIndexes,
      ).then(
        (result) => {
          if (controller.signal.aborted) return;
          this.controller = undefined;
          this.onChange({ status: "ready", ...result });
        },
        (error: unknown) => {
          if (controller.signal.aborted) return;
          this.controller = undefined;
          this.last = "";
          this.onChange({
            status: "error",
            error:
              error instanceof Error
                ? error.message
                : "Endpoint suggestions are unavailable.",
          });
        },
      );
    }, this.delay);
  }
  dispose() {
    this.last = "";
    this.cancel();
  }
}

/** Page suggestions first (in their given order), then distinct server rows. */
export function mergeEndpointSuggestions(
  local: readonly string[],
  query: string,
  server: readonly EndpointSuggestion[] = [],
  limit = SUGGEST_LIMIT,
): EndpointSuggestion[] {
  const needle = query.trim().toLowerCase();
  const seen = new Set<string>();
  const merged: EndpointSuggestion[] = [];
  for (const value of local) {
    if (merged.length >= Math.min(LOCAL_SUGGEST_LIMIT, limit)) break;
    if (seen.has(value) || value === query.trim()) continue;
    if (needle && !value.toLowerCase().includes(needle)) continue;
    seen.add(value);
    merged.push({ value, source: "page" });
  }
  for (const row of server) {
    if (merged.length >= limit) break;
    if (seen.has(row.value) || row.value === query.trim()) continue;
    seen.add(row.value);
    merged.push(row);
  }
  return merged;
}

/** Server suggestions for text the user typed; idle without a client or scope. */
export function useEndpointSuggestions(
  client: SearchClient | undefined,
  scope: string,
  query: string,
  start?: number,
  end?: number,
  summaryIndexes: readonly string[] = EMPTY_SUMMARY_INDEXES,
): EndpointSuggestState {
  const [state, setState] = useState<EndpointSuggestState>({ status: "idle" });
  const suggester = useRef<EndpointSuggester>();
  useEffect(() => {
    if (!client) {
      suggester.current = undefined;
      setState({ status: "idle" });
      return;
    }
    const instance = new EndpointSuggester(client, setState);
    suggester.current = instance;
    return () => {
      instance.dispose();
      if (suggester.current === instance) suggester.current = undefined;
    };
  }, [client]);
  useEffect(() => {
    suggester.current?.update(scope, query, start, end, summaryIndexes);
  }, [client, scope, query, start, end, summaryIndexes]);
  return state;
}
