import { fingerprint, literal } from "../../data/evidence";
import { optionalJobs } from "../../data/optionalJobs";
import {
  SearchAccessDeniedError,
  requireNoSearchErrors,
  type SearchClient,
} from "../../data/searchClient";
import {
  MAX_INPUT_ROWS,
  MAX_METRICS_WINDOW_SECONDS,
  sourceForLens,
  type BaseProtocolProfile,
  type ProtocolFilter,
  type ProtocolLensId,
  type ProtocolSourceOutcome,
} from "./contract";
import {
  assertNoForbiddenFieldsInSpl,
  isFieldAllowedForLens,
  projectRowToLensAllowlist,
} from "./fields";
import { mergePickedMetricSeries } from "./metricCatalog";
import type { BoundedSearchResult, ProtocolRow } from "./runner";
import {
  queuedSearchSignal,
  SEARCH_QUEUE_TIMEOUT_DETAIL,
} from "./searchDeadline";

/**
 * Literal Splunk metric-name grammar: allows dots, colons, underscores, and
 * hyphens (e.g. `sc4snmp.IF-MIB.ifHCInOctets`, `Cisco-IOS-XE-nve-oper`) while
 * strictly forbidding `*` wildcards and whitespace/SPL operators.
 */
export const METRIC_NAME_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,127}$/;
export const METRIC_DIMENSION_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,127}$/;
export const METRIC_ALIAS_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
export const MAX_TREND_ENTITIES = 8;
export const MAX_TREND_BUCKETS = 32;

export type MetricAggregation = "avg" | "max" | "min" | "latest" | "rate";

export interface MetricSeriesSpec {
  metric: string;
  agg: MetricAggregation;
  alias: string;
}

export interface MetricFilterClause {
  field: string;
  op: "=" | "!=" | "IN";
  values: readonly string[];
}

export type MetricFilterCondition =
  | MetricFilterClause
  | { all: readonly MetricFilterCondition[] }
  | { any: readonly MetricFilterCondition[] };

export interface BoundedMetricsSummaryOptions {
  lens: ProtocolLensId;
  profile: BaseProtocolProfile;
  metrics: readonly MetricSeriesSpec[];
  dimensions: readonly string[];
  filters?: readonly MetricFilterCondition[];
  rankBy?: string;
  /** Keep the lowest ranked values when capped (e.g. down=0 states). */
  rankOrder?: "asc" | "desc";
  earliest: number;
  latest: number;
  maxRows?: number;
  signal: AbortSignal;
  keySuffix?: string;
  /** Extra catalog ids merged into the `| mstats` summary (never the trend). */
  pickedMetricIds?: readonly string[];
  /** Query source group that must match a catalog entry's `sourceGroup` to merge. */
  metricGroup?: string;
}

export interface BoundedMetricsTrendOptions extends Omit<
  BoundedMetricsSummaryOptions,
  "rankBy"
> {
  entityField: string;
  entityValues: readonly string[];
  spanSeconds?: number;
}

const VALID_AGGS = new Set<MetricAggregation>([
  "avg",
  "max",
  "min",
  "latest",
  "rate",
]);

function quoteMetricIdent(name: string): string {
  return /[:-]/.test(name) ? `"${name}"` : name;
}

function quoteDimIdent(name: string): string {
  return /[.-]/.test(name) ? `"${name}"` : name;
}

/**
 * Guards monotonic Counter64 `rate()` outputs against switch reboot counter
 * resets: returns `undefined` for negative or non-finite values instead of a
 * synthetic zero.
 */
export function clampNonNegativeRate(value: unknown): number | undefined {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n) || n < 0) return undefined;
  return n;
}

/**
 * Computes a bounded `span` in seconds (>= 10s) ensuring `ceil(duration/span)`
 * stays at or below `maxBuckets` (default 32).
 */
export function autoMetricsSpanSeconds(
  earliest: number,
  latest: number,
  maxBuckets = MAX_TREND_BUCKETS,
  requestedSpan?: number,
): number {
  const duration = Math.trunc(latest) - Math.trunc(earliest);
  if (!Number.isFinite(duration) || duration <= 0) {
    throw new Error("Metrics window must have earliest < latest.");
  }
  // Size for (cap - 1) intervals because Splunk aligns span buckets to epoch
  // boundaries, which can add 1 partial bucket at the edges.
  const effectiveDivisor = Math.max(
    1,
    Math.min(MAX_TREND_BUCKETS, Math.trunc(maxBuckets)) - 1,
  );
  const minSpan = Math.max(10, Math.ceil(duration / effectiveDivisor));
  if (requestedSpan !== undefined) {
    if (!Number.isInteger(requestedSpan) || requestedSpan < 10) {
      throw new Error("Metrics spanSeconds must be an integer >= 10.");
    }
    return Math.max(minSpan, requestedSpan);
  }
  return minSpan;
}

function validateMetricsWindow(earliest: number, latest: number): void {
  const e = Math.trunc(earliest);
  const l = Math.trunc(latest);
  if (
    !Number.isFinite(e) ||
    !Number.isFinite(l) ||
    e <= 0 ||
    l <= e ||
    l - e > MAX_METRICS_WINDOW_SECONDS
  ) {
    throw new Error(
      `Metrics window must be positive and at most ${MAX_METRICS_WINDOW_SECONDS} seconds.`,
    );
  }
}

function compileMetricFilterCondition(
  lens: ProtocolLensId,
  condition: MetricFilterCondition,
): string {
  if ("any" in condition) {
    if (!condition.any.length || condition.any.length > 64) {
      throw new Error("Metrics OR filter group must contain 1..64 conditions.");
    }
    const parts = condition.any.map((c) =>
      compileMetricFilterCondition(lens, c),
    );
    return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
  }
  if ("all" in condition) {
    if (!condition.all.length || condition.all.length > 64) {
      throw new Error(
        "Metrics AND filter group must contain 1..64 conditions.",
      );
    }
    const parts = condition.all.map((c) =>
      compileMetricFilterCondition(lens, c),
    );
    return parts.length === 1 ? parts[0] : `(${parts.join(" AND ")})`;
  }
  const clause = condition;
  if (!METRIC_DIMENSION_RE.test(clause.field)) {
    throw new Error(`Invalid metrics filter field "${clause.field}".`);
  }
  if (!isFieldAllowedForLens(lens, clause.field)) {
    throw new Error(
      `Metrics filter field "${clause.field}" is not allowlisted for protocol lens "${lens}".`,
    );
  }
  if (!clause.values.length || clause.values.length > 64) {
    throw new Error(
      `Metrics filter "${clause.field}" must provide 1..64 literal values.`,
    );
  }
  const quotedVals = clause.values.map((v) => `"${literal(v, 128)}"`);
  const lhs = quoteDimIdent(clause.field);
  if (clause.op === "IN") {
    return `${lhs} IN (${quotedVals.join(", ")})`;
  }
  if (clause.op === "=" || clause.op === "!=") {
    if (quotedVals.length !== 1) {
      throw new Error(
        `Metrics filter "${clause.field}" with "${clause.op}" requires exactly 1 value.`,
      );
    }
    return `${lhs}${clause.op}${quotedVals[0]}`;
  }
  throw new Error(
    `Unsupported metrics filter operator "${String(clause.op)}".`,
  );
}

/**
 * Builds literal-quoted `| mstats WHERE` filter conditions for probe/check
 * endpoints (`srcField` -> `dstField`) and optional L4 `portField`, supporting
 * both directional (`src -> dst`) and bidirectional (`A <-> B` or single
 * endpoint in either role) filtering.
 */
export function buildMetricFlowEndpointFilters(options: {
  filter?: ProtocolFilter;
  srcField: string;
  dstField: string;
  portField?: string;
  deviceField?: string;
}): MetricFilterCondition[] {
  const {
    filter,
    srcField,
    dstField,
    portField,
    deviceField = srcField,
  } = options;
  if (!filter) return [];
  const filters: MetricFilterCondition[] = [];

  if (filter.device) {
    filters.push({ field: deviceField, op: "=", values: [filter.device] });
  }

  if (filter.bidirectional) {
    if (filter.src && filter.dst) {
      filters.push({
        any: [
          {
            all: [
              { field: srcField, op: "=", values: [filter.src] },
              { field: dstField, op: "=", values: [filter.dst] },
            ],
          },
          {
            all: [
              { field: srcField, op: "=", values: [filter.dst] },
              { field: dstField, op: "=", values: [filter.src] },
            ],
          },
        ],
      });
    } else if (filter.src || filter.dst) {
      const target = (filter.src ?? filter.dst)!;
      if (srcField === dstField) {
        filters.push({ field: srcField, op: "=", values: [target] });
      } else {
        filters.push({
          any: [
            { field: srcField, op: "=", values: [target] },
            { field: dstField, op: "=", values: [target] },
          ],
        });
      }
    }
  } else {
    if (
      filter.src &&
      !(
        filter.device &&
        deviceField === srcField &&
        filter.src === filter.device
      )
    ) {
      filters.push({ field: srcField, op: "=", values: [filter.src] });
    }
    if (filter.dst) {
      filters.push({ field: dstField, op: "=", values: [filter.dst] });
    }
  }

  if (filter.port && portField) {
    filters.push({ field: portField, op: "=", values: [filter.port] });
  }

  return filters;
}

function validateSpecsAndDimensions(
  lens: ProtocolLensId,
  metrics: readonly MetricSeriesSpec[],
  dimensions: readonly string[],
  filters?: readonly MetricFilterCondition[],
): { aggClause: string; dimClause: string; filterClause: string } {
  if (!metrics.length) {
    throw new Error(
      `Metrics query for "${lens}" requires at least one metric.`,
    );
  }
  if (!dimensions.length) {
    throw new Error(
      `Metrics query for "${lens}" requires at least one BY dimension.`,
    );
  }
  const dimParts: string[] = [];
  const dimSet = new Set<string>();
  for (const dim of dimensions) {
    if (!METRIC_DIMENSION_RE.test(dim)) {
      throw new Error(`Invalid metrics dimension "${dim}".`);
    }
    if (!isFieldAllowedForLens(lens, dim)) {
      throw new Error(
        `Metrics dimension "${dim}" is not allowlisted for protocol lens "${lens}".`,
      );
    }
    dimSet.add(dim);
    dimParts.push(quoteDimIdent(dim));
  }
  const aggParts: string[] = [];
  const seenAliases = new Set<string>();
  for (const spec of metrics) {
    if (!VALID_AGGS.has(spec.agg)) {
      throw new Error(`Unsupported metrics aggregation "${String(spec.agg)}".`);
    }
    if (!METRIC_NAME_RE.test(spec.metric)) {
      throw new Error(`Invalid metric name "${spec.metric}".`);
    }
    if (!METRIC_ALIAS_RE.test(spec.alias)) {
      throw new Error(`Invalid metric alias "${spec.alias}".`);
    }
    if (!isFieldAllowedForLens(lens, spec.alias)) {
      throw new Error(
        `Metric alias "${spec.alias}" is not allowlisted for protocol lens "${lens}".`,
      );
    }
    if (seenAliases.has(spec.alias)) {
      throw new Error(
        `Duplicate metric alias "${spec.alias}" for protocol lens "${lens}".`,
      );
    }
    if (dimSet.has(spec.alias)) {
      throw new Error(
        `Metric alias "${spec.alias}" collides with BY dimension for protocol lens "${lens}".`,
      );
    }
    seenAliases.add(spec.alias);
    aggParts.push(
      `${spec.agg}(${quoteMetricIdent(spec.metric)}) AS ${spec.alias}`,
    );
  }
  const filterParts = (filters ?? []).map((cond) =>
    compileMetricFilterCondition(lens, cond),
  );
  return {
    aggClause: aggParts.join(" "),
    dimClause: dimParts.join(" "),
    filterClause: filterParts.length ? ` AND ${filterParts.join(" AND ")}` : "",
  };
}

/**
 * Builds a bounded entity-summary `| mstats` query (no `span=`) ranked by
 * `rankBy` (default: first metric alias) so up to `maxRows` entities fit
 * without time-bucket multiplication or oldest-first truncation.
 */
export function buildBoundedMstatsSummarySpl(
  options: Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix">,
): string {
  validateMetricsWindow(options.earliest, options.latest);
  const maxRows = options.maxRows ?? MAX_INPUT_ROWS;
  if (!Number.isInteger(maxRows) || maxRows < 1 || maxRows > MAX_INPUT_ROWS) {
    throw new Error(
      `Metrics maxRows must be an integer between 1 and ${MAX_INPUT_ROWS}.`,
    );
  }
  const idx = literal(options.profile.index, 80);
  const metrics = mergePickedMetricSeries(
    options.lens,
    options.metrics,
    options.pickedMetricIds,
    options.metricGroup,
  );
  const { aggClause, dimClause, filterClause } = validateSpecsAndDimensions(
    options.lens,
    metrics,
    options.dimensions,
    options.filters,
  );
  const rankAlias = options.rankBy ?? metrics[0].alias;
  if (!metrics.some((m) => m.alias === rankAlias)) {
    throw new Error(
      `Metrics rankBy "${rankAlias}" must match one of the requested metric aliases.`,
    );
  }
  const spl =
    `| mstats fillnull_value="-" ${aggClause} WHERE index=${idx}${filterClause} BY ${dimClause} ` +
    `| sort 0 ${options.rankOrder === "asc" ? "+" : "-"} ${rankAlias} | head ${maxRows + 1}`;
  assertNoForbiddenFieldsInSpl(options.lens, spl);
  return spl;
}

/**
 * Builds a bounded top-N sparkline/trend `| mstats ... span=<N>s` query scoped
 * strictly to `<= 8` entities and `<= 32` buckets so `entities × buckets <= 256`.
 */
export function buildBoundedMstatsTrendSpl(
  options: Omit<BoundedMetricsTrendOptions, "signal" | "keySuffix">,
): string {
  validateMetricsWindow(options.earliest, options.latest);
  if (
    !options.entityValues.length ||
    options.entityValues.length > MAX_TREND_ENTITIES
  ) {
    throw new Error(
      `Metrics trend query requires 1..${MAX_TREND_ENTITIES} entityValues.`,
    );
  }
  if (!METRIC_DIMENSION_RE.test(options.entityField)) {
    throw new Error(`Invalid entityField "${options.entityField}".`);
  }
  if (!options.dimensions.includes(options.entityField)) {
    throw new Error(
      `Metrics trend entityField "${options.entityField}" must be included in dimensions.`,
    );
  }
  const maxRows = options.maxRows ?? MAX_INPUT_ROWS;
  if (!Number.isInteger(maxRows) || maxRows < 1 || maxRows > MAX_INPUT_ROWS) {
    throw new Error(
      `Metrics maxRows must be an integer between 1 and ${MAX_INPUT_ROWS}.`,
    );
  }
  const span = autoMetricsSpanSeconds(
    options.earliest,
    options.latest,
    MAX_TREND_BUCKETS,
    options.spanSeconds,
  );
  const idx = literal(options.profile.index, 80);
  const combinedFilters: MetricFilterCondition[] = [
    ...(options.filters ?? []),
    {
      field: options.entityField,
      op: "IN",
      values: options.entityValues,
    },
  ];
  const { aggClause, dimClause, filterClause } = validateSpecsAndDimensions(
    options.lens,
    options.metrics,
    options.dimensions,
    combinedFilters,
  );
  const spl =
    `| mstats fillnull_value="-" ${aggClause} WHERE index=${idx}${filterClause} span=${span}s BY ${dimClause} ` +
    `| sort 0 - _time | head ${maxRows + 1}`;
  assertNoForbiddenFieldsInSpl(options.lens, spl);
  return spl;
}

const MSTATS_FILLNULL_SENTINEL = "-";

let metricsIndexVisibilityByClient = new WeakMap<
  SearchClient,
  Map<string, Promise<"visible" | "unknown">>
>();

/**
 * Builds the role-scoped REST probe used to check whether a metrics index
 * appears in the local search head's `datatype=metric` listing.
 */
export function buildMetricsIndexVisibilityProbeSpl(index: string): string {
  return `| rest /services/data/indexes datatype=metric count=0 | search title="${literal(index, 80)}" disabled!=1 disabled!="true" | head 1 | table title`;
}

/**
 * Probes whether a Splunk metrics index is visible in the search head's REST
 * `/services/data/indexes datatype=metric` listing.
 *
 * In distributed deployments, non-admin roles often lack
 * `dispatch_rest_to_indexers`, so indexes defined only on indexers are absent
 * from the search head listing. Consequently, an empty probe result yields
 * `"unknown"` (never `"blocked"`), while probe errors (e.g. missing REST
 * capability) return `"unknown"` and clear the cache for a later retry.
 */
function awaitWithAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(
      signal.reason instanceof Error
        ? signal.reason
        : new DOMException("Aborted", "AbortError"),
    );
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(
        signal.reason instanceof Error
          ? signal.reason
          : new DOMException("Aborted", "AbortError"),
      );
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

async function probeMetricsIndexVisibility(
  client: SearchClient,
  lens: ProtocolLensId,
  index: string,
  signal: AbortSignal,
): Promise<"visible" | "unknown"> {
  let metricsIndexVisibility = metricsIndexVisibilityByClient.get(client);
  if (!metricsIndexVisibility) {
    metricsIndexVisibility = new Map<string, Promise<"visible" | "unknown">>();
    metricsIndexVisibilityByClient.set(client, metricsIndexVisibility);
  }
  let probe = metricsIndexVisibility.get(index);
  if (!probe) {
    // Run the shared probe on its own controller so an abort by one caller
    // cannot cancel the in-flight probe and cause other live waiters to fail open.
    const probeController = new AbortController();
    const probeQueued = queuedSearchSignal(probeController.signal);
    const created = optionalJobs
      .run(sourceForLens(lens), `metrics-index-visibility:${index}`, client, {
        search: buildMetricsIndexVisibilityProbeSpl(index),
        earliest: "0",
        latest: "now",
        maxRows: 1,
        allowEmpty: true,
        overflow: "truncate",
        signal: probeQueued.signal,
        onLifecycle: probeQueued.onLifecycle,
      })
      .then((result): "visible" | "unknown" => {
        requireNoSearchErrors(result, "Metrics visibility");
        if (result.warnings.length || result.truncated)
          throw new Error("Metrics visibility is incomplete.");
        return result.rows.length > 0 ? "visible" : "unknown";
      })
      .catch((error) => {
        if (metricsIndexVisibility.get(index) === created) {
          metricsIndexVisibility.delete(index);
        }
        throw error;
      })
      .finally(() => {
        probeQueued.dispose();
      });
    // Prevent unhandled rejections if every waiter aborts before probe settles.
    created.catch(() => {});
    metricsIndexVisibility.set(index, created);
    probe = created;
  }
  try {
    return await awaitWithAbort(probe, signal);
  } catch (error) {
    if (signal.aborted) throw error;
    return "unknown";
  }
}

/** Test hook: forget cached metrics index visibility between cases. */
export function resetMetricsIndexVisibilityCache(): void {
  metricsIndexVisibilityByClient = new WeakMap();
}

function stripFillnullSentinels(
  row: ProtocolRow,
  dimensions: readonly string[],
): void {
  for (const dim of dimensions) {
    const val = row[dim];
    if (typeof val === "string" && val.trim() === MSTATS_FILLNULL_SENTINEL) {
      delete row[dim];
    }
  }
}

async function dispatchMetricsSpl(
  client: SearchClient,
  lens: ProtocolLensId,
  profile: BaseProtocolProfile,
  spl: string,
  rateAliases: readonly string[],
  dimensions: readonly string[],
  earliest: number,
  latest: number,
  maxRows: number,
  signal: AbortSignal,
  keySuffix: string,
): Promise<BoundedSearchResult> {
  const outcomeBase: ProtocolSourceOutcome = {
    source: profile.source,
    profile: profile.id,
    state: "unavailable",
    ...(profile.sharedIndexScopes?.length
      ? { sharedIndexScopes: profile.sharedIndexScopes }
      : {}),
  };
  if (profile.rotationPolicyConflict) {
    return {
      rows: [],
      capped: false,
      outcome: {
        ...outcomeBase,
        detail:
          "Profile settings changed during the selected window. Narrow the time range to one policy.",
      },
    };
  }
  if (earliest < profile.validFrom || latest > profile.validUntil) {
    return {
      rows: [],
      capped: false,
      outcome: {
        ...outcomeBase,
        detail: "Profile validity does not cover the selected UTC window.",
      },
    };
  }
  const queryDigest = await fingerprint([spl, maxRows, keySuffix]);
  signal.throwIfAborted();
  const queued = queuedSearchSignal(signal);
  const key = `${profile.source}:${profile.id}:mstats:${earliest}:${latest}:${queryDigest.slice(0, 16)}`;
  try {
    const result = await optionalJobs.run(sourceForLens(lens), key, client, {
      search: spl,
      earliest: String(Math.trunc(earliest)),
      latest: String(Math.trunc(latest)),
      maxRows,
      allowEmpty: true,
      overflow: "truncate",
      signal: queued.signal,
      onLifecycle: queued.onLifecycle,
    });
    requireNoSearchErrors(result, `${lens} metrics (${profile.id})`);
    if (result.warnings.length) {
      return {
        rows: [],
        capped: false,
        outcome: {
          ...outcomeBase,
          detail:
            "Splunk returned a search warning. Coverage cannot be confirmed.",
        },
      };
    }
    const capped = Boolean(result.truncated) || result.rows.length > maxRows;
    const rawRows =
      result.rows.length > maxRows
        ? result.rows.slice(0, maxRows)
        : result.rows;
    const rows: ProtocolRow[] = rawRows.map((row) => {
      const projected = projectRowToLensAllowlist(lens, row);
      stripFillnullSentinels(projected, dimensions);
      for (const alias of rateAliases) {
        if (alias in projected) {
          const clamped = clampNonNegativeRate(projected[alias]);
          if (clamped === undefined) {
            delete projected[alias];
          } else {
            projected[alias] = clamped;
          }
        }
      }
      return projected;
    });
    if (
      rows.length === 0 &&
      client.verifiesIndexVisibility &&
      (await probeMetricsIndexVisibility(
        client,
        lens,
        profile.index,
        signal,
      )) === "unknown"
    ) {
      return {
        rows: [],
        capped: false,
        outcome: {
          ...outcomeBase,
          state: "unavailable",
          detail: `Cannot confirm visibility of metrics index ${profile.index}; it may be empty, defined only on indexers without REST dispatch, or outside your role's searchable indexes.`,
        },
      };
    }
    return {
      rows,
      capped,
      outcome: {
        ...outcomeBase,
        state: capped ? "partial" : "complete",
        inputRows: rows.length,
        capped,
        ...(capped ? { detail: `Capped at ${maxRows} rows.` } : {}),
      },
    };
  } catch (error) {
    if (error instanceof SearchAccessDeniedError) {
      return {
        rows: [],
        capped: false,
        outcome: {
          ...outcomeBase,
          state: "blocked",
          detail: "Caller lacks access to this metrics index.",
        },
      };
    }
    if (signal.aborted) throw error;
    return {
      rows: [],
      capped: false,
      outcome: {
        ...outcomeBase,
        state: "unavailable",
        detail: queued.queueTimedOut()
          ? SEARCH_QUEUE_TIMEOUT_DETAIL
          : error instanceof Error
            ? error.message
            : "Metrics search failed.",
      },
    };
  } finally {
    queued.dispose();
  }
}

export async function runBoundedMetricsSummary(
  client: SearchClient,
  options: BoundedMetricsSummaryOptions,
): Promise<BoundedSearchResult> {
  const maxRows = options.maxRows ?? MAX_INPUT_ROWS;
  let spl: string;
  let metrics: MetricSeriesSpec[];
  try {
    metrics = mergePickedMetricSeries(
      options.lens,
      options.metrics,
      options.pickedMetricIds,
      options.metricGroup,
    );
    spl = buildBoundedMstatsSummarySpl(options);
  } catch (error) {
    return {
      rows: [],
      capped: false,
      outcome: {
        source: options.profile.source,
        profile: options.profile.id,
        state: "unavailable",
        detail:
          error instanceof Error
            ? error.message
            : "Metrics summary query could not be built.",
        ...(options.profile.sharedIndexScopes?.length
          ? { sharedIndexScopes: options.profile.sharedIndexScopes }
          : {}),
      },
    };
  }
  const rateAliases = metrics
    .filter((m) => m.agg === "rate")
    .map((m) => m.alias);
  return dispatchMetricsSpl(
    client,
    options.lens,
    options.profile,
    spl,
    rateAliases,
    options.dimensions,
    options.earliest,
    options.latest,
    maxRows,
    options.signal,
    options.keySuffix ?? "summary",
  );
}

export async function runBoundedMetricsTrend(
  client: SearchClient,
  options: BoundedMetricsTrendOptions,
): Promise<BoundedSearchResult> {
  const maxRows = options.maxRows ?? MAX_INPUT_ROWS;
  let spl: string;
  try {
    spl = buildBoundedMstatsTrendSpl(options);
  } catch (error) {
    return {
      rows: [],
      capped: false,
      outcome: {
        source: options.profile.source,
        profile: options.profile.id,
        state: "unavailable",
        detail:
          error instanceof Error
            ? error.message
            : "Metrics trend query could not be built.",
        ...(options.profile.sharedIndexScopes?.length
          ? { sharedIndexScopes: options.profile.sharedIndexScopes }
          : {}),
      },
    };
  }
  const rateAliases = options.metrics
    .filter((m) => m.agg === "rate")
    .map((m) => m.alias);
  return dispatchMetricsSpl(
    client,
    options.lens,
    options.profile,
    spl,
    rateAliases,
    options.dimensions,
    options.earliest,
    options.latest,
    maxRows,
    options.signal,
    options.keySuffix ?? "trend",
  );
}
