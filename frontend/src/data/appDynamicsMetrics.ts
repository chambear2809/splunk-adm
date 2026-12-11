import { checkedAppDynamicsIndexes } from "./appdynamicsEvidence";
import {
  appDynamicsInventoryConfigClient,
  configuredHttpsOrigin,
  type AppDynamicsInventoryConfigClient,
  type SupplementalSourceConfiguration,
} from "./evidenceConfig";
import { splQuoted } from "./evidence";
import { requireNoSearchErrors, type SearchClient } from "./searchClient";
import { resolveTime } from "./timeBounds";
import type { Row } from "../rows";

export interface AppDynamicsMetricTier {
  id: string;
  name: string;
}

export interface AppDynamicsMetricSelection {
  authority: string;
  scope: string;
  applicationId: string;
  tiers: readonly AppDynamicsMetricTier[];
  earliest: string;
  latest: string;
  timezone?: string;
}

export interface AppDynamicsMetricSample {
  sampleAt: number;
  tier: string;
  transaction: string;
  transactionId: string;
  callsPerMinute?: number;
  averageResponseMs?: number;
  errorsPerMinute?: number;
}

export interface AppDynamicsMetricResult {
  samples: AppDynamicsMetricSample[];
  earliest: number;
  latest: number;
}

const SOURCETYPE = "appdynamics_custom_metrics";
const MAX_WINDOW = 86400;
const GRACE = 600;
const text = (value: unknown, field: string): string => {
  if (typeof value !== "string" || !value || value.length > 512)
    throw new Error(`Invalid AppDynamics metric ${field}.`);
  return value;
};

function metricPath(value: unknown):
  | {
      tier: string;
      transaction: string;
      metric: string;
    }
  | undefined {
  const path = text(value, "metric path");
  const match =
    /^Business Transaction Performance\|Business Transactions\|([^|]+)\|([^|]+)\|(Calls per Minute|Average Response Time \(ms\)|Errors per Minute)$/.exec(
      path,
    );
  if (!match) return undefined;
  return { tier: match[1], transaction: match[2], metric: match[3] };
}

function payload(row: Row): Record<string, unknown> {
  if (typeof row._raw !== "string" || row._raw.length > 65536)
    throw new Error("Invalid or oversized AppDynamics metric record.");
  try {
    const raw: unknown = JSON.parse(row._raw);
    if (raw && typeof raw === "object" && !Array.isArray(raw))
      return raw as Record<string, unknown>;
  } catch {
    // Report the invalid record without exposing indexed data.
  }
  throw new Error("Invalid AppDynamics metric record.");
}

function checkConfiguration(
  source: SupplementalSourceConfiguration,
  selection: AppDynamicsMetricSelection,
) {
  if (
    source.source !== "appdynamics_inventory" ||
    source.state !== "active" ||
    source.error ||
    !source.schemaQualified
  )
    throw new Error("AppDynamics source is not active and schema-qualified.");
  const indexes = checkedAppDynamicsIndexes(source);
  const mapping = source.mappings.filter(
    (item) =>
      item.observer_kind === "appd_controller" &&
      item.observer === selection.authority &&
      item.scope === selection.scope &&
      item.mapping_status === "verified",
  );
  if (mapping.length !== 1 || !mapping[0].controller_origin)
    throw new Error("AppDynamics Controller authority mapping is unavailable.");
  const origin = configuredHttpsOrigin(mapping[0].controller_origin);
  if (
    !selection.tiers.length ||
    new Set(selection.tiers.map((t) => t.name)).size !== selection.tiers.length
  )
    throw new Error("AppDynamics tier selection is ambiguous.");
  return { indexes, origin };
}

const numeric = (value: unknown) =>
  typeof value === "number" && Number.isFinite(value) && value >= 0
    ? value
    : undefined;

export async function loadControllerApm(
  client: SearchClient,
  selection: AppDynamicsMetricSelection,
  signal: AbortSignal,
  configurationClient: AppDynamicsInventoryConfigClient = appDynamicsInventoryConfigClient,
): Promise<AppDynamicsMetricResult> {
  const capturedNow = Date.now() / 1000;
  const requestedStart = resolveTime(
    selection.earliest,
    selection.timezone,
    capturedNow,
  );
  const requestedEnd = resolveTime(
    selection.latest,
    selection.timezone,
    capturedNow,
  );
  if (
    requestedStart === undefined ||
    requestedEnd === undefined ||
    Math.min(requestedEnd, capturedNow) <= requestedStart
  )
    throw new Error("Invalid AppDynamics metric window.");
  const latest = Math.min(requestedEnd, capturedNow);
  const earliest = Math.max(requestedStart, latest - MAX_WINDOW);
  const before = await configurationClient.readAppDynamicsInventory(signal);
  const { indexes, origin } = checkConfiguration(before.source, selection);
  if (!/^\d{1,20}$/.test(selection.applicationId))
    throw new Error("Invalid AppDynamics application ID.");
  const indexClause =
    indexes.length === 1
      ? `index=${indexes[0]}`
      : `(${indexes.map((i) => `index=${i}`).join(" OR ")})`;
  const search = `search ${indexClause} sourcetype="${SOURCETYPE}" | spath output=adm_appd_app path=application_id | spath output=adm_appd_origin path=controller_url | spath output=adm_appd_path path=metricPath | search adm_appd_app=${splQuoted(selection.applicationId)} adm_appd_origin=${splQuoted(origin)} adm_appd_path="Business Transaction Performance|Business Transactions|*" | fields _raw index`;
  const result = requireNoSearchErrors(
    await client.search({
      search,
      earliest: String(Math.floor(earliest)),
      latest: String(Math.min(capturedNow, requestedEnd + GRACE)),
      maxRows: 2000,
      budget: { serverSeconds: 25, clientMilliseconds: 30000 },
      allowEmpty: true,
      signal,
    }),
    "AppDynamics APM search",
  );
  if (result.warnings.length || result.truncated)
    throw new Error("AppDynamics APM search was incomplete.");
  const after = await configurationClient.readAppDynamicsInventory(signal);
  if (before.fingerprint !== after.fingerprint)
    throw new Error("AppDynamics configuration changed during the search.");
  const tierByName = new Map(selection.tiers.map((tier) => [tier.name, tier]));
  const cells = new Map<
    string,
    {
      tier: string;
      transaction: string;
      transactionId: string;
      sampleAt: number;
      values: Map<string, number>;
      conflicts: boolean;
    }
  >();
  for (const row of result.rows) {
    if (typeof row.index !== "string" || !indexes.includes(row.index))
      throw new Error("AppDynamics metric index is not configured.");
    const raw = payload(row);
    if (
      String(raw.application_id) !== selection.applicationId ||
      raw.controller_url !== origin
    )
      continue;
    const parsed = metricPath(raw.metricPath);
    if (!parsed || typeof raw.metricName !== "string") continue;
    const nativeId = /^BTM\|BTs\|BT:(\d+)\|Component:(\d+)\|([^|]+)$/.exec(
      raw.metricName,
    );
    const tier = tierByName.get(parsed.tier);
    if (
      !tier ||
      !nativeId ||
      nativeId[2] !== tier.id ||
      nativeId[3] !== parsed.metric
    )
      continue;
    if (!Array.isArray(raw.metricValues) || raw.metricValues.length > 1440)
      throw new Error("Invalid AppDynamics metric values.");
    for (const pair of raw.metricValues) {
      if (!pair || typeof pair !== "object" || Array.isArray(pair))
        throw new Error("Invalid AppDynamics metric value pair.");
      const object = pair as Record<string, unknown>;
      const ms = numeric(object.startTimeInMillis);
      const value = numeric(object.value);
      const count = numeric(object.count);
      if (ms === undefined || ms % 60000 !== 0 || value === undefined || !count)
        continue;
      const sampleAt = ms / 1000;
      if (sampleAt < earliest || sampleAt >= latest) continue;
      const key = JSON.stringify([
        sampleAt,
        tier.id,
        nativeId[1],
        parsed.transaction,
      ]);
      const cell = cells.get(key) ?? {
        tier: parsed.tier,
        transaction: parsed.transaction,
        transactionId: nativeId[1],
        sampleAt,
        values: new Map(),
        conflicts: false,
      };
      const prior = cell.values.get(parsed.metric);
      if (prior !== undefined && prior !== value) cell.conflicts = true;
      else cell.values.set(parsed.metric, value);
      cells.set(key, cell);
    }
  }
  const samples = [...cells.values()]
    .filter((cell) => !cell.conflicts)
    .map((cell) => ({
      sampleAt: cell.sampleAt,
      tier: cell.tier,
      transaction: cell.transaction,
      transactionId: cell.transactionId,
      ...(cell.values.has("Calls per Minute")
        ? { callsPerMinute: cell.values.get("Calls per Minute") }
        : {}),
      ...(cell.values.has("Average Response Time (ms)")
        ? { averageResponseMs: cell.values.get("Average Response Time (ms)") }
        : {}),
      ...(cell.values.has("Errors per Minute")
        ? { errorsPerMinute: cell.values.get("Errors per Minute") }
        : {}),
    }))
    .sort(
      (a, b) =>
        b.sampleAt - a.sampleAt ||
        a.tier.localeCompare(b.tier) ||
        a.transaction.localeCompare(b.transaction),
    );
  return { samples, earliest, latest };
}
