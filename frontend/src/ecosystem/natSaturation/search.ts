import {
  EVIDENCE_LIMITS,
  literal,
  validateSelection,
  type EvidenceSelection,
  type EvidenceWindow,
} from "../../data/evidence";
import type { SupplementalSourceConfiguration } from "../../data/evidenceConfig";
import {
  assertActiveSource,
  baseSearch,
  filteredSupplementalTail,
  indexSelector,
  lateWindow,
  quotedList,
} from "../shared";
import {
  NAT_SATURATION_COLUMNS,
  NAT_SATURATION_EVENT_CONTRACTS,
  NAT_SATURATION_LATE_SECONDS,
  SC4SNMP_SESSION_CONTRACT,
} from "./contracts";
import type { NatSaturationSource } from "./types";

const DEFAULT_FINGERPRINT =
  "if(isnotnull(_bkt) AND isnotnull(_cd),sha256(json_array(index,_bkt,_cd)),null())";

function rawTermGroup(terms: readonly string[]): string {
  if (!terms.length) throw new Error("Empty raw-term predicate.");
  return (
    "(" + terms.map((term) => '"' + literal(term) + '"').join(" OR ") + ")"
  );
}

function rawTermAnd(terms: readonly string[]): string {
  if (!terms.length) throw new Error("Empty raw-term conjunction.");
  return (
    "(" + terms.map((term) => '"' + literal(term) + '"').join(" AND ") + ")"
  );
}

/**
 * Indexed/raw-term-safe predicates pushed into the base search BEFORE `| head`
 * so unrelated events on the same sourcetype/host do not exhaust the 10,001 cap.
 */
function natSourceBasePredicate(
  natSource: Exclude<NatSaturationSource, "sc4snmp_session">,
): string {
  switch (natSource) {
    case "asa_nat":
      return rawTermGroup([
        "201002",
        "201003",
        "201011",
        "201012",
        "202010",
        "202011",
        "305005",
        "305006",
        "321001",
      ]);
    case "pan_session":
      return (
        '((sourcetype="' +
        literal("pan:system") +
        '" AND ' +
        rawTermGroup([
          "nat-pool-exhausted",
          "nat-oversubscription",
          "dp-session-table-full",
          "session-table-full",
          "session-table-utilization",
          "dataplane-session-limit",
          "ctd-session-exhausted",
        ]) +
        ') OR (sourcetype="' +
        literal("pan:traffic") +
        '" AND ' +
        rawTermGroup(["resources-unavailable", "nat-failure"]) +
        "))"
      );
    case "fortigate_session":
      return (
        "(" +
        [
          ...[
            "0100022800",
            "0100022801",
            "0100022921",
            "0100022922",
            "0100040704",
          ].map((id) => '"' + literal(id) + '"'),
          rawTermAnd(["conserve", "mode"]),
          rawTermAnd(["session", "table"]),
          rawTermAnd(["nat", "port"]),
          rawTermAnd(["ip", "pool", "exhausted"]),
        ].join(" OR ") +
        ")"
      );
    case "f5_snat":
      return (
        '((sourcetype="' +
        literal("f5:bigip:syslog") +
        '" AND "' +
        literal("01010029") +
        '" NOT ' +
        rawTermGroup(["01070417", "01220002", "AUDIT"]) +
        ') OR (sourcetype="' +
        literal("f5:bigip:icontrol") +
        '" AND ' +
        rawTermGroup([
          "snat_pool",
          "pool_name",
          "pool",
          "active_connections",
          "cur_conns",
          "port_exhaustion_count",
          "error_count",
          "utilization_pct",
        ]) +
        "))"
      );
    case "aws_natgw":
      return (
        '("' +
        literal("AWS/NATGateway") +
        '" AND ' +
        rawTermGroup(["ErrorPortAllocation", "ActiveConnectionCount"]) +
        ")"
      );
  }
}

/** Literal Splunk metric-name grammar: forbids `*` wildcards and SPL operators. */
export const NAT_METRIC_NAME_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,127}$/;
export const NAT_METRIC_DIMENSION_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,127}$/;
export const NAT_METRIC_ALIAS_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

function quoteMetricIdent(name: string): string {
  return /[:-]/.test(name) ? `"${name}"` : name;
}

function quoteDimIdent(name: string): string {
  return /[.-]/.test(name) ? `"${name}"` : name;
}

export function natSaturationSearchWindow(
  selection: EvidenceSelection,
): EvidenceWindow {
  return lateWindow(selection, NAT_SATURATION_LATE_SECONDS);
}

/**
 * Local lens-agnostic bounded `| mstats` summary builder for SC4SNMP session-table
 * MIBs (`CISCO-FIREWALL-MIB`, `HOST-RESOURCES-MIB`). Quotes hyphenated metric
 * names, omits `span=` on summary, forbids wildcards, and ranks before `head`.
 */
export function buildNatMstatsSearch(
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
  options: {
    metricsIndex?: string;
    maxRows?: number;
    statType?: string;
    splitByStatDimensions?: boolean;
  } = {},
): string {
  const selection = validateSelection(input);
  const targetIndexes = options.metricsIndex
    ? [options.metricsIndex]
    : config.indexes;
  const idxClause = indexSelector(targetIndexes, true);
  const authorities = assertActiveSource(
    SC4SNMP_SESSION_CONTRACT,
    config,
    selection,
  );
  const maxRows = options.maxRows ?? EVIDENCE_LIMITS.records;
  if (
    !Number.isInteger(maxRows) ||
    maxRows < 1 ||
    maxRows > EVIDENCE_LIMITS.input
  ) {
    throw new Error(
      `SC4SNMP mstats maxRows must be between 1 and ${EVIDENCE_LIMITS.input}.`,
    );
  }
  const aggParts: string[] = [];
  for (const spec of SC4SNMP_SESSION_CONTRACT.metrics) {
    if (!NAT_METRIC_NAME_RE.test(spec.metric))
      throw new Error(`Invalid metric name "${spec.metric}".`);
    if (!NAT_METRIC_ALIAS_RE.test(spec.alias))
      throw new Error(`Invalid metric alias "${spec.alias}".`);
    aggParts.push(
      `${spec.agg}(${quoteMetricIdent(spec.metric)}) AS ${spec.alias}`,
    );
  }
  const dimensions = options.splitByStatDimensions
    ? [
        ...SC4SNMP_SESSION_CONTRACT.dimensions,
        "cfwConnectionStatService",
        "cfwConnectionStatType",
      ]
    : SC4SNMP_SESSION_CONTRACT.dimensions;
  const dimParts = dimensions.map((dim) => {
    if (!NAT_METRIC_DIMENSION_RE.test(dim))
      throw new Error(`Invalid metric dimension "${dim}".`);
    return quoteDimIdent(dim);
  });
  let statTypeClause = "";
  if (options.statType !== undefined) {
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(options.statType)) {
      throw new Error("Invalid SC4SNMP cfwConnectionStatType filter.");
    }
    statTypeClause = ` AND cfwConnectionStatType="${literal(options.statType, 64)}"`;
  }
  const rankBy = literal(SC4SNMP_SESSION_CONTRACT.rankBy, 64);
  if (!SC4SNMP_SESSION_CONTRACT.metrics.some((m) => m.alias === rankBy))
    throw new Error(`Invalid mstats rankBy "${rankBy}".`);
  return (
    `| mstats ${aggParts.join(" ")} WHERE ${idxClause} AND host IN (${quotedList(authorities)})${statTypeClause} BY ${dimParts.join(" ")} ` +
    `| sort 0 - ${rankBy} | head ${maxRows + 1}`
  );
}

/**
 * Bounded, isolated SPL search for one NAT/session saturation vendor sensor.
 *
 * Enforces:
 * - active + schemaQualified=1 + non-placeholder index + verified `nat_gateway` mapping
 * - source-identifying predicates pushed before `| head 10001`
 * - `| head 10001` strictly BEFORE projection (`rex` / `spath` / `eval`) for event sources
 * - `input_count` computed over all rows read right after `| head 10001` (before `| where`)
 * - allowlisted `nat_*` columns only, with `_raw` explicitly dropped
 * - exact `supplemental_completion` envelope accounting for event sources
 */
export function buildNatSaturationSearch(
  natSource: NatSaturationSource,
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
  options: {
    metricsIndex?: string;
    maxRows?: number;
    statType?: string;
    splitByStatDimensions?: boolean;
  } = {},
): string {
  if (natSource === "sc4snmp_session") {
    return buildNatMstatsSearch(config, input, options);
  }
  const contract = NAT_SATURATION_EVENT_CONTRACTS[natSource];
  if (!contract)
    throw new Error("Unsupported NAT saturation source: " + natSource);
  const selection = validateSelection(input);
  indexSelector(config.indexes, true);
  const authorities = assertActiveSource(contract, config, selection);
  return [
    baseSearch(contract, config, authorities) +
      " " +
      natSourceBasePredicate(natSource),
    ...filteredSupplementalTail(
      NAT_SATURATION_COLUMNS,
      contract.projection,
      "nat_source_match=1",
      contract.oversized,
      DEFAULT_FINGERPRINT,
    ),
  ].join("\n");
}
