import { isObject, literal, normalizeIp, validText } from "../../data/evidence";
import { parseCidr } from "../model";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_POLICY_BASIS,
  FMC_POLICY_INTENT_LABEL,
  FMC_POLICY_SOURCETYPE,
  type FmcNetworkSelector,
  type FmcPolicyRule,
  type FmcPolicySearchOptions,
  type FmcPolicySnapshotMetadata,
  type FmcPortSelector,
  type FmcRuleAction,
} from "./types";

export const FMC_POLICY_DEFAULT_MAX_ROWS = 256;
export const FMC_POLICY_MAX_ROWS = 10000;
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;

/**
 * Strict allowlist of projected fields for `cisco:sfw:policy` queries.
 * Excludes raw event text, credentials, tokens, cookies, URL lists, and
 * user-identity fields.
 */
export const FMC_POLICY_PROJECTED_FIELDS = [
  "_time",
  "_indextime",
  "host",
  "source",
  "sourcetype",
  "index",
  "id",
  "name",
  "type",
  "domain_uuid",
  "policy_id",
  "policy_name",
  "rule_id",
  "rule_name",
  "rule_index",
  "ruleIndex",
  "section",
  "category",
  "enabled",
  "action",
  "protocol",
  "source_zones",
  "destination_zones",
  "source_networks",
  "destination_networks",
  "source_ports",
  "destination_ports",
  "log_begin",
  "log_end",
  "send_events_to_fmc",
  "defaultAction.action",
  "defaultAction.type",
  "defaultAction.id",
  "metadata.domain.name",
  "sourceZones.objects{}.name",
  "destinationZones.objects{}.name",
  "sourceNetworks.objects{}.name",
  "sourceNetworks.literals{}.value",
  "destinationNetworks.objects{}.name",
  "destinationNetworks.literals{}.value",
  "sourcePorts.objects{}.name",
  "sourcePorts.literals{}.port",
  "sourcePorts.literals{}.protocol",
  "destinationPorts.objects{}.name",
  "destinationPorts.literals{}.port",
  "destinationPorts.literals{}.protocol",
  "rules{}.id",
  "rules{}.name",
  "rules{}.ruleIndex",
  "rules{}.action",
  "rules{}.enabled",
  "rules{}.section",
  "rules{}.sourceZones.objects{}.name",
  "rules{}.destinationZones.objects{}.name",
  "rules{}.sourceNetworks.objects{}.name",
  "rules{}.sourceNetworks.literals{}.value",
  "rules{}.destinationNetworks.objects{}.name",
  "rules{}.destinationNetworks.literals{}.value",
  "rules{}.destinationPorts.objects{}.name",
  "rules{}.destinationPorts.literals{}.port",
  "rules{}.destinationPorts.literals{}.protocol",
] as const;

const COLLECTION_CAVEAT =
  "Cisco Security Cloud sbg_sfw_api_input deletes prior events before polling and omits explicit event timestamps, so _time reflects Splunk receipt time rather than an immutable policy archive or FTD packet enforcement.";

function validateIndexes(index: string | readonly string[]): string[] {
  const list = typeof index === "string" ? [index] : [...index];
  if (!list.length || list.length > 16) {
    throw new Error("Configure between 1 and 16 FMC policy indexes.");
  }
  const seen = new Set<string>();
  const validated: string[] = [];
  for (const raw of list) {
    const safe = literal(raw, 80);
    if (
      safe === "unconfigured_optional" ||
      safe === "unconfigured_dns" ||
      !INDEX_NAME_RE.test(safe)
    ) {
      throw new Error(
        `FMC policy index selector "${safe}" is unconfigured or invalid.`,
      );
    }
    if (!seen.has(safe)) {
      seen.add(safe);
      validated.push(safe);
    }
  }
  return validated;
}

/**
 * Build a bounded, allowlisted SPL query against `cisco:sfw:policy` for
 * configured Access Control Policy intent. Never queries `cisco:sfw:estreamer`
 * and never projects `_raw`.
 */
export function buildFmcPolicySearch(options: FmcPolicySearchOptions): string {
  if (options.schemaQualified !== true) {
    throw new Error(
      "FMC policy schema is not qualified (adm_fmc_policy_schema_qualified=0).",
    );
  }

  const indexes = validateIndexes(options.index);
  if (
    !Number.isFinite(options.earliest) ||
    !Number.isFinite(options.latest) ||
    options.earliest < 0 ||
    options.latest <= options.earliest ||
    options.latest > MAX_EPOCH_SECONDS
  ) {
    throw new Error("FMC policy search requires a valid bounded time window.");
  }

  const maxRows = options.maxRows ?? FMC_POLICY_DEFAULT_MAX_ROWS;
  if (
    !Number.isInteger(maxRows) ||
    maxRows < 1 ||
    maxRows > FMC_POLICY_MAX_ROWS
  ) {
    throw new Error(
      `FMC policy maxRows must be an integer between 1 and ${FMC_POLICY_MAX_ROWS}.`,
    );
  }

  const indexClause =
    indexes.length === 1
      ? `index="${indexes[0]}"`
      : `(${indexes.map((name) => `index="${name}"`).join(" OR ")})`;

  const filters: string[] = [
    indexClause,
    `earliest=${Math.floor(options.earliest)}`,
    `latest=${Math.ceil(options.latest)}`,
    `sourcetype="${FMC_POLICY_SOURCETYPE}"`,
  ];

  if (options.authorities !== undefined) {
    if (!options.authorities.length || options.authorities.length > 32) {
      throw new Error("FMC policy authorities must contain 1 to 32 hosts.");
    }
    const hosts = options.authorities
      .map((host) => `"${literal(host, 253)}"`)
      .join(",");
    filters.push(`host IN (${hosts})`);
  }

  if (options.policyName !== undefined) {
    const safePolicy = literal(options.policyName, 128);
    filters.push(`(policy_name="${safePolicy}" OR name="${safePolicy}")`);
  }

  const headLimit = maxRows + 1;
  return (
    `search ${filters.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath ` +
    `| table ${FMC_POLICY_PROJECTED_FIELDS.join(" ")}`
  );
}

function asArray(value: unknown): string[] {
  if (value === undefined || value === null || value === "") return [];
  if (Array.isArray(value)) {
    return value
      .flatMap((entry) =>
        typeof entry === "string" || typeof entry === "number"
          ? [String(entry)]
          : [],
      )
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (typeof value === "string") {
    return value
      .split(/[,\n|]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeAction(raw: unknown): {
  action: FmcRuleAction;
  rawAction: string;
} {
  const rawAction =
    typeof raw === "string" && raw.trim()
      ? raw.trim().toUpperCase()
      : "UNKNOWN";
  switch (rawAction) {
    case "ALLOW":
      return { action: "allow", rawAction };
    case "TRUST":
      return { action: "trust", rawAction };
    case "BLOCK":
    case "BLOCK_RESET":
    case "BLOCK_INTERACTIVE":
    case "BLOCK_RESET_INTERACTIVE":
    case "DENY":
      return { action: "deny", rawAction };
    case "MONITOR":
      return { action: "monitor", rawAction };
    default:
      return { action: "other", rawAction };
  }
}

function parseNetworkToken(token: string): FmcNetworkSelector {
  const trimmed = token.trim();
  const lower = trimmed.toLowerCase();
  if (
    lower === "any" ||
    lower === "any-ipv4" ||
    lower === "any-ipv6" ||
    trimmed === "0.0.0.0/0" ||
    trimmed === "::/0"
  ) {
    return { kind: "any", label: trimmed };
  }
  if (trimmed.includes("/")) {
    const parsed = parseCidr(trimmed);
    if (typeof parsed !== "string") {
      return { kind: "cidr", cidr: trimmed };
    }
    return { kind: "named_object", name: trimmed };
  }
  try {
    const ip = normalizeIp(trimmed);
    if (!ip.includes(":")) {
      return { kind: "cidr", cidr: `${ip}/32`, label: trimmed };
    }
  } catch {
    // Not a literal IP; treat as an unexpanded FMC network object name.
  }
  return { kind: "named_object", name: trimmed };
}

function parseNetworkField(
  flatValue: unknown,
  literalValues: unknown,
  objectNames: unknown,
): FmcNetworkSelector {
  const tokens = [
    ...asArray(flatValue),
    ...asArray(literalValues),
    ...asArray(objectNames),
  ];
  if (!tokens.length) {
    return { kind: "named_object", name: "unparsed" };
  }
  const items = tokens.map(parseNetworkToken);
  if (items.length === 1) return items[0];
  return { kind: "list", items };
}

function parsePortToken(
  token: string,
  fallbackProto?: string,
): FmcPortSelector {
  const trimmed = token.trim();
  if (!trimmed || trimmed.toLowerCase() === "any") {
    return { kind: "any" };
  }
  const protoPrefix = /^(tcp|udp|sctp|icmp)\/(.+)$/i.exec(trimmed);
  const protoText = (protoPrefix?.[1] ?? fallbackProto ?? "any").toLowerCase();
  const portExpr = (protoPrefix?.[2] ?? trimmed).trim();
  const protocol: "tcp" | "udp" | "sctp" | "icmp" | "any" =
    protoText === "tcp" ||
    protoText === "udp" ||
    protoText === "sctp" ||
    protoText === "icmp"
      ? protoText
      : "any";

  if (portExpr.toLowerCase() === "any") {
    return { kind: "port", protocol, from: 1, to: 65535, label: trimmed };
  }
  const rangeMatch = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(portExpr);
  if (rangeMatch) {
    const from = Number(rangeMatch[1]);
    const to = rangeMatch[2] ? Number(rangeMatch[2]) : from;
    if (
      Number.isInteger(from) &&
      Number.isInteger(to) &&
      from >= 1 &&
      to <= 65535 &&
      from <= to
    ) {
      return { kind: "port", protocol, from, to, label: trimmed };
    }
  }
  return { kind: "named_port", name: trimmed };
}

function parsePortField(
  flatPorts: unknown,
  literalPorts: unknown,
  literalProtocols: unknown,
  objectNames: unknown,
  fallbackProtocol: unknown,
): FmcPortSelector {
  const protoDefault = asArray(fallbackProtocol)[0];
  const litPorts = asArray(literalPorts);
  const litProtos = asArray(literalProtocols);
  const items: FmcPortSelector[] = [];

  for (const token of asArray(flatPorts)) {
    items.push(parsePortToken(token, protoDefault));
  }
  for (let i = 0; i < litPorts.length; i++) {
    items.push(parsePortToken(litPorts[i], litProtos[i] ?? protoDefault));
  }
  for (const name of asArray(objectNames)) {
    items.push(
      name.toLowerCase() === "any"
        ? { kind: "any" }
        : { kind: "named_port", name },
    );
  }

  if (!items.length) {
    if (protoDefault && protoDefault.toLowerCase() !== "any") {
      return parsePortToken("any", protoDefault);
    }
    return { kind: "any" };
  }
  return items.length === 1 ? items[0] : { kind: "list", items };
}

function parseBool(value: unknown, defaultValue: boolean): boolean {
  if (typeof value === "boolean") return value;
  if (value === 1 || value === "1" || value === "true" || value === "True") {
    return true;
  }
  if (value === 0 || value === "0" || value === "false" || value === "False") {
    return false;
  }
  return defaultValue;
}

function parseNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value.trim())) {
    return Number(value.trim());
  }
  return undefined;
}

function extractNestedNames(container: unknown): string[] {
  if (!isObject(container) || !Array.isArray(container.objects)) return [];
  return container.objects
    .filter((item): item is Record<string, unknown> => isObject(item))
    .map((item) => item.name)
    .filter(
      (name): name is string =>
        typeof name === "string" && name.trim().length > 0,
    );
}

function extractNestedLiterals(container: unknown): string[] {
  if (!isObject(container) || !Array.isArray(container.literals)) return [];
  return container.literals
    .filter((item): item is Record<string, unknown> => isObject(item))
    .map((item) => item.value)
    .filter(
      (val): val is string => typeof val === "string" && val.trim().length > 0,
    );
}

function extractNestedPortLiterals(container: unknown): {
  ports: string[];
  protocols: string[];
} {
  if (!isObject(container) || !Array.isArray(container.literals)) {
    return { ports: [], protocols: [] };
  }
  const ports: string[] = [];
  const protocols: string[] = [];
  for (const item of container.literals) {
    if (!isObject(item)) continue;
    const port =
      typeof item.port === "string" || typeof item.port === "number"
        ? String(item.port).trim()
        : "";
    const proto =
      typeof item.protocol === "string" ? item.protocol.trim() : "any";
    if (port) {
      ports.push(port);
      protocols.push(proto);
    } else if (proto && proto.toLowerCase() !== "any") {
      ports.push("any");
      protocols.push(proto);
    }
  }
  return { ports, protocols };
}

/** Collapse identical Splunk multivalue fields; conflicting values stay unknown. */
function firstMatchingText(value: unknown, max: number): string | undefined {
  const candidates = Array.isArray(value) ? value : [value];
  const texts = [
    ...new Set(
      candidates
        .map((item) =>
          typeof item === "string" || typeof item === "number"
            ? String(item).trim()
            : "",
        )
        .filter((item) => validText(item, max)),
    ),
  ];
  return texts.length === 1 ? texts[0] : undefined;
}

function normalizeSingleRuleRow(
  raw: Record<string, unknown>,
  fallbackIndex: number,
): FmcPolicyRule | undefined {
  const policyId =
    firstMatchingText(raw.policy_id, 255) ?? firstMatchingText(raw.id, 255);
  const policyName =
    firstMatchingText(raw.policy_name, 255) ?? firstMatchingText(raw.name, 255);
  const ruleId =
    firstMatchingText(raw.rule_id, 255) ?? firstMatchingText(raw.id, 255);
  const ruleName =
    firstMatchingText(raw.rule_name, 255) ?? firstMatchingText(raw.name, 255);

  const { action, rawAction } = normalizeAction(
    raw.action ??
      (isObject(raw.defaultAction) ? raw.defaultAction.action : undefined) ??
      raw["defaultAction.action"],
  );

  if (!policyName && !ruleName) return undefined;
  if (rawAction === "UNKNOWN" && !ruleName) return undefined;

  const ruleIndex =
    parseNumber(raw.rule_index ?? raw.ruleIndex) ?? fallbackIndex;
  const nestedDestPorts = extractNestedPortLiterals(raw.destinationPorts);

  return {
    policyId: policyId ?? policyName ?? `policy-${fallbackIndex}`,
    policyName: policyName ?? policyId ?? "unnamed-policy",
    ruleId: ruleId ?? ruleName ?? `rule-${ruleIndex}`,
    ruleName: ruleName ?? ruleId ?? `rule-${ruleIndex}`,
    ruleIndex,
    ...(validText(raw.section, 64) ? { section: raw.section } : {}),
    enabled: parseBool(raw.enabled, true),
    action,
    rawAction,
    sourceZones: [
      ...asArray(raw.source_zones),
      ...asArray(raw["sourceZones.objects{}.name"]),
      ...extractNestedNames(raw.sourceZones),
    ],
    destinationZones: [
      ...asArray(raw.destination_zones),
      ...asArray(raw["destinationZones.objects{}.name"]),
      ...extractNestedNames(raw.destinationZones),
    ],
    source: parseNetworkField(
      raw.source_networks,
      [
        ...asArray(raw["sourceNetworks.literals{}.value"]),
        ...extractNestedLiterals(raw.sourceNetworks),
      ],
      [
        ...asArray(raw["sourceNetworks.objects{}.name"]),
        ...extractNestedNames(raw.sourceNetworks),
      ],
    ),
    destination: parseNetworkField(
      raw.destination_networks,
      [
        ...asArray(raw["destinationNetworks.literals{}.value"]),
        ...extractNestedLiterals(raw.destinationNetworks),
      ],
      [
        ...asArray(raw["destinationNetworks.objects{}.name"]),
        ...extractNestedNames(raw.destinationNetworks),
      ],
    ),
    ports: parsePortField(
      raw.destination_ports,
      [
        ...asArray(raw["destinationPorts.literals{}.port"]),
        ...nestedDestPorts.ports,
      ],
      [
        ...asArray(raw["destinationPorts.literals{}.protocol"]),
        ...nestedDestPorts.protocols,
      ],
      [
        ...asArray(raw["destinationPorts.objects{}.name"]),
        ...extractNestedNames(raw.destinationPorts),
      ],
      raw.protocol,
    ),
    ...(raw.log_begin !== undefined
      ? { logBegin: parseBool(raw.log_begin, false) }
      : {}),
    ...(raw.log_end !== undefined
      ? { logEnd: parseBool(raw.log_end, false) }
      : {}),
    basis: FMC_POLICY_BASIS,
    isObservedEnforcement: false,
    runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
    intentLabel: FMC_POLICY_INTENT_LABEL,
    ...(validText(raw.host, 255) ? { authority: raw.host } : {}),
    ...(parseNumber(raw._time) !== undefined
      ? { receiptTime: parseNumber(raw._time) }
      : {}),
    ...(parseNumber(raw._indextime) !== undefined
      ? { indexedTime: parseNumber(raw._indextime) }
      : {}),
  };
}

/**
 * Parse `cisco:sfw:policy` rows returned by Splunk or synthetic fixtures into
 * normalized `FmcPolicyRule` records. Never labels snapshots as enforcement.
 */
export function parseFmcPolicyRows(
  rows: readonly Record<string, unknown>[],
  options: { maxRows?: number; schemaQualified?: boolean } = {},
): {
  rules: FmcPolicyRule[];
  metadata: FmcPolicySnapshotMetadata;
  rejected: number;
  warnings: string[];
} {
  const maxRows = options.maxRows ?? FMC_POLICY_DEFAULT_MAX_ROWS;
  const truncated = rows.length > maxRows;
  const bounded = rows.slice(0, maxRows);
  const rules: FmcPolicyRule[] = [];
  let rejected = 0;

  bounded.forEach((row, index) => {
    if (!isObject(row)) {
      rejected += 1;
      return;
    }
    if (Array.isArray(row.rules)) {
      const policyId = validText(row.id, 255)
        ? row.id
        : validText(row.policy_id, 255)
          ? row.policy_id
          : `policy-${index + 1}`;
      const policyName = validText(row.name, 255)
        ? row.name
        : validText(row.policy_name, 255)
          ? row.policy_name
          : policyId;
      for (let i = 0; i < row.rules.length; i++) {
        const nested = row.rules[i];
        if (!isObject(nested)) {
          rejected += 1;
          continue;
        }
        const merged: Record<string, unknown> = {
          ...nested,
          policy_id: policyId,
          policy_name: policyName,
          rule_id: nested.id ?? nested.rule_id,
          rule_name: nested.name ?? nested.rule_name,
          host: row.host,
          _time: row._time,
          _indextime: row._indextime,
        };
        const parsed = normalizeSingleRuleRow(merged, i + 1);
        if (parsed) rules.push(parsed);
        else rejected += 1;
      }
      return;
    }
    const parsed = normalizeSingleRuleRow(row, index + 1);
    if (parsed) rules.push(parsed);
    else rejected += 1;
  });

  const warnings: string[] = [];
  if (truncated) {
    warnings.push(
      `FMC policy snapshot exceeded ${maxRows} rows; results are truncated and incomplete.`,
    );
  }
  if (rejected > 0) {
    warnings.push(
      `${rejected} FMC policy row(s) lacked required policy/rule/action fields and were rejected.`,
    );
  }
  if (options.schemaQualified !== true) {
    warnings.push(
      "adm_fmc_policy_schema_qualified=0: schema is not qualified on the target deployment.",
    );
  }

  return {
    rules,
    metadata: {
      basis: FMC_POLICY_BASIS,
      isObservedEnforcement: false,
      runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
      sourcetype: FMC_POLICY_SOURCETYPE,
      snapshotLabel: FMC_POLICY_INTENT_LABEL,
      collectionCaveat: COLLECTION_CAVEAT,
      schemaQualified: options.schemaQualified === true,
      truncated,
    },
    rejected,
    warnings,
  };
}
