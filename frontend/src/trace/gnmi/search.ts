import { literal } from "../../data/evidence";
import type {
  GnmiBoundedSearch,
  GnmiFamily,
  GnmiSearchOptions,
  GnmiTlsPolicyConfig,
} from "./types";

const MAX_ROWS = 2000;
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;
const SCOPE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}$/;
const UNMAPPED_SCOPE_RE = /^(unmapped|unknown|reserved)(:|$)/i;
// OpenConfig AFI-SAFI prefix leaves are 130 chars; cap at 255.
const METRIC_NAME_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,254}$/;
const INTERFACE_RE = /^[A-Za-z][A-Za-z0-9/_.:-]{0,63}$/;
const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;

export const GNMI_DEFAULT_MAX_SAMPLE_AGE = 30;
export const GNMI_COLLECTOR_MIN_VERSION = "0.163.1";
export const GNMI_RECEIVER_MATURITY = "alpha" as const;

export const GNMI_PRODUCTION_SECURITY_POLICY =
  "Production OTel gNMI (dial-in and gnmireverse dial-out) requires TLS 1.2+/1.3 with mutual certificate verification (mTLS); insecure_skip_verify and plaintext gRPC are forbidden outside isolated lab testbeds.";

export const GNMI_SOURCETYPES = ["otel:gnmi", "otel:gnmireverse"] as const;

/** Sensitive and raw fields that must never be projected from gNMI searches or rows. */
export const GNMI_FORBIDDEN_FIELDS = new Set<string>([
  "_raw",
  "credentials",
  "credential",
  "password",
  "passphrase",
  "token",
  "secret",
  "api_key",
  "community",
  "varbind_list",
  "value_raw",
  "src_user",
  "dest_user",
  "user",
  "username",
  "login",
  "cookie",
  "form_data",
  "uri_query",
  "http_url",
  "sql_statement",
  "bind_variable_value",
  "payload",
  "auth_password",
  "md5_key",
]);

/** Allowlisted fields for event-shaped gNMI queries (`| table ...`). */
export const GNMI_PROJECTED_EVENT_FIELDS = [
  "_time",
  "row_type",
  "source",
  "sourcetype",
  "atlas.scope",
  "atlas.interface",
  "atlas.ifindex",
  "atlas.vendor",
  "server.address",
  "gnmi.target",
  "gnmi.mode",
  "gnmi.transport",
  "vendor",
  "os.type",
  "host",
  "metric_name",
  "value",
  "state",
  "interface.name",
  "ifindex",
  "network_instance",
  "network-instance.name",
  "vrf",
  "neighbor_address",
  "neighbor.neighbor-address",
  "peer_ip",
  "component.name",
  "component",
  "transceiver",
  "channel.index",
  "channel",
  "queue.name",
  "queue_name",
  "qos_queue",
] as const;

export interface GnmiMstatsSpec {
  metric: string;
  agg: "latest" | "rate" | "avg";
  alias: string;
}

export const GNMI_FAMILY_METRICS: Record<
  GnmiFamily,
  { metrics: readonly GnmiMstatsSpec[]; dimensions: readonly string[] }
> = {
  interface_counters: {
    metrics: [
      {
        metric: "openconfig.interfaces.interface.state.counters.in-discards",
        agg: "latest",
        alias: "in_discards",
      },
      {
        metric: "openconfig.interfaces.interface.state.counters.out-discards",
        agg: "latest",
        alias: "out_discards",
      },
      {
        metric:
          "openconfig.interfaces.interface.state.counters.carrier-transitions",
        agg: "latest",
        alias: "carrier_transitions",
      },
      {
        metric: "openconfig.interfaces.interface.state.oper-status_state",
        agg: "latest",
        alias: "oper_status_state",
      },
    ],
    // BY only dimensions emitted on every series. Splunk mstats returns
    // zero rows if any BY dimension is absent (e.g. OTel `server.address`).
    dimensions: [
      "atlas.scope",
      "gnmi.target",
      "server.address",
      "atlas.interface",
      "atlas.ifindex",
      "state",
      "vendor",
    ],
  },
  bgp_neighbor: {
    metrics: [
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.session-state",
        agg: "latest",
        alias: "bgp_session_state",
      },
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.peer-as",
        agg: "latest",
        alias: "bgp_peer_as",
      },
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.local-as",
        agg: "latest",
        alias: "bgp_local_as",
      },
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.established-transitions",
        agg: "latest",
        alias: "bgp_established_transitions",
      },
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.received",
        agg: "latest",
        alias: "bgp_prefixes_received",
      },
      {
        metric:
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.sent",
        agg: "latest",
        alias: "bgp_prefixes_sent",
      },
    ],
    dimensions: [
      "atlas.scope",
      "gnmi.target",
      "server.address",
      "network_instance",
      "neighbor_address",
      "state",
      "vendor",
    ],
  },
  transceiver_dom: {
    metrics: [
      {
        metric:
          "openconfig.components.component.transceiver.physical-channels.channel.state.input-power.instant",
        agg: "avg",
        alias: "dom_rx_power",
      },
      {
        metric:
          "openconfig.components.component.transceiver.physical-channels.channel.state.output-power.instant",
        agg: "avg",
        alias: "dom_tx_power",
      },
      {
        metric:
          "openconfig.components.component.transceiver.physical-channels.channel.state.laser-bias-current.instant",
        agg: "avg",
        alias: "dom_laser_bias",
      },
      {
        metric:
          "openconfig.components.component.transceiver.state.temperature.instant",
        agg: "avg",
        alias: "dom_temp",
      },
      {
        metric:
          "openconfig.components.component.transceiver.state.supply-voltage.instant",
        agg: "avg",
        alias: "dom_voltage",
      },
    ],
    dimensions: [
      "atlas.scope",
      "gnmi.target",
      "server.address",
      "component",
      "atlas.interface",
      "channel",
      "vendor",
    ],
  },
  qos_queue: {
    metrics: [
      {
        metric:
          "openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-pkts",
        agg: "latest",
        alias: "oc_qos_queue_drops",
      },
      {
        metric:
          "openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-octets",
        agg: "latest",
        alias: "qos_dropped_octets",
      },
      {
        metric:
          "openconfig.qos.interfaces.interface.output.queues.queue.state.transmit-pkts",
        agg: "latest",
        alias: "qos_transmit_pkts",
      },
      {
        metric:
          "openconfig.qos.interfaces.interface.output.queues.queue.state.transmit-octets",
        agg: "latest",
        alias: "qos_transmit_octets",
      },
    ],
    dimensions: [
      "atlas.scope",
      "gnmi.target",
      "server.address",
      "atlas.interface",
      "queue_name",
      "vendor",
    ],
  },
};

/** mstats `latest_time(...)` field carrying the sample time of one metric alias. */
export function gnmiMetricTimeAlias(alias: string): string {
  return `${alias}_time`;
}

export function extractAuthorityIp(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255) return undefined;
  const v4WithPort = /^([^:]+):(\d{1,5})$/.exec(trimmed);
  if (v4WithPort) {
    const port = Number(v4WithPort[2]);
    if (port < 1 || port > 65535) return undefined;
    return IPV4_RE.test(v4WithPort[1]) ? v4WithPort[1] : undefined;
  }
  const v6WithPort = /^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(trimmed);
  if (v6WithPort) {
    const port = Number(v6WithPort[2]);
    if (port < 1 || port > 65535) return undefined;
    return IPV6_RE.test(v6WithPort[1]) && v6WithPort[1].includes(":")
      ? v6WithPort[1]
      : undefined;
  }
  if (IPV4_RE.test(trimmed)) return trimmed;
  if (IPV6_RE.test(trimmed) && trimmed.includes(":")) return trimmed;
  return undefined;
}

function authorityPredicate(raw: string): string {
  const trimmed = raw.trim();
  const auth = extractAuthorityIp(trimmed);
  if (!auth) throw new Error("Invalid gNMI authority IP.");
  const terms = [
    `"gnmi.target"="${literal(auth, 64)}"`,
    `"server.address"="${literal(auth, 64)}"`,
  ];
  if (trimmed !== auth) {
    const exact = literal(trimmed, 64);
    terms.push(`"gnmi.target"="${exact}"`, `"server.address"="${exact}"`);
  }
  return `(${terms.join(" OR ")})`;
}

function validateIndex(index: string): string {
  const safe = literal(index, 80);
  if (safe === "unconfigured_optional" || !INDEX_NAME_RE.test(safe)) {
    throw new Error("gNMI metrics index selector is unconfigured or invalid.");
  }
  return safe;
}

function validateScope(scope: string): string {
  if (!SCOPE_RE.test(scope) || UNMAPPED_SCOPE_RE.test(scope)) {
    throw new Error("gNMI search requires a valid mapped routing scope.");
  }
  return literal(scope, 253);
}

function validateWindow(earliest: number, latest: number): [number, number] {
  if (
    !Number.isFinite(earliest) ||
    !Number.isFinite(latest) ||
    earliest <= 0 ||
    latest <= earliest ||
    latest > MAX_EPOCH_SECONDS
  ) {
    throw new Error("gNMI search requires a bounded positive time window.");
  }
  return [Math.floor(earliest), Math.ceil(latest)];
}

function clampRows(maxRows?: number): number {
  const value = maxRows ?? 500;
  if (!Number.isInteger(value) || value < 1 || value > MAX_ROWS) {
    throw new Error(
      `gNMI maxRows must be an integer between 1 and ${MAX_ROWS}.`,
    );
  }
  return value + 1;
}

export function assertNoForbiddenGnmiFields(spl: string): void {
  const lower = spl.toLowerCase();
  if (/\*/.test(spl)) {
    throw new Error("Wildcard '*' is forbidden in gNMI SPL queries.");
  }
  if (/\b(join|append|multisearch)\b/i.test(spl)) {
    throw new Error("Unbounded subsearch/join commands are forbidden.");
  }
  for (const field of GNMI_FORBIDDEN_FIELDS) {
    const re = new RegExp(`(?:^|[^a-z0-9_])${field}(?:$|[^a-z0-9_])`, "i");
    if (re.test(lower)) {
      throw new Error(`Forbidden field "${field}" referenced in gNMI SPL.`);
    }
  }
}

export function stripForbiddenGnmiFields(
  row: Record<string, unknown>,
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (GNMI_FORBIDDEN_FIELDS.has(key.toLowerCase())) continue;
    clean[key] = value;
  }
  return clean;
}

/**
 * Validate collector TLS posture fail-closed: production deployments must
 * enable TLS with client/CA certs and never set `insecure` or `insecureSkipVerify`.
 */
export function validateGnmiCollectorSecurityConfig(
  config: GnmiTlsPolicyConfig,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (config.environment === "production") {
    if (!config.tlsEnabled) {
      errors.push("TLS is mandatory for production gNMI / gnmireverse.");
    }
    if (config.insecure || config.insecureSkipVerify) {
      errors.push(
        "tls.insecure and insecure_skip_verify are forbidden in production.",
      );
    }
    if (!config.caFile?.trim()) {
      errors.push("ca_file is required to verify device/collector identities.");
    }
    if (!config.certFile?.trim() || !config.keyFile?.trim()) {
      errors.push(
        "mTLS client/server cert_file and key_file are required in production.",
      );
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Build a bounded `| mstats` query for one OpenConfig telemetry family, returning
 * `{ search, earliest, latest }` so callers dispatch the Splunk search job with
 * the validated window instead of running an all-time `| mstats` search.
 */
export function buildGnmiMstatsSearchJob(
  options: GnmiSearchOptions,
): GnmiBoundedSearch {
  const index = validateIndex(options.index);
  const scope = validateScope(options.scope);
  const [earliest, latest] = validateWindow(options.earliest, options.latest);
  const headLimit = clampRows(options.maxRows);

  const spec = GNMI_FAMILY_METRICS[options.family];
  const timeAliases: string[] = [];
  const aggParts: string[] = [];
  spec.metrics.forEach((m) => {
    if (!METRIC_NAME_RE.test(m.metric)) {
      throw new Error(`Invalid metric name "${m.metric}".`);
    }
    const tAlias = gnmiMetricTimeAlias(m.alias);
    timeAliases.push(tAlias);
    aggParts.push(`${m.agg}("${m.metric}") AS ${m.alias}`);
    aggParts.push(`latest_time("${m.metric}") AS ${tAlias}`);
  });
  const aggClause = aggParts.join(" ");

  // Time bounds are job parameters (`earliest`/`latest` on the search
  // dispatch). Putting them in mstats WHERE lets Splunk strip the modifiers
  // and leave empty `AND AND` clauses.
  const whereTerms = [`index="${index}"`, `"atlas.scope"="${scope}"`];
  if (options.transport === "gnmireverse") {
    whereTerms.push(`sourcetype="otel:gnmireverse"`);
  } else if (options.transport === "dial_in") {
    whereTerms.push(`sourcetype="otel:gnmi"`);
  }
  if (options.authority) {
    whereTerms.push(authorityPredicate(options.authority));
  }
  if (options.interfaceName) {
    if (!INTERFACE_RE.test(options.interfaceName)) {
      throw new Error("Invalid gNMI interface name.");
    }
    whereTerms.push(
      `"atlas.interface"="${literal(options.interfaceName, 64)}"`,
    );
  }

  const byClause = spec.dimensions.map((d) => `"${d}"`).join(" ");
  const whereClause = whereTerms.filter(Boolean).join(" AND ");
  // Per-metric times stay on the row: _time is only the freshest of them, and
  // each value's age must be checked against its own sample time.
  const spl =
    `| mstats fillnull_value="-" ${aggClause} WHERE ${whereClause} BY ${byClause} ` +
    `| eval _time=max(${timeAliases.join(",")}) ` +
    `| sort 0 - _time | head ${headLimit}`;
  assertNoForbiddenGnmiFields(spl);
  return { search: spl, earliest, latest };
}

/**
 * Build a bounded `| mstats` query string for one OpenConfig telemetry family.
 * Prefer `buildGnmiMstatsSearchJob` so callers receive the validated `earliest`/`latest`
 * bounds for search job dispatch.
 */
export function buildGnmiMstatsSearch(options: GnmiSearchOptions): string {
  return buildGnmiMstatsSearchJob(options).search;
}

/**
 * Build a bounded event-shape query for `otel:gnmi` / `otel:gnmireverse` rows,
 * projecting strictly allowlisted fields after `| head (maxRows + 1)`.
 */
export function buildGnmiEventSearch(options: GnmiSearchOptions): string {
  const index = validateIndex(options.index);
  const scope = validateScope(options.scope);
  const [earliest, latest] = validateWindow(options.earliest, options.latest);
  const headLimit = clampRows(options.maxRows);

  const stClause =
    options.transport === "gnmireverse"
      ? `sourcetype="otel:gnmireverse"`
      : options.transport === "dial_in"
        ? `sourcetype="otel:gnmi"`
        : `(sourcetype="otel:gnmi" OR sourcetype="otel:gnmireverse")`;

  const predicates = [
    `index="${index}"`,
    `earliest=${earliest}`,
    `latest=${latest}`,
    stClause,
    `"atlas.scope"="${scope}"`,
  ];
  if (options.authority) {
    predicates.push(authorityPredicate(options.authority));
  }
  if (options.interfaceName) {
    if (!INTERFACE_RE.test(options.interfaceName)) {
      throw new Error("Invalid gNMI interface name.");
    }
    predicates.push(
      `"atlas.interface"="${literal(options.interfaceName, 64)}"`,
    );
  }

  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| table ${GNMI_PROJECTED_EVENT_FIELDS.join(" ")}`;
  assertNoForbiddenGnmiFields(spl);
  return spl;
}
