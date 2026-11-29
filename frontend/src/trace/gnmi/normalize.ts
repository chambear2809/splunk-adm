import {
  GNMI_DEFAULT_MAX_SAMPLE_AGE,
  GNMI_PRODUCTION_SECURITY_POLICY,
  GNMI_RECEIVER_MATURITY,
  extractAuthorityIp,
  gnmiMetricTimeAlias,
  stripForbiddenGnmiFields,
} from "./search";
import type {
  GnmiBgpNeighborSample,
  GnmiContextRequest,
  GnmiCounterSample,
  GnmiInterfaceHealthSample,
  GnmiNormalizationResult,
  GnmiOperStatusSample,
  GnmiQosQueueSample,
  GnmiQualificationStatus,
  GnmiTransceiverDomSample,
  GnmiTransportMode,
  GnmiVendor,
} from "./types";

const IFACE_RE = /^[A-Za-z][A-Za-z0-9/_.:-]{0,63}$/;
const IFINDEX_RE = /^[1-9]\d{0,9}$/;
const IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9/_.:-]{0,63}$/;

const VALID_OPER_STATUSES = new Set([
  "UP",
  "DOWN",
  "TESTING",
  "UNKNOWN",
  "DORMANT",
  "NOT_PRESENT",
  "LOWER_LAYER_DOWN",
]);

const VALID_BGP_STATES = new Set([
  "IDLE",
  "CONNECT",
  "ACTIVE",
  "OPENSENT",
  "OPENCONFIRM",
  "ESTABLISHED",
]);

const INTERFACE_COUNTER_METRICS: Record<string, string> = {
  "openconfig.interfaces.interface.state.counters.in-discards": "in-discards",
  "openconfig.interfaces.interface.state.counters.out-discards": "out-discards",
  "openconfig.interfaces.interface.state.counters.carrier-transitions":
    "carrier-transitions",
  "openconfig.interfaces.interface.state.counters.in-octets": "in-octets",
  "openconfig.interfaces.interface.state.counters.out-octets": "out-octets",
  "openconfig.interfaces.interface.state.counters.in-errors": "in-errors",
  "openconfig.interfaces.interface.state.counters.out-errors": "out-errors",
};

const OPER_STATUS_METRICS = new Set([
  "openconfig.interfaces.interface.state.oper-status_state",
  "openconfig.interfaces.interface.state.oper-status",
]);

function text(row: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const value = row[key];
    if (typeof value === "string") {
      const trimmed = value.trim();
      if (trimmed && trimmed !== "-" && trimmed.length <= 512) return trimmed;
    }
  }
  return "";
}

function sampleTime(value: unknown): number {
  if (typeof value === "number") return value;
  if (typeof value !== "string" || !value.trim()) return NaN;
  const seconds = Number(value);
  return Number.isFinite(seconds) ? seconds : Date.parse(value) / 1000;
}

function finiteNumber(value: unknown): number {
  if (typeof value === "number") return Number.isFinite(value) ? value : NaN;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : NaN;
  }
  return NaN;
}

function detectVendor(row: Record<string, unknown>): GnmiVendor {
  const raw = text(
    row,
    "atlas.vendor",
    "vendor",
    "os.type",
    "nos",
    "yang_module_origin",
  ).toLowerCase();
  if (!raw) return "unknown";
  if (/arista|eos/.test(raw)) return "arista";
  if (/juniper|junos/.test(raw)) return "juniper";
  if (/nokia|srlinux|sros|sr_linux|sr-os/.test(raw)) return "nokia";
  if (/sonic/.test(raw)) return "sonic";
  if (/cisco|nxos|nx-os|iosxr|ios-xr|iosxe|ios-xe/.test(raw)) return "cisco";
  return "unknown";
}

function detectTransport(row: Record<string, unknown>): GnmiTransportMode {
  const mode = text(row, "gnmi.mode", "gnmi.transport").toLowerCase();
  const src = text(row, "source").toLowerCase();
  const st = text(row, "sourcetype").toLowerCase();
  if (
    mode === "gnmireverse" ||
    mode === "dial_out" ||
    src === "gnmireverse" ||
    st === "otel:gnmireverse"
  ) {
    return "gnmireverse";
  }
  return "dial_in";
}

function resolveAuthority(row: Record<string, unknown>): string | undefined {
  const explicitKeys = ["server.address", "gnmi.target", "target"] as const;
  let sawExplicit = false;
  for (const key of explicitKeys) {
    const val = text(row, key);
    if (val) {
      sawExplicit = true;
      const ip = extractAuthorityIp(val);
      if (ip) return ip;
    }
  }
  if (sawExplicit) return undefined;
  const host = text(row, "host");
  return host ? extractAuthorityIp(host) : undefined;
}

function hasMstatsAlias(row: Record<string, unknown>): boolean {
  const aliasKeys = [
    "in_discards",
    "out_discards",
    "carrier_transitions",
    "oper_status_state",
    "bgp_session_state",
    "bgp_peer_as",
    "bgp_local_as",
    "bgp_established_transitions",
    "bgp_prefixes_received",
    "bgp_prefixes_sent",
    "dom_rx_power",
    "dom_tx_power",
    "dom_laser_bias",
    "dom_temp",
    "dom_voltage",
    "oc_qos_queue_drops",
    "qos_dropped_octets",
    "qos_transmit_pkts",
    "qos_transmit_octets",
  ];
  return aliasKeys.some((k) => row[k] !== undefined);
}

interface InterfaceAccumulator {
  interface: string;
  ifIndex?: string;
  authority: string;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  qualification: GnmiQualificationStatus;
  operStatus?: GnmiOperStatusSample;
  counters: Map<string, GnmiCounterSample>;
}

interface BgpAccumulator {
  authority: string;
  networkInstance: string;
  peerAddress: string;
  peerAs?: number;
  localAs?: number;
  sessionState?: string;
  receivedPrefixes?: number;
  sentPrefixes?: number;
  establishedTransitions?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  timestamps: Record<string, number>;
}

interface DomAccumulator {
  authority: string;
  component: string;
  interface?: string;
  channel?: number;
  inputPowerDbm?: number;
  outputPowerDbm?: number;
  laserBiasMa?: number;
  temperatureC?: number;
  supplyVoltageV?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  timestamps: Record<string, number>;
}

interface QosAccumulator {
  authority: string;
  interface: string;
  queueName: string;
  ifIndex?: string;
  droppedPkts?: number;
  droppedOctets?: number;
  transmitPkts?: number;
  transmitOctets?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  timestamps: Record<string, number>;
}

function emptyResult(warnings: string[] = []): GnmiNormalizationResult {
  return {
    interfaces: [],
    bgpNeighbors: [],
    transceiverDom: [],
    qosQueues: [],
    ambiguousKeys: [],
    rejectedCount: 0,
    staleCount: 0,
    warnings,
    maturity: GNMI_RECEIVER_MATURITY,
    tlsRequiredNote: GNMI_PRODUCTION_SECURITY_POLICY,
  };
}

/**
 * Normalize multi-vendor OpenConfig gNMI rows (from `otel:gnmi`, `otel:gnmireverse`,
 * `atlas:gnmi:pilot`, or `| mstats` queries) across all four supported OpenConfig
 * families: interface counters, BGP neighbors, transceiver DOM, and QoS queues.
 *
 * Enforces exact `atlas.scope`, bounded window + `maxSampleAge`, strict fail-closed
 * ambiguity detection, and never projects `_raw`, credentials, community, or `src_user`.
 */
export function normalizeGnmiRows(
  rows: readonly unknown[],
  request: GnmiContextRequest,
): GnmiNormalizationResult {
  const { scope, earliest, latest } = request;
  const maxAge = request.maxSampleAge ?? GNMI_DEFAULT_MAX_SAMPLE_AGE;
  if (
    !scope ||
    earliest === undefined ||
    latest === undefined ||
    !Number.isFinite(earliest) ||
    !Number.isFinite(latest) ||
    !Number.isFinite(maxAge) ||
    maxAge <= 0
  ) {
    return emptyResult();
  }

  const minAllowedTime = Math.max(earliest, latest - maxAge);
  const interfaces = new Map<string, InterfaceAccumulator>();
  const ifaceIndexByName = new Map<string, string>();
  const ambiguousIfaces = new Set<string>();

  const bgpMap = new Map<string, BgpAccumulator>();
  const ambiguousBgp = new Set<string>();

  const domMap = new Map<string, DomAccumulator>();
  const ambiguousDom = new Set<string>();

  const qosMap = new Map<string, QosAccumulator>();
  const ambiguousQos = new Set<string>();

  let rejectedCount = 0;
  let staleCount = 0;

  const recordInterfaceReading = (params: {
    authority: string;
    iface: string;
    ifIndex: string;
    when: number;
    metricName: string;
    sample: number;
    state: string;
    vendor: GnmiVendor;
    transport: GnmiTransportMode;
    isPilot: boolean;
  }): boolean => {
    const {
      authority,
      iface,
      ifIndex,
      when,
      metricName,
      sample,
      state,
      vendor,
      transport,
      isPilot,
    } = params;
    if (!IFACE_RE.test(iface)) return false;
    if (isPilot && !IFINDEX_RE.test(ifIndex)) return false;
    if (ifIndex && !IFINDEX_RE.test(ifIndex)) return false;

    const isOper = OPER_STATUS_METRICS.has(metricName);
    const counterLabel = INTERFACE_COUNTER_METRICS[metricName];
    if (!isOper && !counterLabel) return false;

    const normalizedState = state.toUpperCase();
    if (isOper) {
      if (isPilot) {
        if (sample !== 1 || !VALID_OPER_STATUSES.has(normalizedState)) {
          return false;
        }
      } else {
        if (
          !VALID_OPER_STATUSES.has(normalizedState) ||
          (Number.isFinite(sample) && sample !== 1)
        ) {
          return false;
        }
      }
    } else {
      if (!Number.isFinite(sample) || sample < 0) return false;
    }

    const key = ifIndex ? `${authority}|${ifIndex}` : `${authority}|${iface}`;
    const nameKey = `${authority}|name:${iface}`;
    if (ifIndex) {
      const priorIdx = ifaceIndexByName.get(nameKey);
      if (priorIdx && priorIdx !== ifIndex) {
        ambiguousIfaces.add(key);
        ambiguousIfaces.add(`${authority}|${priorIdx}`);
        return true;
      }
      ifaceIndexByName.set(nameKey, ifIndex);
    }

    const existing = interfaces.get(key) ?? {
      interface: iface,
      ...(ifIndex ? { ifIndex } : {}),
      authority,
      vendor,
      transport,
      qualification: isPilot ? "qualified_pilot" : "unqualified",
      counters: new Map<string, GnmiCounterSample>(),
    };

    if (existing.interface !== iface) {
      ambiguousIfaces.add(key);
      return true;
    }
    if (!isPilot || transport === "gnmireverse" || vendor !== "unknown") {
      existing.qualification = "unqualified";
    }
    if (existing.vendor === "unknown" && vendor !== "unknown") {
      existing.vendor = vendor;
    }
    if (transport === "gnmireverse") {
      existing.transport = "gnmireverse";
    }

    if (isOper) {
      if (!existing.operStatus || when > existing.operStatus.sampledAt) {
        existing.operStatus = { value: normalizedState, sampledAt: when };
      }
    } else if (counterLabel) {
      const prev = existing.counters.get(counterLabel);
      if (!prev || when > prev.sampledAt) {
        existing.counters.set(counterLabel, { value: sample, sampledAt: when });
      }
    }
    interfaces.set(key, existing);
    return true;
  };

  for (const value of rows) {
    if (!value || typeof value !== "object" || Array.isArray(value)) continue;
    const row = stripForbiddenGnmiFields(value as Record<string, unknown>);

    const rowType = text(row, "row_type");
    const source = text(row, "source");
    const sourcetype = text(row, "sourcetype");
    const metric = text(row, "metric_name");
    const mstatsRow = !metric && hasMstatsAlias(row);

    if (
      rowType &&
      rowType !== "interface_context" &&
      rowType !== "gnmi_metric"
    ) {
      continue;
    }
    if (
      rowType === "interface_context" &&
      source &&
      source !== "atlas:gnmi:pilot" &&
      source !== "otel:gnmi" &&
      source !== "gnmireverse"
    ) {
      continue;
    }
    if (
      sourcetype &&
      sourcetype !== "otel:gnmi" &&
      sourcetype !== "otel:gnmireverse"
    ) {
      continue;
    }
    if (!metric && !mstatsRow) {
      continue;
    }

    if (text(row, "atlas.scope") !== scope) {
      rejectedCount++;
      continue;
    }

    const authority = resolveAuthority(row);
    if (!authority) {
      rejectedCount++;
      continue;
    }

    const rowWhen = sampleTime(row._time ?? row.sampled_at ?? row.sampledAt);
    if (!Number.isFinite(rowWhen)) {
      rejectedCount++;
      continue;
    }
    if (rowWhen < minAllowedTime) {
      staleCount++;
      continue;
    }
    if (rowWhen >= latest) {
      rejectedCount++;
      continue;
    }

    const vendor = detectVendor(row);
    const transport = detectTransport(row);
    const isPilot =
      rowType === "interface_context" &&
      source === "atlas:gnmi:pilot" &&
      sourcetype === "otel:gnmi" &&
      transport === "dial_in";

    const processPoint = (
      metricName: string,
      rawVal: unknown,
      rawState: string,
      when: number,
    ) => {
      const sample = finiteNumber(rawVal);

      // 1. Interface counters / oper-status
      if (
        OPER_STATUS_METRICS.has(metricName) ||
        Object.hasOwn(INTERFACE_COUNTER_METRICS, metricName)
      ) {
        const iface = text(
          row,
          "atlas.interface",
          "interface.name",
          "interface",
        );
        const ifIndex = text(row, "atlas.ifindex", "ifindex");
        const ok = recordInterfaceReading({
          authority,
          iface,
          ifIndex,
          when,
          metricName,
          sample,
          state: rawState || (typeof rawVal === "string" ? rawVal : ""),
          vendor,
          transport,
          isPilot,
        });
        if (!ok) rejectedCount++;
        return;
      }

      // 2. BGP neighbor state
      if (
        metricName.startsWith(
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.",
        ) ||
        metricName.startsWith("openconfig.bgp.neighbor.")
      ) {
        const networkInstance = text(
          row,
          "network_instance",
          "network-instance.name",
          "vrf",
        );
        const peerRaw = text(
          row,
          "neighbor_address",
          "neighbor.neighbor-address",
          "peer_ip",
          "neighbor_ip",
        );
        const peerAddress = extractAuthorityIp(peerRaw);
        if (
          !networkInstance ||
          !IDENT_RE.test(networkInstance) ||
          !peerAddress
        ) {
          rejectedCount++;
          return;
        }
        const key = `${authority}|${networkInstance}|${peerAddress}`;
        const acc = bgpMap.get(key) ?? {
          authority,
          networkInstance,
          peerAddress,
          sampledAt: when,
          vendor,
          transport,
          timestamps: {},
        };
        if (acc.vendor === "unknown" && vendor !== "unknown") {
          acc.vendor = vendor;
        }
        if (transport === "gnmireverse") acc.transport = "gnmireverse";

        const updateField = (field: string, apply: () => boolean): boolean => {
          const prevTs = acc.timestamps[field];
          if (prevTs !== undefined && when < prevTs) return true;
          if (!apply()) return false;
          acc.timestamps[field] = when;
          if (when > acc.sampledAt) acc.sampledAt = when;
          return true;
        };

        let handled = false;
        if (
          metricName.endsWith(".session-state") ||
          metricName.endsWith(".session-state_state")
        ) {
          const stateStr = (
            rawState || (typeof rawVal === "string" ? rawVal : "")
          ).toUpperCase();
          handled = updateField("sessionState", () => {
            if (!VALID_BGP_STATES.has(stateStr)) return false;
            if (Number.isFinite(sample) && sample !== 1) return false;
            acc.sessionState = stateStr;
            return true;
          });
        } else if (metricName.endsWith(".peer-as")) {
          handled = updateField("peerAs", () => {
            if (
              !Number.isInteger(sample) ||
              sample < 0 ||
              sample > 4294967295
            ) {
              return false;
            }
            if (acc.peerAs !== undefined && acc.peerAs !== sample) {
              ambiguousBgp.add(key);
              return true;
            }
            acc.peerAs = sample;
            return true;
          });
        } else if (metricName.endsWith(".local-as")) {
          handled = updateField("localAs", () => {
            if (
              !Number.isInteger(sample) ||
              sample < 0 ||
              sample > 4294967295
            ) {
              return false;
            }
            if (acc.localAs !== undefined && acc.localAs !== sample) {
              ambiguousBgp.add(key);
              return true;
            }
            acc.localAs = sample;
            return true;
          });
        } else if (metricName.endsWith(".established-transitions")) {
          handled = updateField("establishedTransitions", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.establishedTransitions = sample;
            return true;
          });
        } else if (metricName.endsWith(".prefixes.received")) {
          handled = updateField("receivedPrefixes", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.receivedPrefixes = sample;
            return true;
          });
        } else if (metricName.endsWith(".prefixes.sent")) {
          handled = updateField("sentPrefixes", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.sentPrefixes = sample;
            return true;
          });
        }

        if (!handled) {
          rejectedCount++;
          return;
        }
        bgpMap.set(key, acc);
        return;
      }

      // 3. Transceiver DOM
      if (
        metricName.startsWith("openconfig.components.component.transceiver.") ||
        metricName.startsWith(
          "openconfig.components.component.state.temperature",
        )
      ) {
        const component = text(
          row,
          "component.name",
          "component",
          "transceiver",
        );
        if (!component || !IDENT_RE.test(component)) {
          rejectedCount++;
          return;
        }
        const iface = text(
          row,
          "atlas.interface",
          "interface.name",
          "interface",
        );
        if (iface && !IFACE_RE.test(iface)) {
          rejectedCount++;
          return;
        }
        const channelStr = text(row, "channel.index", "channel");
        let channel: number | undefined;
        if (channelStr) {
          const ch = Number(channelStr);
          if (!Number.isInteger(ch) || ch < 0 || ch > 63) {
            rejectedCount++;
            return;
          }
          channel = ch;
        }
        const key = `${authority}|${component}|${channel ?? ""}`;
        const acc = domMap.get(key) ?? {
          authority,
          component,
          ...(iface ? { interface: iface } : {}),
          ...(channel !== undefined ? { channel } : {}),
          sampledAt: when,
          vendor,
          transport,
          timestamps: {},
        };
        if (iface) {
          if (acc.interface && acc.interface !== iface) {
            ambiguousDom.add(key);
            return;
          }
          acc.interface = iface;
        }
        if (acc.vendor === "unknown" && vendor !== "unknown") {
          acc.vendor = vendor;
        }
        if (transport === "gnmireverse") acc.transport = "gnmireverse";

        const updateDom = (field: string, apply: () => boolean): boolean => {
          const prevTs = acc.timestamps[field];
          if (prevTs !== undefined && when < prevTs) return true;
          if (!apply()) return false;
          acc.timestamps[field] = when;
          if (when > acc.sampledAt) acc.sampledAt = when;
          return true;
        };

        let handled = false;
        if (
          metricName.endsWith(".input-power.instant") ||
          metricName.endsWith(".input-power")
        ) {
          handled = updateDom("inputPowerDbm", () => {
            if (!Number.isFinite(sample) || sample < -60 || sample > 30) {
              return false;
            }
            acc.inputPowerDbm = sample;
            return true;
          });
        } else if (
          metricName.endsWith(".output-power.instant") ||
          metricName.endsWith(".output-power")
        ) {
          handled = updateDom("outputPowerDbm", () => {
            if (!Number.isFinite(sample) || sample < -60 || sample > 30) {
              return false;
            }
            acc.outputPowerDbm = sample;
            return true;
          });
        } else if (
          metricName.endsWith(".laser-bias-current.instant") ||
          metricName.endsWith(".laser-bias-current")
        ) {
          handled = updateDom("laserBiasMa", () => {
            if (!Number.isFinite(sample) || sample < 0 || sample > 500) {
              return false;
            }
            acc.laserBiasMa = sample;
            return true;
          });
        } else if (
          metricName.endsWith(".temperature.instant") ||
          metricName.endsWith(".temperature")
        ) {
          handled = updateDom("temperatureC", () => {
            if (!Number.isFinite(sample) || sample < -50 || sample > 150) {
              return false;
            }
            acc.temperatureC = sample;
            return true;
          });
        } else if (
          metricName.endsWith(".supply-voltage.instant") ||
          metricName.endsWith(".supply-voltage")
        ) {
          handled = updateDom("supplyVoltageV", () => {
            if (!Number.isFinite(sample) || sample < 0 || sample > 24) {
              return false;
            }
            acc.supplyVoltageV = sample;
            return true;
          });
        }

        if (!handled) {
          rejectedCount++;
          return;
        }
        domMap.set(key, acc);
        return;
      }

      // 4. QoS output queues
      if (
        metricName.startsWith(
          "openconfig.qos.interfaces.interface.output.queues.queue.state.",
        ) ||
        metricName.startsWith("openconfig.qos.queue.")
      ) {
        const iface = text(
          row,
          "atlas.interface",
          "interface.interface-id",
          "interface.name",
          "interface",
        );
        const queueName = text(row, "queue.name", "queue_name", "qos_queue");
        const ifIndex = text(row, "atlas.ifindex", "ifindex");
        if (
          !IFACE_RE.test(iface) ||
          !queueName ||
          !IDENT_RE.test(queueName) ||
          (ifIndex && !IFINDEX_RE.test(ifIndex))
        ) {
          rejectedCount++;
          return;
        }
        const key = `${authority}|${iface}|${queueName}`;
        const acc = qosMap.get(key) ?? {
          authority,
          interface: iface,
          queueName,
          ...(ifIndex ? { ifIndex } : {}),
          sampledAt: when,
          vendor,
          transport,
          timestamps: {},
        };
        if (ifIndex) {
          if (acc.ifIndex && acc.ifIndex !== ifIndex) {
            ambiguousQos.add(key);
            return;
          }
          acc.ifIndex = ifIndex;
        }
        if (acc.vendor === "unknown" && vendor !== "unknown") {
          acc.vendor = vendor;
        }
        if (transport === "gnmireverse") acc.transport = "gnmireverse";

        const updateQos = (field: string, apply: () => boolean): boolean => {
          const prevTs = acc.timestamps[field];
          if (prevTs !== undefined && when < prevTs) return true;
          if (!apply()) return false;
          acc.timestamps[field] = when;
          if (when > acc.sampledAt) acc.sampledAt = when;
          return true;
        };

        let handled = false;
        if (metricName.endsWith(".dropped-pkts")) {
          handled = updateQos("droppedPkts", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.droppedPkts = sample;
            return true;
          });
        } else if (metricName.endsWith(".dropped-octets")) {
          handled = updateQos("droppedOctets", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.droppedOctets = sample;
            return true;
          });
        } else if (metricName.endsWith(".transmit-pkts")) {
          handled = updateQos("transmitPkts", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.transmitPkts = sample;
            return true;
          });
        } else if (metricName.endsWith(".transmit-octets")) {
          handled = updateQos("transmitOctets", () => {
            if (!Number.isFinite(sample) || sample < 0) return false;
            acc.transmitOctets = sample;
            return true;
          });
        }

        if (!handled) {
          rejectedCount++;
          return;
        }
        qosMap.set(key, acc);
        return;
      }

      rejectedCount++;
    };

    if (metric) {
      processPoint(metric, row.value, text(row, "state"), rowWhen);
    } else {
      const aliasMap: Array<[string, string]> = [
        [
          "in_discards",
          "openconfig.interfaces.interface.state.counters.in-discards",
        ],
        [
          "out_discards",
          "openconfig.interfaces.interface.state.counters.out-discards",
        ],
        [
          "carrier_transitions",
          "openconfig.interfaces.interface.state.counters.carrier-transitions",
        ],
        [
          "oper_status_state",
          "openconfig.interfaces.interface.state.oper-status_state",
        ],
        [
          "bgp_session_state",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.session-state",
        ],
        [
          "bgp_peer_as",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.peer-as",
        ],
        [
          "bgp_local_as",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.local-as",
        ],
        [
          "bgp_established_transitions",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.established-transitions",
        ],
        [
          "bgp_prefixes_received",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.received",
        ],
        [
          "bgp_prefixes_sent",
          "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.sent",
        ],
        [
          "dom_rx_power",
          "openconfig.components.component.transceiver.physical-channels.channel.state.input-power.instant",
        ],
        [
          "dom_tx_power",
          "openconfig.components.component.transceiver.physical-channels.channel.state.output-power.instant",
        ],
        [
          "dom_laser_bias",
          "openconfig.components.component.transceiver.physical-channels.channel.state.laser-bias-current.instant",
        ],
        [
          "dom_temp",
          "openconfig.components.component.transceiver.state.temperature.instant",
        ],
        [
          "dom_voltage",
          "openconfig.components.component.transceiver.state.supply-voltage.instant",
        ],
        [
          "oc_qos_queue_drops",
          "openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-pkts",
        ],
        [
          "qos_dropped_octets",
          "openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-octets",
        ],
        [
          "qos_transmit_pkts",
          "openconfig.qos.interfaces.interface.output.queues.queue.state.transmit-pkts",
        ],
        [
          "qos_transmit_octets",
          "openconfig.qos.interfaces.interface.output.queues.queue.state.transmit-octets",
        ],
      ];
      for (const [alias, targetMetric] of aliasMap) {
        if (
          row[alias] === undefined ||
          row[alias] === null ||
          row[alias] === ""
        ) {
          continue;
        }
        // mstats rows carry one latest_time per metric; _time is only the
        // freshest, so a stale value must be aged by its own sample time.
        const ownTime = row[gnmiMetricTimeAlias(alias)];
        let pointWhen = rowWhen;
        if (ownTime !== undefined && ownTime !== null && ownTime !== "") {
          pointWhen = sampleTime(ownTime);
          if (!Number.isFinite(pointWhen) || pointWhen >= latest) {
            rejectedCount++;
            continue;
          }
          if (pointWhen < minAllowedTime) {
            staleCount++;
            continue;
          }
        }
        processPoint(targetMetric, row[alias], text(row, "state"), pointWhen);
      }
    }
  }

  const outInterfaces: GnmiInterfaceHealthSample[] = [];
  for (const [key, acc] of interfaces) {
    if (ambiguousIfaces.has(key)) continue;
    outInterfaces.push({
      interface: acc.interface,
      ...(acc.ifIndex ? { ifIndex: acc.ifIndex } : {}),
      authority: acc.authority,
      vendor: acc.vendor,
      transport: acc.transport,
      qualification: acc.qualification,
      ...(acc.operStatus ? { operStatus: acc.operStatus } : {}),
      counters: Object.fromEntries(acc.counters),
    });
  }

  const outBgp: GnmiBgpNeighborSample[] = [];
  for (const [key, acc] of bgpMap) {
    if (ambiguousBgp.has(key)) continue;
    outBgp.push({
      authority: acc.authority,
      networkInstance: acc.networkInstance,
      peerAddress: acc.peerAddress,
      ...(acc.peerAs !== undefined ? { peerAs: acc.peerAs } : {}),
      ...(acc.localAs !== undefined ? { localAs: acc.localAs } : {}),
      ...(acc.sessionState ? { sessionState: acc.sessionState } : {}),
      ...(acc.receivedPrefixes !== undefined
        ? { receivedPrefixes: acc.receivedPrefixes }
        : {}),
      ...(acc.sentPrefixes !== undefined
        ? { sentPrefixes: acc.sentPrefixes }
        : {}),
      ...(acc.establishedTransitions !== undefined
        ? { establishedTransitions: acc.establishedTransitions }
        : {}),
      sampledAt: acc.sampledAt,
      vendor: acc.vendor,
      transport: acc.transport,
      qualification: "unqualified",
    });
  }

  const outDom: GnmiTransceiverDomSample[] = [];
  for (const [key, acc] of domMap) {
    if (ambiguousDom.has(key)) continue;
    outDom.push({
      authority: acc.authority,
      component: acc.component,
      ...(acc.interface ? { interface: acc.interface } : {}),
      ...(acc.channel !== undefined ? { channel: acc.channel } : {}),
      ...(acc.inputPowerDbm !== undefined
        ? { inputPowerDbm: acc.inputPowerDbm }
        : {}),
      ...(acc.outputPowerDbm !== undefined
        ? { outputPowerDbm: acc.outputPowerDbm }
        : {}),
      ...(acc.laserBiasMa !== undefined
        ? { laserBiasMa: acc.laserBiasMa }
        : {}),
      ...(acc.temperatureC !== undefined
        ? { temperatureC: acc.temperatureC }
        : {}),
      ...(acc.supplyVoltageV !== undefined
        ? { supplyVoltageV: acc.supplyVoltageV }
        : {}),
      sampledAt: acc.sampledAt,
      vendor: acc.vendor,
      transport: acc.transport,
      qualification: "unqualified",
    });
  }

  const outQos: GnmiQosQueueSample[] = [];
  for (const [key, acc] of qosMap) {
    if (ambiguousQos.has(key)) continue;
    outQos.push({
      authority: acc.authority,
      interface: acc.interface,
      queueName: acc.queueName,
      ...(acc.ifIndex ? { ifIndex: acc.ifIndex } : {}),
      ...(acc.droppedPkts !== undefined
        ? { droppedPkts: acc.droppedPkts }
        : {}),
      ...(acc.droppedOctets !== undefined
        ? { droppedOctets: acc.droppedOctets }
        : {}),
      ...(acc.transmitPkts !== undefined
        ? { transmitPkts: acc.transmitPkts }
        : {}),
      ...(acc.transmitOctets !== undefined
        ? { transmitOctets: acc.transmitOctets }
        : {}),
      sampledAt: acc.sampledAt,
      vendor: acc.vendor,
      transport: acc.transport,
      qualification: "unqualified",
    });
  }

  const ambiguousKeys = [
    ...ambiguousIfaces,
    ...ambiguousBgp,
    ...ambiguousDom,
    ...ambiguousQos,
  ];
  const warnings: string[] = [];
  if (ambiguousKeys.length > 0) {
    warnings.push(
      `Withheld ${ambiguousKeys.length} ambiguous gNMI identity group(s) (fail-closed).`,
    );
  }
  if (staleCount > 0) {
    warnings.push(
      `Expired ${staleCount} stale gNMI sample(s) older than ${maxAge}s.`,
    );
  }

  return {
    interfaces: outInterfaces,
    bgpNeighbors: outBgp,
    transceiverDom: outDom,
    qosQueues: outQos,
    ambiguousKeys,
    rejectedCount,
    staleCount,
    warnings,
    maturity: GNMI_RECEIVER_MATURITY,
    tlsRequiredNote: GNMI_PRODUCTION_SECURITY_POLICY,
  };
}
