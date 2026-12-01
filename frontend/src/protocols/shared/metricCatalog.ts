import {
  PROTOCOL_LENS_IDS,
  type ProtocolLensId,
  type ProtocolStatus,
} from "./contract";
import { isFieldAllowedForLens } from "./fields";
import { formatBytes, formatCount, formatDurationMs } from "./format";
import type { MetricAggregation, MetricSeriesSpec } from "./metricsRunner";

/**
 * Literal metric-name grammar (must stay aligned with `METRIC_NAME_RE` in
 * `metricsRunner.ts`). Kept local so this module does not create a runtime
 * import cycle with the metrics runner.
 */
const METRIC_NAME_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,127}$/;
const METRIC_ALIAS_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export const MAX_EXTRA_METRICS = 8;

export type ProtocolMetricKind = "mstats" | "field";

export type ProtocolMetricFormat =
  | "count"
  | "integer"
  | "decimal"
  | "percent"
  | "bytes"
  | "duration_ms"
  | "duration_us";

export interface ProtocolMetricCatalogEntry {
  id: string;
  label: string;
  unit: string;
  kind: ProtocolMetricKind;
  /** Allowlisted SPL / raw field name. */
  field: string;
  /** Normalized display-row property name on `RowT` (when present). */
  rowKey?: string;
  /** Value formatter so ports/VLANs/ASNs and decimals are never mangled. */
  format: ProtocolMetricFormat;
  /** Splunk metric name when `kind` is `mstats`. */
  metric?: string;
  agg?: MetricAggregation;
  /**
   * Required query group for `mergePickedMetricSeries`. Entries without a
   * matching `sourceGroup` are never merged into another source's `| mstats`
   * query, preventing cross-source dimension contamination.
   */
  sourceGroup?: string;
  /** Always-on lens KPI; not stored in `p_xmet`. */
  pinned?: boolean;
}

export interface ProtocolExtraMetricValue {
  id: string;
  label: string;
  unit: string;
  format: ProtocolMetricFormat;
  value?: number;
  status?: Extract<ProtocolStatus, "not_covered" | "none_observed" | "unknown">;
}

function mstats(
  id: string,
  label: string,
  unit: string,
  metric: string,
  agg: MetricAggregation,
  options?: {
    rowKey?: string;
    format?: ProtocolMetricFormat;
    sourceGroup?: string;
    pinned?: boolean;
  },
): ProtocolMetricCatalogEntry {
  return {
    id,
    label,
    unit,
    kind: "mstats",
    field: id,
    rowKey: options?.rowKey,
    format: options?.format ?? "count",
    metric,
    agg,
    sourceGroup: options?.sourceGroup,
    pinned: options?.pinned ?? false,
  };
}

function field(
  id: string,
  label: string,
  unit: string,
  options?: {
    rowKey?: string;
    format?: ProtocolMetricFormat;
    pinned?: boolean;
  },
): ProtocolMetricCatalogEntry {
  return {
    id,
    label,
    unit,
    kind: "field",
    field: id,
    rowKey: options?.rowKey,
    format: options?.format ?? "count",
    pinned: options?.pinned ?? false,
  };
}

const CATALOGS: Record<ProtocolLensId, readonly ProtocolMetricCatalogEntry[]> =
  {
    tcp_tls: [
      field("server_rtt", "Server RTT p95", "", {
        rowKey: "serverRttP95Ms",
        format: "duration_ms",
        pinned: true,
      }),
      field("packets", "Packets", "pkts", {
        rowKey: "totalPackets",
        format: "count",
        pinned: true,
      }),
      field("bytes", "Bytes", "", {
        rowKey: "totalBytes",
        format: "bytes",
        pinned: true,
      }),
      field("client_rtt", "Client RTT p95", "", {
        rowKey: "clientRttP95Ms",
        format: "duration_ms",
      }),
      field("initial_rtt", "Server RTT p50", "", {
        rowKey: "serverRttP50Ms",
        format: "duration_ms",
      }),
      field("ssl_cert_days_remaining", "Cert expiry", "d", {
        rowKey: "certDaysRemaining",
        format: "integer",
      }),
      field("tcp_status", "TCP resets", "resets", {
        rowKey: "resets",
        format: "count",
      }),
      field("duplicate_packets_out", "Retransmits", "pkts", {
        rowKey: "retransmits",
        format: "count",
      }),
    ],
    dns_ops: [
      mstats("response_time", "Latency p95", "", "dns.check.duration", "avg", {
        rowKey: "latencyP95Ms",
        format: "duration_ms",
        sourceGroup: "dns_check",
        pinned: true,
      }),
      field("reply_code_id", "SERVFAIL count", "queries", {
        rowKey: "servfailCount",
        format: "count",
        pinned: true,
      }),
      field("time_taken", "Latency p50", "", {
        rowKey: "latencyP50Ms",
        format: "duration_ms",
      }),
      field("rcode", "NXDOMAIN count", "queries", {
        rowKey: "nxdomainCount",
        format: "count",
      }),
      field("query", "Total queries", "queries", {
        rowKey: "queryCount",
        format: "count",
      }),
      field("answers", "Answer churn", "changes", {
        rowKey: "answerChurnCount",
        format: "count",
      }),
    ],
    routing: [
      mstats(
        "bgpPeerState",
        "BGP peer state",
        "",
        "sc4snmp.BGP4-MIB.bgpPeerState",
        "latest",
        { sourceGroup: "sc4snmp_bgp", format: "integer", pinned: true },
      ),
      mstats(
        "ospfNbrState",
        "OSPF neighbor state",
        "",
        "sc4snmp.OSPF-MIB.ospfNbrState",
        "latest",
        { sourceGroup: "sc4snmp_ospf", format: "integer", pinned: true },
      ),
      mstats(
        "bgpPeerRemoteAs",
        "Peer ASN",
        "",
        "sc4snmp.BGP4-MIB.bgpPeerRemoteAs",
        "latest",
        { rowKey: "peerAsn", format: "integer", sourceGroup: "sc4snmp_bgp" },
      ),
      field("local_asn", "Local ASN", "", {
        rowKey: "localAsn",
        format: "integer",
      }),
      field("prefixes_received", "Prefixes received", "prefixes", {
        rowKey: "prefixesReceived",
        format: "count",
      }),
      field("flap_count", "Flap count", "flaps", {
        rowKey: "flapCount",
        format: "count",
      }),
      field("bytes", "sFlow bytes", "", {
        rowKey: "sflowBytes",
        format: "bytes",
      }),
      field("packets", "sFlow packets", "pkts", {
        rowKey: "sflowPackets",
        format: "count",
      }),
    ],
    l2_control: [
      field("stp_root", "Anomalies", "events", {
        rowKey: "anomalyCount",
        format: "count",
        pinned: true,
      }),
      field("dot1dBasePort", "Bridge port", "", {
        rowKey: "dot1dBasePort",
        format: "integer",
      }),
      field("vlan_id", "Observed events", "events", {
        rowKey: "eventCount",
        format: "count",
      }),
    ],
    interface_health: [
      mstats(
        "ifInErrors_rate",
        "In errors",
        "pps",
        "sc4snmp.IF-MIB.ifInErrors",
        "rate",
        {
          rowKey: "ifInErrorsRate",
          format: "decimal",
          sourceGroup: "sc4snmp_ifmib",
          pinned: true,
        },
      ),
      mstats(
        "ifOutErrors_rate",
        "Out errors",
        "pps",
        "sc4snmp.IF-MIB.ifOutErrors",
        "rate",
        {
          rowKey: "ifOutErrorsRate",
          format: "decimal",
          sourceGroup: "sc4snmp_ifmib",
          pinned: true,
        },
      ),
      mstats(
        "ifInOctets_rate",
        "In octets",
        "B/s",
        "sc4snmp.IF-MIB.ifHCInOctets",
        "rate",
        {
          rowKey: "ifInOctetsRate",
          format: "count",
          sourceGroup: "sc4snmp_ifmib",
          pinned: true,
        },
      ),
      mstats(
        "ifOutOctets_rate",
        "Out octets",
        "B/s",
        "sc4snmp.IF-MIB.ifHCOutOctets",
        "rate",
        {
          rowKey: "ifOutOctetsRate",
          format: "count",
          sourceGroup: "sc4snmp_ifmib",
          pinned: true,
        },
      ),
      mstats(
        "ifInDiscards_rate",
        "In discards",
        "pps",
        "sc4snmp.IF-MIB.ifInDiscards",
        "rate",
        {
          rowKey: "ifInDiscardsRate",
          format: "decimal",
          sourceGroup: "sc4snmp_ifmib",
        },
      ),
      mstats(
        "ifOutDiscards_rate",
        "Out discards",
        "pps",
        "sc4snmp.IF-MIB.ifOutDiscards",
        "rate",
        {
          rowKey: "ifOutDiscardsRate",
          format: "decimal",
          sourceGroup: "sc4snmp_ifmib",
        },
      ),
      mstats(
        "ifHighSpeed",
        "Link speed",
        "Mbps",
        "sc4snmp.IF-MIB.ifHighSpeed",
        "latest",
        {
          rowKey: "ifHighSpeedMbps",
          format: "integer",
          sourceGroup: "sc4snmp_ifmib",
        },
      ),
      field("utilization_pct", "Utilization", "", {
        rowKey: "utilizationPct",
        format: "percent",
      }),
      field("flap_count", "Flaps", "flaps", {
        rowKey: "flapCount",
        format: "count",
      }),
      field("crc_errors", "CRC errors", "pkts", {
        rowKey: "crcErrors",
        format: "count",
      }),
      field("fcs_errors", "FCS errors", "pkts", {
        rowKey: "fcsErrors",
        format: "count",
      }),
      field("mtu", "MTU", "B", {
        rowKey: "mtu",
        format: "integer",
      }),
    ],
    qos_icmp: [
      mstats("probe_rtt_ms", "Probe RTT", "", "icmp.check.rtt", "avg", {
        rowKey: "probeRttMs",
        format: "duration_ms",
        sourceGroup: "icmp_check",
        pinned: true,
      }),
      mstats("probe_loss_pct", "Probe loss", "", "icmp.check.loss", "latest", {
        rowKey: "probeLossPct",
        format: "percent",
        sourceGroup: "icmp_check",
        pinned: true,
      }),
      mstats(
        "oc_qos_queue_drops",
        "OC QoS drops",
        "pkts",
        "openconfig.qos.queue.dropped-pkts",
        "latest",
        {
          rowKey: "ocQosQueueDrops",
          format: "count",
          sourceGroup: "oc_qos_queue",
        },
      ),
      field("dropPktCount", "Fabric drop pkts", "pkts", {
        rowKey: "dropPktCount",
        format: "count",
      }),
      field("min_ttl", "Min TTL", "hops", {
        rowKey: "minTtl",
        format: "integer",
      }),
      field("bytes", "Flow bytes", "", {
        rowKey: "totalBytes",
        format: "bytes",
      }),
      field("packets", "Flow packets", "pkts", {
        rowKey: "totalPackets",
        format: "count",
      }),
    ],
    enterprise_l7: [
      field("status_code", "Errors", "errors", {
        rowKey: "errorCount",
        format: "count",
        pinned: true,
      }),
      field("time_taken", "Latency p95", "", {
        rowKey: "latencyP95Ms",
        format: "duration_ms",
        pinned: true,
      }),
      field("response_time", "Latency p50", "", {
        rowKey: "latencyP50Ms",
        format: "duration_ms",
      }),
      field("packet_loss_pct", "VoIP max loss", "", {
        rowKey: "voipMaxPacketLossPct",
        format: "percent",
      }),
      field("jitter", "VoIP max jitter", "", {
        rowKey: "voipMaxJitterMs",
        format: "duration_ms",
      }),
      field("mos", "VoIP min MOS", "", {
        rowKey: "voipMinMos",
        format: "decimal",
      }),
      field("bytes_in", "Total bytes", "", {
        rowKey: "totalBytes",
        format: "bytes",
      }),
    ],
    drops: [
      field("packets", "Dropped packets", "pkts", {
        rowKey: "packetCount",
        format: "count",
        pinned: true,
      }),
      field("bytes", "Dropped bytes", "", {
        rowKey: "byteCount",
        format: "bytes",
        pinned: true,
      }),
      field("dropPktCount", "Drop events", "events", {
        rowKey: "eventCount",
        format: "count",
      }),
    ],
    endpoint_mobility: [
      field("move_count", "Moves", "moves", {
        rowKey: "moveCount",
        format: "count",
        pinned: true,
      }),
      field("anomalyScore", "Max anomaly score", "", {
        rowKey: "maxAnomalyScore",
        format: "decimal",
      }),
      field("ra_guard", "RA guard violations", "events", {
        rowKey: "raGuardViolationCount",
        format: "count",
      }),
      field("ndp_type", "NDP events", "events", {
        rowKey: "ndpCount",
        format: "count",
      }),
      field("arp_opcode", "ARP events", "events", {
        rowKey: "arpCount",
        format: "count",
      }),
    ],
    app_transactions: [
      field("time_taken", "Latency p95", "", {
        rowKey: "latencyP95Ms",
        format: "duration_ms",
        pinned: true,
      }),
      field("status_code", "Errors", "errors", {
        rowKey: "errorCount",
        format: "count",
        pinned: true,
      }),
      field("response_time", "Latency p50", "", {
        rowKey: "latencyP50Ms",
        format: "duration_ms",
      }),
      field("bytes_in", "Bytes in", "", {
        rowKey: "totalBytesIn",
        format: "bytes",
      }),
      field("bytes_out", "Bytes out", "", {
        rowKey: "totalBytesOut",
        format: "bytes",
      }),
      field("rows_returned", "Rows returned", "rows", {
        rowKey: "totalRowsReturned",
        format: "count",
      }),
    ],
    state_events: [
      field("severity", "Worst severity", "", {
        rowKey: "worstSeverity",
        format: "integer",
        pinned: true,
      }),
      field("event_count", "Events", "events", {
        rowKey: "eventCount",
        format: "count",
      }),
      field("code", "Critical / error events", "events", {
        rowKey: "criticalErrorCount",
        format: "count",
      }),
    ],
    mgmt_plane: [
      mstats("offset_ns", "PTP offset", "ns", "ptp.offset", "latest", {
        rowKey: "offsetNs",
        format: "decimal",
        sourceGroup: "ptp",
        pinned: true,
      }),
      mstats("drift_ms", "NTP offset", "", "ntp.offset", "latest", {
        rowKey: "offsetMs",
        format: "duration_ms",
        sourceGroup: "ntp",
        pinned: true,
      }),
      mstats(
        "path_delay_ns",
        "PTP path delay",
        "ns",
        "ptp.path_delay",
        "latest",
        {
          rowKey: "pathDelayNs",
          format: "decimal",
          sourceGroup: "ptp",
        },
      ),
      mstats(
        "clock_class",
        "PTP clock class",
        "",
        "ptp.clock_class",
        "latest",
        {
          rowKey: "clockClass",
          format: "integer",
          sourceGroup: "ptp",
        },
      ),
      mstats("stratum", "NTP stratum", "", "ntp.stratum", "latest", {
        rowKey: "stratum",
        format: "integer",
        sourceGroup: "ntp",
      }),
      mstats("chrony_reach", "Chrony reach", "", "chrony.reach", "latest", {
        rowKey: "chronyReach",
        format: "integer",
        sourceGroup: "chrony",
      }),
      field("bytes", "Total bytes", "", {
        rowKey: "totalBytes",
        format: "bytes",
      }),
      field("dest_port", "Dest port", "", {
        rowKey: "destPort",
        format: "integer",
      }),
    ],
    lb_health: [
      field("time_taken", "Latency p95", "", {
        rowKey: "p95LatencyMs",
        format: "duration_ms",
        pinned: true,
      }),
      field("response_time", "Latency p50", "", {
        rowKey: "p50LatencyMs",
        format: "duration_ms",
      }),
      field("connection_time_ms", "Avg connect time", "", {
        rowKey: "avgConnectionTimeMs",
        format: "duration_ms",
      }),
      field("bytes_in", "Bytes in", "", {
        rowKey: "bytesIn",
        format: "bytes",
      }),
      field("bytes_out", "Bytes out", "", {
        rowKey: "bytesOut",
        format: "bytes",
      }),
      field("member_port", "Member port", "", {
        rowKey: "memberPort",
        format: "integer",
      }),
    ],
    wan_tunnels: [
      field("loss_pct", "Packet loss", "", {
        rowKey: "lossPct",
        format: "percent",
        pinned: true,
      }),
      field("latency_ms", "Latency", "", {
        rowKey: "latencyMs",
        format: "duration_ms",
      }),
      field("jitter_ms", "Jitter", "", {
        rowKey: "jitterMs",
        format: "duration_ms",
      }),
      field("flap_count", "Flaps", "flaps", {
        rowKey: "flapCount",
        format: "count",
      }),
    ],
    fabric_congestion: [
      field("pfc_count", "PFC", "frames", {
        rowKey: "pfcCount",
        format: "count",
        pinned: true,
      }),
      field("ecn_count", "ECN", "pkts", {
        rowKey: "ecnCount",
        format: "count",
        pinned: true,
      }),
      field("b2b_zero_count", "B2B zero", "events", {
        rowKey: "b2bZeroCount",
        format: "count",
        pinned: true,
      }),
      field("pause_frames", "Pause / drops", "pkts", {
        rowKey: "pauseOrDropCount",
        format: "count",
      }),
      field("lanz_latency", "LANZ latency", "", {
        rowKey: "lanzLatency",
        format: "duration_us",
      }),
    ],
    optics_hardware: [
      mstats(
        "entPhySensorValue",
        "Sensor value",
        "",
        "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue",
        "latest",
        {
          rowKey: "rawSensorValue",
          format: "decimal",
          sourceGroup: "sc4snmp_sensor",
          pinned: true,
        },
      ),
      mstats(
        "psu_status",
        "PSU state",
        "",
        "sc4snmp.CISCO-ENVMON-MIB.ciscoEnvMonSupplyState",
        "latest",
        {
          rowKey: "psuStatus",
          format: "integer",
          sourceGroup: "sc4snmp_chassis",
          pinned: true,
        },
      ),
      mstats(
        "cpu_pct",
        "CPU utilization",
        "",
        "sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad",
        "avg",
        {
          rowKey: "cpuPct",
          format: "percent",
          sourceGroup: "sc4snmp_chassis",
        },
      ),
      field("mem_pct", "Memory utilization", "", {
        rowKey: "memPct",
        format: "percent",
      }),
      field("dom_rx_power", "Rx power", "dBm", {
        rowKey: "domRxPowerDbm",
        format: "decimal",
      }),
      field("dom_tx_power", "Tx power", "dBm", {
        rowKey: "domTxPowerDbm",
        format: "decimal",
      }),
      field("dom_temp", "Temperature", "°C", {
        rowKey: "domTempC",
        format: "decimal",
      }),
      field("dom_voltage", "Voltage", "V", {
        rowKey: "domVoltageV",
        format: "decimal",
      }),
    ],
    network_access: [
      field("status", "Failures", "failures", {
        rowKey: "failureCount",
        format: "count",
        pinned: true,
      }),
      field("ise_event", "Total auth events", "events", {
        rowKey: "eventCount",
        format: "count",
      }),
      field("policy", "Passed auths", "passed", {
        rowKey: "passedCount",
        format: "count",
      }),
    ],
    remote_sase: [
      field("bytes", "Total bytes", "", {
        rowKey: "totalBytes",
        format: "bytes",
        pinned: true,
      }),
      field("duration", "Max latency", "", {
        rowKey: "maxLatencyMs",
        format: "duration_ms",
      }),
      field("action", "Blocked count", "events", {
        rowKey: "blockedCount",
        format: "count",
      }),
      field("adm_rapid_reconnect", "Flap count", "flaps", {
        rowKey: "flapCount",
        format: "count",
      }),
    ],
    wireless_rf: [
      field("snr", "SNR", "dB", {
        rowKey: "snrDb",
        format: "decimal",
        pinned: true,
      }),
      field("rssi", "RSSI", "dBm", {
        rowKey: "rssiDbm",
        format: "decimal",
      }),
      field("client_count", "Clients", "clients", {
        rowKey: "clientCount",
        format: "count",
      }),
      field("packet_loss", "Packet loss", "", {
        rowKey: "packetLossPct",
        format: "percent",
      }),
      field("retry_pct", "Retries", "", {
        rowKey: "retryPct",
        format: "percent",
      }),
      field("airtime", "Airtime", "", {
        rowKey: "airtimePct",
        format: "percent",
      }),
    ],
    evpn_overlay: [
      mstats(
        "route_count",
        "EVPN routes",
        "prefixes",
        "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.prefix-received",
        "max",
        {
          rowKey: "routeCount",
          format: "count",
          sourceGroup: "yang_iosxe_bgp",
          pinned: true,
        },
      ),
      mstats(
        "status",
        "NVE peer state",
        "",
        "Cisco-IOS-XE-nve-oper.nve-oper-data.nve-peer.peer-state",
        "latest",
        {
          rowKey: "nveState",
          format: "integer",
          sourceGroup: "yang_iosxe_nve",
          pinned: true,
        },
      ),
      mstats(
        "hold_time",
        "Hold time",
        "s",
        "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.hold-time",
        "min",
        {
          rowKey: "holdTimeSec",
          format: "integer",
          sourceGroup: "yang_iosxe_bgp",
        },
      ),
      field("metric_value", "Observed events", "events", {
        rowKey: "eventCount",
        format: "count",
      }),
    ],
    ai_fabric: [
      mstats(
        "pfc_watchdog",
        "PFC watchdog",
        "events",
        "Cisco-NX-OS-device.System.qos-items.pfcwd-items.watchdogCount",
        "max",
        {
          rowKey: "pfcWatchdog",
          format: "count",
          sourceGroup: "yang_ai",
          pinned: true,
        },
      ),
      mstats(
        "fec_uncorrected",
        "Uncorrected FEC",
        "codewords",
        "Cisco-NX-OS-device.System.intf-items.phys-items.fecUncorrected",
        "max",
        {
          rowKey: "fecUncorrected",
          format: "count",
          sourceGroup: "yang_ai",
          pinned: true,
        },
      ),
      mstats(
        "out_of_sequence",
        "RDMA out of sequence",
        "pkts",
        "rdma_out_of_sequence_total",
        "max",
        {
          rowKey: "rdmaRetransmits",
          format: "count",
          sourceGroup: "gpu_nic_rdma",
          pinned: true,
        },
      ),
      mstats(
        "xmit_wait",
        "IB XmitWait",
        "ticks",
        "PortXmitWaitExtended",
        "max",
        {
          rowKey: "xmitWait",
          format: "count",
          sourceGroup: "nvidia_ufm",
          pinned: true,
        },
      ),
      mstats(
        "packet_seq_err",
        "RDMA seq errors",
        "pkts",
        "rdma_packet_seq_err_total",
        "max",
        { sourceGroup: "gpu_nic_rdma" },
      ),
      mstats(
        "local_ack_timeout_err",
        "RDMA ACK timeout",
        "pkts",
        "rdma_local_ack_timeout_err_total",
        "max",
        { sourceGroup: "gpu_nic_rdma" },
      ),
      mstats(
        "np_cnp_sent",
        "CNP sent",
        "pkts",
        "rdma_np_cnp_sent_total",
        "max",
        {
          sourceGroup: "gpu_nic_rdma",
        },
      ),
      mstats(
        "np_ecn_marked",
        "RoCE ECN marked",
        "pkts",
        "rdma_np_ecn_marked_roce_packets_total",
        "max",
        { sourceGroup: "gpu_nic_rdma" },
      ),
      mstats(
        "symbol_errors",
        "IB symbol errors",
        "pkts",
        "SymbolErrorCounterExtended",
        "max",
        { sourceGroup: "nvidia_ufm" },
      ),
      mstats(
        "vl15_dropped",
        "IB VL15 drops",
        "pkts",
        "VL15DroppedExtended",
        "max",
        { sourceGroup: "nvidia_ufm" },
      ),
      mstats(
        "link_downed",
        "IB link downed",
        "events",
        "LinkDownedCounterExtended",
        "max",
        { sourceGroup: "nvidia_ufm" },
      ),
      mstats(
        "rcv_errors",
        "IB receive errors",
        "pkts",
        "PortRcvErrorsExtended",
        "max",
        { sourceGroup: "nvidia_ufm" },
      ),
      mstats(
        "queue_drops",
        "Queue drops",
        "pkts",
        "openconfig.qos.interfaces.queue.dropped-pkts",
        "max",
        { sourceGroup: "sonic_gnmi" },
      ),
      mstats(
        "transmit_pkts",
        "Transmit pkts",
        "pkts",
        "openconfig.qos.interfaces.queue.transmit-pkts",
        "max",
        { sourceGroup: "sonic_gnmi" },
      ),
      field("pfc_count", "PFC count", "frames"),
      field("ecn_count", "ECN marked", "pkts"),
    ],
    agent_protocols: [
      field("duration_ms", "Latency p95", "", {
        rowKey: "p95Ms",
        format: "duration_ms",
        pinned: true,
      }),
      field("status_code", "Errors", "errors", {
        rowKey: "errors",
        format: "count",
      }),
      field("time_taken", "Calls", "calls", {
        rowKey: "calls",
        format: "count",
      }),
    ],
  };

function assertCatalogIntegrity(): void {
  for (const lens of PROTOCOL_LENS_IDS) {
    const seen = new Set<string>();
    for (const entry of CATALOGS[lens]) {
      if (!METRIC_ALIAS_RE.test(entry.id) || entry.id !== entry.field) {
        throw new Error(`Invalid metric catalog id "${entry.id}" for ${lens}.`);
      }
      if (seen.has(entry.id)) {
        throw new Error(
          `Duplicate metric catalog id "${entry.id}" for ${lens}.`,
        );
      }
      seen.add(entry.id);
      if (!isFieldAllowedForLens(lens, entry.field)) {
        throw new Error(
          `Metric catalog field "${entry.field}" is not allowlisted for ${lens}.`,
        );
      }
      if (entry.kind === "mstats") {
        if (!entry.metric || !METRIC_NAME_RE.test(entry.metric) || !entry.agg) {
          throw new Error(
            `Metric catalog mstats entry "${entry.id}" on ${lens} is missing a literal metric name.`,
          );
        }
        if (!entry.sourceGroup) {
          throw new Error(
            `Metric catalog mstats entry "${entry.id}" on ${lens} must declare a sourceGroup.`,
          );
        }
      }
    }
  }
}

assertCatalogIntegrity();

export function metricCatalogForLens(
  lens: ProtocolLensId,
): readonly ProtocolMetricCatalogEntry[] {
  return CATALOGS[lens];
}

export function extraMetricCatalogForLens(
  lens: ProtocolLensId,
): readonly ProtocolMetricCatalogEntry[] {
  return CATALOGS[lens].filter((entry) => !entry.pinned);
}

export function pinnedMetricCatalogForLens(
  lens: ProtocolLensId,
): readonly ProtocolMetricCatalogEntry[] {
  return CATALOGS[lens].filter((entry) => entry.pinned);
}

export function catalogEntryById(
  lens: ProtocolLensId,
  id: string,
): ProtocolMetricCatalogEntry | undefined {
  return CATALOGS[lens].find((entry) => entry.id === id);
}

/**
 * Fail-closed extra-metric id parser: charset, catalog membership, uniqueness,
 * and the 8-pick cap. Unknown ids are dropped; malformed tokens throw.
 */
export function validateExtraMetricIds(
  lens: ProtocolLensId,
  value: unknown,
): string[] {
  if (value === undefined || value === null || value === "") return [];
  const raw = Array.isArray(value)
    ? value
    : typeof value === "string"
      ? value.split(",")
      : null;
  if (!raw) throw new Error("Invalid extra metric selection.");
  const extras = extraMetricCatalogForLens(lens);
  const allowed = new Set(extras.map((entry) => entry.id));
  const out: string[] = [];
  const seen = new Set<string>();
  for (const token of raw) {
    if (typeof token !== "string")
      throw new Error("Invalid extra metric selection.");
    const id = token.trim();
    if (!id) continue;
    if (!METRIC_ALIAS_RE.test(id)) {
      throw new Error("Invalid extra metric selection.");
    }
    if (!allowed.has(id) || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
    if (out.length >= MAX_EXTRA_METRICS) break;
  }
  return out;
}

/**
 * Merges picked `mstats` series into a base query ONLY when `sourceGroup`
 * matches the entry's `sourceGroup` (fail-closed against cross-source
 * dimension contamination).
 */
export function mergePickedMetricSeries(
  lens: ProtocolLensId,
  base: readonly MetricSeriesSpec[],
  pickedIds?: readonly string[],
  sourceGroup?: string,
): MetricSeriesSpec[] {
  const merged: MetricSeriesSpec[] = [...base];
  if (!sourceGroup) return merged;
  const aliases = new Set(base.map((spec) => spec.alias));
  for (const id of validateExtraMetricIds(lens, pickedIds)) {
    const entry = catalogEntryById(lens, id);
    if (
      !entry ||
      entry.kind !== "mstats" ||
      !entry.metric ||
      !entry.agg ||
      entry.sourceGroup !== sourceGroup
    ) {
      continue;
    }
    if (aliases.has(entry.field)) continue;
    merged.push({ metric: entry.metric, agg: entry.agg, alias: entry.field });
    aliases.add(entry.field);
  }
  return merged;
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

export function collectExtraMetricValues(
  source: Record<string, unknown>,
  lens: ProtocolLensId,
  pickedIds?: readonly string[],
): ProtocolExtraMetricValue[] {
  const ids = validateExtraMetricIds(lens, pickedIds);
  const values: ProtocolExtraMetricValue[] = [];
  for (const id of ids) {
    const entry = catalogEntryById(lens, id);
    if (!entry) continue;
    const value =
      (entry.rowKey ? asFiniteNumber(source[entry.rowKey]) : undefined) ??
      asFiniteNumber(source[entry.field]) ??
      asFiniteNumber(source[id]);
    values.push({
      id: entry.id,
      label: entry.label,
      unit: entry.unit,
      format: entry.format,
      ...(value !== undefined ? { value } : {}),
    });
  }
  return values;
}

function formatSmallDecimal(value: number): string {
  const abs = Math.abs(value);
  if (abs === 0 || Number.isInteger(value)) return String(value);
  if (abs < 0.0001) return value < 0 ? ">-0.0001" : "<0.0001";
  if (abs < 0.1) return Number(value.toPrecision(2)).toString();
  return value.toFixed(1);
}

function formatSignedDurationMs(ms: number): string {
  if (ms < 0) return `-${formatDurationMs(Math.abs(ms))}`;
  return formatDurationMs(ms);
}

export function formatExtraMetricValue(
  extra: Pick<ProtocolExtraMetricValue, "value" | "unit" | "format">,
): string {
  const { value, unit, format } = extra;
  if (value === undefined || !Number.isFinite(value)) return "—";
  switch (format) {
    case "integer":
      return `${Math.round(value)}${unit ? ` ${unit}` : ""}`;
    case "decimal": {
      return `${formatSmallDecimal(value)}${unit ? ` ${unit}` : ""}`;
    }
    case "percent": {
      const abs = Math.abs(value);
      const text =
        abs > 0 && abs < 0.01
          ? value < 0
            ? ">-0.01"
            : "<0.01"
          : abs > 0 && abs < 0.1
            ? Number(value.toPrecision(2)).toString()
            : (abs > 0 && abs < 10) || (abs > 99 && abs < 100)
              ? value.toFixed(1)
              : String(Math.round(value));
      return `${text}%`;
    }
    case "bytes":
      return formatBytes(value);
    case "duration_ms":
      return formatSignedDurationMs(value);
    case "duration_us":
      return formatSignedDurationMs(value / 1000);
    case "count":
    default:
      return `${formatCount(value)}${unit ? ` ${unit}` : ""}`;
  }
}
