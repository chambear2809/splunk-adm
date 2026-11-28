import type {
  MultiVendorContract,
  MultiVendorFirewallSource,
  MultiVendorPolicyDecision,
} from "./types";

/** Late-log tolerance for firewall session logs written after selection end. */
export const MULTI_VENDOR_LATE_LOG_SECONDS = 3600;
export const MULTI_VENDOR_MAX_SESSION_SECONDS = 31 * 86400;

/**
 * Projected column allowlist matching `firewallTrafficEvidence.ts` (`fw_*`
 * prefix) so Orchestrator wiring and downstream consumers share one shape.
 */
export const MULTI_VENDOR_COLUMNS = [
  "fw_type",
  "fw_subtype",
  "fw_log_time",
  "fw_session_start",
  "fw_duration",
  "fw_serial",
  "fw_device_name",
  "fw_virtual_system",
  "fw_session_id",
  "fw_rule",
  "fw_application",
  "fw_src_ip",
  "fw_src_port",
  "fw_dest_ip",
  "fw_dest_port",
  "fw_nat_disposition",
  "fw_nat_src_ip",
  "fw_nat_src_port",
  "fw_nat_dest_ip",
  "fw_nat_dest_port",
  "fw_protocol",
  "fw_action",
  "fw_session_end_reason",
  "fw_session_flags",
  "fw_ingress_interface",
  "fw_egress_interface",
  "fw_src_zone",
  "fw_dest_zone",
  "fw_repeat_count",
  "fw_bytes",
  "fw_bytes_sent",
  "fw_bytes_received",
  "fw_packets",
  "fw_packets_sent",
  "fw_packets_received",
] as const;

export type MultiVendorColumn = (typeof MULTI_VENDOR_COLUMNS)[number];

/**
 * CIM-aligned Network Traffic projection shared across unqualified firewall TAs
 * (`2847`, `5402`, `6805`). Never projects `_raw`, `user`, `src_user`,
 * `dest_user`, `url`, `http_url`, or `cookie`.
 */
const CIM_FIREWALL_EXPRESSIONS: Partial<Record<MultiVendorColumn, string>> = {
  fw_duration: "duration",
  fw_device_name: "dvc",
  fw_session_id: "session_id",
  fw_rule: "rule",
  fw_application: "app",
  fw_src_ip: "coalesce(src_ip,src)",
  fw_src_port: "src_port",
  fw_dest_ip: "coalesce(dest_ip,dest)",
  fw_dest_port: "dest_port",
  fw_nat_src_ip: "src_translated_ip",
  fw_nat_src_port: "src_translated_port",
  fw_nat_dest_ip: "dest_translated_ip",
  fw_nat_dest_port: "dest_translated_port",
  fw_protocol: "coalesce(transport,protocol)",
  fw_action: "coalesce(vendor_action,action)",
  fw_ingress_interface: "src_interface",
  fw_egress_interface: "dest_interface",
  fw_src_zone: "src_zone",
  fw_dest_zone: "dest_zone",
  fw_bytes: "bytes",
  fw_bytes_sent: "bytes_out",
  fw_bytes_received: "bytes_in",
  fw_packets: "packets",
  fw_packets_sent: "packets_out",
  fw_packets_received: "packets_in",
};

const REQUIRED_CIM_COLUMNS: readonly MultiVendorColumn[] = [
  "fw_src_ip",
  "fw_dest_ip",
  "fw_protocol",
  "fw_action",
];

const JUNIPER_ACTIONS: Readonly<
  Record<string, readonly [MultiVendorPolicyDecision, string]>
> = {
  allow: ["allow", "Allowed by Juniper SRX security policy."],
  allowed: ["allow", "Allowed by Juniper SRX security policy."],
  permit: ["allow", "Permitted by Juniper SRX security policy."],
  deny: ["deny", "Denied by Juniper SRX security policy."],
  denied: ["deny", "Denied by Juniper SRX security policy."],
  drop: ["deny", "Dropped by Juniper SRX security policy."],
  dropped: ["deny", "Dropped by Juniper SRX security policy."],
  reject: ["deny", "Rejected by Juniper SRX security policy."],
  rejected: ["deny", "Rejected by Juniper SRX security policy."],
  block: ["deny", "Blocked by Juniper SRX security policy."],
  blocked: ["deny", "Blocked by Juniper SRX security policy."],
  create: [
    "not_reported",
    "Session creation log without an explicit allow/deny verdict.",
  ],
  close: [
    "not_reported",
    "Session close log without an explicit allow/deny verdict.",
  ],
  closed: [
    "not_reported",
    "Session closed log without an explicit allow/deny verdict.",
  ],
  teardown: [
    "not_reported",
    "Session teardown log without an explicit allow/deny verdict.",
  ],
};

const CHECKPOINT_ACTIONS: Readonly<
  Record<string, readonly [MultiVendorPolicyDecision, string]>
> = {
  accept: ["allow", "Accepted by Check Point security policy."],
  allow: ["allow", "Allowed by Check Point security policy."],
  allowed: ["allow", "Allowed by Check Point security policy."],
  drop: ["deny", "Dropped by Check Point security policy."],
  dropped: ["deny", "Dropped by Check Point security policy."],
  reject: ["deny", "Rejected by Check Point security policy."],
  rejected: ["deny", "Rejected by Check Point security policy."],
  deny: ["deny", "Denied by Check Point security policy."],
  denied: ["deny", "Denied by Check Point security policy."],
  block: ["deny", "Blocked by Check Point security policy."],
  blocked: ["deny", "Blocked by Check Point security policy."],
  teardown: [
    "not_reported",
    "Session teardown log without an explicit allow/deny verdict.",
  ],
};

const NSX_DFW_ACTIONS: Readonly<
  Record<string, readonly [MultiVendorPolicyDecision, string]>
> = {
  pass: ["allow", "Permitted by NSX Distributed Firewall rule."],
  allow: ["allow", "Allowed by NSX Distributed Firewall rule."],
  allowed: ["allow", "Allowed by NSX Distributed Firewall rule."],
  drop: ["deny", "Dropped by NSX Distributed Firewall rule."],
  dropped: ["deny", "Dropped by NSX Distributed Firewall rule."],
  reject: ["deny", "Rejected by NSX Distributed Firewall rule."],
  rejected: ["deny", "Rejected by NSX Distributed Firewall rule."],
  deny: ["deny", "Denied by NSX Distributed Firewall rule."],
  denied: ["deny", "Denied by NSX Distributed Firewall rule."],
  block: ["deny", "Blocked by NSX Distributed Firewall rule."],
  blocked: ["deny", "Blocked by NSX Distributed Firewall rule."],
  term: [
    "not_reported",
    "Session termination log without an explicit DFW allow/deny verdict.",
  ],
  teardown: [
    "not_reported",
    "Session teardown log without an explicit DFW allow/deny verdict.",
  ],
};

/**
 * Splunk Add-on for Juniper (Splunkbase 2847, UNQUALIFIED / pending download).
 */
export const JUNIPER_TRAFFIC_CONTRACT: MultiVendorContract = {
  source: "juniper_traffic",
  label: "Juniper SRX firewall traffic",
  producer: "Splunk Add-on for Juniper (Splunkbase 2847, UNQUALIFIED)",
  splunkbaseId: "2847",
  observerKind: "juniper_firewall",
  sourcetypes: [
    "juniper:junos:firewall",
    "juniper:junos:firewall:structured",
    "netscreen:firewall",
  ],
  qualified: false,
  expressions: CIM_FIREWALL_EXPRESSIONS,
  required: REQUIRED_CIM_COLUMNS,
  actions: JUNIPER_ACTIONS,
};

/**
 * CCX Unified Splunk Add-on for Checkpoint (Splunkbase 5402, UNQUALIFIED /
 * pending download). Pins the single documented `cp_log` sourcetype without
 * guessing unverified secondary sourcetypes.
 */
export const CHECKPOINT_TRAFFIC_CONTRACT: MultiVendorContract = {
  source: "checkpoint_traffic",
  label: "Check Point firewall traffic",
  producer:
    "CCX Unified Splunk Add-on for Checkpoint (Splunkbase 5402, UNQUALIFIED)",
  splunkbaseId: "5402",
  observerKind: "checkpoint_firewall",
  sourcetypes: ["cp_log"],
  qualified: false,
  expressions: CIM_FIREWALL_EXPRESSIONS,
  required: REQUIRED_CIM_COLUMNS,
  actions: CHECKPOINT_ACTIONS,
};

/**
 * VMware NSX add-on (Splunkbase 6805, UNQUALIFIED / pending download).
 * Covers DFW flow/syslog events separately from `vmware_nsx_ipfix` Stream IPFIX.
 */
export const NSX_DFW_TRAFFIC_CONTRACT: MultiVendorContract = {
  source: "nsx_dfw_traffic",
  label: "VMware NSX DFW traffic",
  producer: "VMware NSX add-on (Splunkbase 6805, UNQUALIFIED)",
  splunkbaseId: "6805",
  observerKind: "nsx_dfw",
  sourcetypes: ["vmware:nsx:dfw"],
  qualified: false,
  expressions: CIM_FIREWALL_EXPRESSIONS,
  required: REQUIRED_CIM_COLUMNS,
  actions: NSX_DFW_ACTIONS,
};

export const MULTI_VENDOR_CONTRACTS: Record<
  MultiVendorFirewallSource,
  MultiVendorContract
> = {
  juniper_traffic: JUNIPER_TRAFFIC_CONTRACT,
  checkpoint_traffic: CHECKPOINT_TRAFFIC_CONTRACT,
  nsx_dfw_traffic: NSX_DFW_TRAFFIC_CONTRACT,
};

export const MULTI_VENDOR_SOURCES: readonly MultiVendorFirewallSource[] = [
  "juniper_traffic",
  "checkpoint_traffic",
  "nsx_dfw_traffic",
];

export const MULTI_VENDOR_COVERAGE: readonly string[] = [
  "Each record is one firewall or virtual-fabric DFW log line at one observer. Searches are strictly isolated per vendor (no cross-vendor join, append, or multisearch), create no dependency edges, and never sum counters across sensors.",
  "Allow and deny are that single enforcer's reported policy verdict only. They do not prove end-to-end delivery or the decision of any upstream/downstream policy point.",
  "NAT fields are same-event translation evidence. A translated address is never an endpoint identity, and reported and translated tuples are not separate hops.",
  "No visible records does not prove traffic was absent or allowed: logging profiles, rule logging settings, log forwarding, and caller permissions limit coverage.",
  `Sessions are searched up to ${MULTI_VENDOR_LATE_LOG_SECONDS} seconds after selection end; longer sessions without a log in range can be missed.`,
  "Juniper (2847), Check Point (5402), VMware NSX DFW (6805), PAN-OS v4.0 (7523), and FortiGate v1.6.10 (2846) are UNQUALIFIED pending authenticated archive inspection and live feed verification; index=unconfigured_optional and schema flags=0 fail closed.",
];
