export type AiFabricSourceKind =
  | "auto"
  | "cisco_ai_fabric"
  | "gpu_nic_rdma"
  | "nvidia_ufm"
  | "sonic_gnmi"
  | "third_party_ai";

export interface AiFabricExtraConfig {
  sourceKind?: AiFabricSourceKind;
  sourcetype?: string;
  rdmaRetransmitWarnCount?: number;
  pfcWatchdogWarnCount?: number;
  fecUncorrectedWarnCount?: number;
  railSkewWarnPct?: number;
}

export interface ResolvedAiFabricThresholds {
  sourceKind: AiFabricSourceKind;
  sourcetype?: string;
  rdmaRetransmitWarnCount: number;
  pfcWatchdogWarnCount: number;
  fecUncorrectedWarnCount: number;
  railSkewWarnPct: number;
}

export const DEFAULT_AI_FABRIC_THRESHOLDS: ResolvedAiFabricThresholds = {
  sourceKind: "auto",
  rdmaRetransmitWarnCount: 1,
  pfcWatchdogWarnCount: 1,
  fecUncorrectedWarnCount: 1,
  railSkewWarnPct: 20,
};

/** Cisco Streaming MDT (`yang_grpc`) RoCEv2/PFCWD/FEC paths. Live readback required. */
export const AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED = false as const;
/** OpenConfig gNMI QoS/FEC (SONiC, Arista, Juniper). Live readback required. */
export const AI_FABRIC_GNMI_SCHEMA_QUALIFIED = false as const;
/** GPU host NIC RDMA Prometheus (`rdma_*` / InfiniBand hw_counters). Live readback required. */
export const AI_FABRIC_RDMA_SCHEMA_QUALIFIED = false as const;
/** NVIDIA UFM Telemetry Prometheus. Live readback required. */
export const AI_FABRIC_UFM_SCHEMA_QUALIFIED = false as const;

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "sourcetype",
  "rdmaRetransmitWarnCount",
  "pfcWatchdogWarnCount",
  "fecUncorrectedWarnCount",
  "railSkewWarnPct",
]);

const ALLOWED_SOURCE_KINDS = new Set<AiFabricSourceKind>([
  "auto",
  "cisco_ai_fabric",
  "gpu_nic_rdma",
  "nvidia_ufm",
  "sonic_gnmi",
  "third_party_ai",
]);

const SOURCETYPE_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$/;

function validateIntThreshold(
  value: unknown,
  fieldName: string,
  min: number,
  max: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(
      `ai_fabric extra.${fieldName} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` on `ai_fabric`.
 * Kept dependency-free so `registry.ts` never pulls the adapter or React view
 * into `protocols-core`.
 */
export function validateAiFabricExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    throw new Error("ai_fabric profile extra must be a plain object.");
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported ai_fabric profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as AiFabricSourceKind)
    ) {
      throw new Error(
        'ai_fabric extra.sourceKind must be "auto", "cisco_ai_fabric", "gpu_nic_rdma", "nvidia_ufm", "sonic_gnmi", or "third_party_ai".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.sourcetype !== undefined) {
    if (
      typeof extra.sourcetype !== "string" ||
      !SOURCETYPE_RE.test(extra.sourcetype)
    ) {
      throw new Error(
        "ai_fabric extra.sourcetype must be a valid sourcetype string (1-80 characters).",
      );
    }
    if (out.sourceKind === undefined || out.sourceKind === "auto") {
      throw new Error(
        'ai_fabric extra.sourcetype requires an explicit non-"auto" sourceKind.',
      );
    }
    out.sourcetype = extra.sourcetype;
  }
  if (extra.rdmaRetransmitWarnCount !== undefined) {
    out.rdmaRetransmitWarnCount = validateIntThreshold(
      extra.rdmaRetransmitWarnCount,
      "rdmaRetransmitWarnCount",
      1,
      1_000_000,
    );
  }
  if (extra.pfcWatchdogWarnCount !== undefined) {
    out.pfcWatchdogWarnCount = validateIntThreshold(
      extra.pfcWatchdogWarnCount,
      "pfcWatchdogWarnCount",
      1,
      1_000_000,
    );
  }
  if (extra.fecUncorrectedWarnCount !== undefined) {
    out.fecUncorrectedWarnCount = validateIntThreshold(
      extra.fecUncorrectedWarnCount,
      "fecUncorrectedWarnCount",
      1,
      1_000_000,
    );
  }
  if (extra.railSkewWarnPct !== undefined) {
    out.railSkewWarnPct = validateIntThreshold(
      extra.railSkewWarnPct,
      "railSkewWarnPct",
      1,
      100,
    );
  }
  return Object.keys(out).length ? out : undefined;
}
