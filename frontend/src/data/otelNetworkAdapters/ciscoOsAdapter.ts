import { literal } from "../evidence";
import {
  assertSafeOtelSpl,
  clampNonNegativeRate,
  ensureObjectRow,
  finiteNumber,
  nonNegativeNumber,
  OTEL_NETWORK_DEFAULT_MAX_ROWS,
  OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS,
  parseEpochSeconds,
  pickFirst,
  quoteDimensionName,
  quoteMetricName,
  scalarString,
  stripSensitiveKeys,
  validateOtelIndex,
  validatePositiveMaxRows,
  validateTimeBounds,
  type OtelCoverageMetadata,
  type OtelNormalizedStatus,
} from "./shared";

export const CISCO_OS_ADAPTER_ID = "otel_cisco_os" as const;
export const CISCO_OS_COLLECTOR_MIN_VERSION = "v0.164.0" as const;
export const CISCO_OS_RECEIVER_MIN_VERSION = "v0.149.0" as const;
export const CISCO_OS_AUTH_MODE = "key_file_only" as const;
export const CISCO_OS_MATURITY = "alpha_unqualified" as const;
/**
 * Upstream `ciscoosreceiver` (`metadata.yaml`) marks all metrics as `development`
 * stability and the receiver has not yet been live-verified against a deployed
 * Splunk platform feed in this repo.
 */
export const CISCO_OS_SCHEMA_QUALIFIED = false as const;

export const CISCO_OS_SYSTEM_METRICS = [
  "cisco.device.up",
  "system.cpu.utilization",
  "system.memory.utilization",
] as const;

export const CISCO_OS_INTERFACE_METRICS = [
  "system.network.io",
  "system.network.errors",
  "system.network.packet.dropped",
  "system.network.packet.count",
  "system.network.interface.status",
] as const;

export const CISCO_OS_ALL_METRICS = [
  ...CISCO_OS_SYSTEM_METRICS,
  ...CISCO_OS_INTERFACE_METRICS,
] as const;

export type CiscoOsVariant = "nxos" | "iosxe" | "iosxr" | "unknown";

export interface CiscoOsDeviceAuthConfig {
  username?: unknown;
  key_file?: unknown;
  key_passphrase?: unknown;
  password?: unknown;
  passwd?: unknown;
  password_key?: unknown;
  secret?: unknown;
  token?: unknown;
  private_key?: unknown;
  [extra: string]: unknown;
}

export interface CiscoOsDeviceConfig {
  name?: unknown;
  host?: unknown;
  port?: unknown;
  auth?: CiscoOsDeviceAuthConfig;
  [extra: string]: unknown;
}

export interface CiscoOsReceiverConfig {
  deploymentMode?: "clusterReceiver" | "agent" | "gateway";
  collection_interval?: unknown;
  timeout?: unknown;
  devices?: CiscoOsDeviceConfig[];
  scrapers?: Record<string, unknown>;
  [extra: string]: unknown;
}

export interface CiscoOsConfigValidationResult {
  valid: true;
  authMode: typeof CISCO_OS_AUTH_MODE;
  deviceCount: number;
  devices: Array<{ name: string; host: string; port: number; keyFile: string }>;
  warnings: string[];
}

const ENV_REF_RE = /^\$\{env:[A-Z][A-Z0-9_]{1,63}\}$/;
const INLINE_KEY_RE =
  /(?:BEGIN\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE\s+KEY|ssh-(?:rsa|ed25519|ecdsa)\s+[A-Za-z0-9+/=]+)/i;
const FORBIDDEN_AUTH_KEYS = new Set([
  "password",
  "passwd",
  "password_key",
  "secret",
  "token",
  "private_key",
  "ssh_password",
  "passphrase",
]);

/**
 * Enforces zero plaintext SSH passwords and strict `key_file` authentication
 * on `cisco_os` receiver configurations (`splunk-otel-collector` v0.164+).
 * Rejects inline passwords, password env refs, inline private keys, and
 * path traversal.
 */
export function validateCiscoOsReceiverConfig(
  config: unknown,
): CiscoOsConfigValidationResult {
  const obj = ensureObjectRow(config);
  if (!obj) {
    throw new Error("cisco_os receiver config must be a JSON/YAML object.");
  }

  const warnings: string[] = [
    "cisco_os receiver carries alpha/development stability and is UNQUALIFIED until live feed verification.",
  ];
  if (obj.deploymentMode && obj.deploymentMode !== "clusterReceiver") {
    warnings.push(
      `cisco_os should run in clusterReceiver (single replica), not ${String(obj.deploymentMode)}, to avoid multiplying SSH scrape sessions across nodes.`,
    );
  }

  if (!Array.isArray(obj.devices) || obj.devices.length === 0) {
    throw new Error("cisco_os config requires a non-empty devices array.");
  }
  if (obj.devices.length > 256) {
    throw new Error("cisco_os config exceeds 256 devices per receiver block.");
  }

  const validatedDevices: Array<{
    name: string;
    host: string;
    port: number;
    keyFile: string;
  }> = [];

  for (const rawDevice of obj.devices) {
    const dev = ensureObjectRow(rawDevice);
    if (!dev) {
      throw new Error("Each cisco_os device entry must be an object.");
    }
    const name = scalarString(dev.name, 128);
    const host = scalarString(dev.host, 128);
    if (!name || !host) {
      throw new Error("Each cisco_os device requires literal name and host.");
    }
    literal(name, 128);
    literal(host, 128);

    const rawPort = dev.port === undefined ? 22 : Number(dev.port);
    if (!Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535) {
      throw new Error(`Invalid SSH port for cisco_os device "${name}".`);
    }

    const auth = ensureObjectRow(dev.auth);
    if (!auth) {
      throw new Error(
        `cisco_os device "${name}" requires an auth block using key_file authentication.`,
      );
    }

    for (const authKey of Object.keys(auth)) {
      if (
        FORBIDDEN_AUTH_KEYS.has(authKey.toLowerCase()) ||
        /password|passwd|secret|token/i.test(authKey)
      ) {
        throw new Error(
          `Plaintext/password SSH auth field "${authKey}" is strictly forbidden on cisco_os device "${name}"; use key_file auth only.`,
        );
      }
    }

    const username = scalarString(auth.username, 128);
    if (!username || INLINE_KEY_RE.test(username)) {
      throw new Error(
        `cisco_os device "${name}" requires a valid auth.username (or \${env:...} reference).`,
      );
    }
    if (/pass(?:word|wd)?\s*=|secret\s*=/i.test(username)) {
      throw new Error(
        `cisco_os device "${name}" username appears to embed a secret.`,
      );
    }

    const keyFile = scalarString(auth.key_file, 256);
    if (!keyFile) {
      throw new Error(
        `cisco_os device "${name}" must configure auth.key_file (zero plaintext SSH passwords).`,
      );
    }
    if (INLINE_KEY_RE.test(keyFile) || keyFile.includes("\n")) {
      throw new Error(
        `cisco_os device "${name}" auth.key_file must be a mounted file path, never inline key material.`,
      );
    }
    if (!keyFile.startsWith("/") || keyFile.includes("..")) {
      throw new Error(
        `cisco_os device "${name}" auth.key_file must be a normalized absolute path without "..".`,
      );
    }
    if (/^\/tmp\//i.test(keyFile)) {
      warnings.push(
        `cisco_os device "${name}" key_file points under /tmp; mount a mode-0400 Kubernetes Secret path instead.`,
      );
    }

    if (auth.key_passphrase !== undefined && auth.key_passphrase !== null) {
      const passphrase = scalarString(auth.key_passphrase, 128);
      if (!passphrase || !ENV_REF_RE.test(passphrase)) {
        throw new Error(
          `cisco_os device "${name}" auth.key_passphrase must use an \${env:VAR_NAME} Secret reference, never a plaintext literal.`,
        );
      }
    }

    validatedDevices.push({ name, host, port: rawPort, keyFile });
  }

  return {
    valid: true,
    authMode: CISCO_OS_AUTH_MODE,
    deviceCount: validatedDevices.length,
    devices: validatedDevices,
    warnings,
  };
}

export interface BuildCiscoOsSearchOptions {
  index: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
  device?: string;
  hostDimension?: "host" | "device.name";
  interfaceDimension?:
    "interface" | "interface_name" | "network.interface.name";
}

/**
 * Builds a bounded `| mstats` summary query for `cisco_os` device-level
 * `system` scraper metrics (`cisco.device.up`, `system.cpu.utilization`,
 * `system.memory.utilization`). No `span=` is emitted so entities fit `maxRows`.
 */
export function buildCiscoOsDeviceMstatsSpl(
  options: BuildCiscoOsSearchOptions,
): string {
  const index = validateOtelIndex(options.index);
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  if (options.earliest !== undefined || options.latest !== undefined) {
    if (options.earliest === undefined || options.latest === undefined) {
      throw new Error("Both earliest and latest must be provided together.");
    }
    validateTimeBounds(
      options.earliest,
      options.latest,
      OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS,
    );
  }

  const hostDim = options.hostDimension ?? "host";
  const hostIdent = quoteDimensionName(hostDim);
  const filterPart = options.device
    ? ` AND ${hostIdent}="${literal(options.device, 128)}"`
    : "";

  const aggs = [
    `latest(${quoteMetricName("cisco.device.up")}) AS cisco_os_up`,
    `avg(${quoteMetricName("system.cpu.utilization")}) AS cpu_pct`,
    `avg(${quoteMetricName("system.memory.utilization")}) AS mem_pct`,
  ];

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index}${filterPart} BY ${hostIdent} ` +
    `| sort 0 - cisco_os_up | head ${maxRows + 1}`;
  assertSafeOtelSpl(spl, "mstats");
  return spl;
}

/**
 * Builds a bounded `| mstats` summary query for `cisco_os` `interfaces`
 * scraper metrics (`system.network.io`, `system.network.errors`,
 * `system.network.packet.dropped`, `system.network.packet.count`,
 * `system.network.interface.status`).
 */
export function buildCiscoOsInterfaceMstatsSpl(
  options: BuildCiscoOsSearchOptions,
): string {
  const index = validateOtelIndex(options.index);
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  if (options.earliest !== undefined || options.latest !== undefined) {
    if (options.earliest === undefined || options.latest === undefined) {
      throw new Error("Both earliest and latest must be provided together.");
    }
    validateTimeBounds(
      options.earliest,
      options.latest,
      OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS,
    );
  }

  const hostDim = options.hostDimension ?? "host";
  const ifaceDim = options.interfaceDimension ?? "interface_name";
  const hostIdent = quoteDimensionName(hostDim);
  const ifaceIdent = quoteDimensionName(ifaceDim);
  const dirIdent = quoteDimensionName("direction");
  const filterPart = options.device
    ? ` AND ${hostIdent}="${literal(options.device, 128)}"`
    : "";

  const aggs = [
    `rate(${quoteMetricName("system.network.io")}) AS io_bytes_rate`,
    `rate(${quoteMetricName("system.network.errors")}) AS errors_rate`,
    `rate(${quoteMetricName("system.network.packet.dropped")}) AS drops_rate`,
    `rate(${quoteMetricName("system.network.packet.count")}) AS packets_rate`,
    `latest(${quoteMetricName("system.network.interface.status")}) AS if_status`,
  ];

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index}${filterPart} BY ${hostIdent} ${ifaceIdent} ${dirIdent} ` +
    `| sort 0 - io_bytes_rate | head ${maxRows + 1}`;
  assertSafeOtelSpl(spl, "mstats");
  return spl;
}

export interface CiscoOsDeviceRow {
  schemaVersion: 1;
  adapter: typeof CISCO_OS_ADAPTER_ID;
  maturity: typeof CISCO_OS_MATURITY;
  schemaQualified: false;
  device: string;
  host: string;
  osType: CiscoOsVariant;
  up: boolean | null;
  reachability: "ssh_reachable" | "ssh_unreachable" | "unknown";
  cpuUtilizationPct?: number;
  memoryUtilizationPct?: number;
  utilizationUnitBasis: "percent" | "ratio_scaled" | "unreported";
  lastSampleTime?: number;
  status: OtelNormalizedStatus;
  limitations: string[];
}

export interface CiscoOsInterfaceRow {
  schemaVersion: 1;
  adapter: typeof CISCO_OS_ADAPTER_ID;
  maturity: typeof CISCO_OS_MATURITY;
  schemaQualified: false;
  device: string;
  host: string;
  interface: string;
  operState: "up" | "down" | "unknown";
  rxBytesRate?: number;
  txBytesRate?: number;
  inErrorsRate?: number;
  outErrorsRate?: number;
  rxDropsRate?: number;
  txDropsRate?: number;
  rxPacketsRate?: number;
  txPacketsRate?: number;
  missingDirections: Array<"receive" | "transmit">;
  counterResetDetected: boolean;
  lastSampleTime?: number;
  status: OtelNormalizedStatus;
  limitations: string[];
}

export interface NormalizeCiscoOsOptions {
  utilizationScale?: "auto" | "percent" | "ratio";
  cpuWarnPct?: number;
  memoryWarnPct?: number;
  inputCapped?: boolean;
  maxRows?: number;
}

export interface CiscoOsNormalizedResult<T> {
  adapter: typeof CISCO_OS_ADAPTER_ID;
  maturity: typeof CISCO_OS_MATURITY;
  schemaQualified: false;
  rows: T[];
  rejectedCount: number;
  coverage: OtelCoverageMetadata;
  limitations: string[];
}

function normalizeOsVariant(raw: unknown): CiscoOsVariant {
  const s = scalarString(raw, 32)?.toLowerCase();
  if (!s) return "unknown";
  if (s.includes("nxos") || s.includes("nx-os")) return "nxos";
  if (s.includes("iosxe") || s.includes("ios-xe")) return "iosxe";
  if (s.includes("iosxr") || s.includes("ios-xr")) return "iosxr";
  return "unknown";
}

function normalizeUtilizationValue(
  raw: unknown,
  scale: "auto" | "percent" | "ratio",
  explicitUnit?: string,
): { pct?: number; basis: "percent" | "ratio_scaled" | "unreported" } {
  const val = nonNegativeNumber(raw);
  if (val === undefined) return { basis: "unreported" };
  const unitLower = explicitUnit?.trim().toLowerCase();
  if (scale === "ratio" || unitLower === "1" || unitLower === "ratio") {
    const pct = val <= 1 ? val * 100 : val;
    return {
      pct: Math.min(100, Math.round(pct * 100) / 100),
      basis: "ratio_scaled",
    };
  }
  if (scale === "percent" || unitLower === "%" || unitLower === "percent") {
    return {
      pct: Math.min(100, Math.round(val * 100) / 100),
      basis: "percent",
    };
  }
  return { basis: "unreported" };
}

function normalizeDirection(raw: unknown): "receive" | "transmit" | undefined {
  const s = scalarString(raw, 32)?.toLowerCase();
  if (!s) return undefined;
  if (s === "receive" || s === "rx" || s === "in" || s === "ingress") {
    return "receive";
  }
  if (s === "transmit" || s === "tx" || s === "out" || s === "egress") {
    return "transmit";
  }
  return undefined;
}

/**
 * Normalizes raw OTel `cisco_os` device metric datapoints or aggregated
 * `| mstats` rows (`cisco.device.up`, `system.cpu.utilization`,
 * `system.memory.utilization`) into per-device status rows.
 */
export function normalizeCiscoOsDeviceRows(
  rows: readonly unknown[],
  options: NormalizeCiscoOsOptions = {},
): CiscoOsNormalizedResult<CiscoOsDeviceRow> {
  const scale = options.utilizationScale ?? "auto";
  const cpuWarn = options.cpuWarnPct ?? 85;
  const memWarn = options.memoryWarnPct ?? 85;
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );

  type DeviceAcc = {
    device: string;
    host: string;
    osType: CiscoOsVariant;
    up?: boolean;
    cpuRaw?: number;
    cpuUnit?: string;
    memRaw?: number;
    memUnit?: string;
    lastSampleTime?: number;
  };

  const grouped = new Map<string, DeviceAcc>();
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const host = scalarString(
      pickFirst(clean, "host", "host.name", "device.name", "device"),
      128,
    );
    const device =
      scalarString(pickFirst(clean, "device.name", "device", "host"), 128) ??
      host;
    if (!host || !device) {
      rejectedCount += 1;
      continue;
    }

    const key = `${device}|${host}`;
    const acc: DeviceAcc = grouped.get(key) ?? {
      device,
      host,
      osType: normalizeOsVariant(
        pickFirst(clean, "cisco.os.type", "os.type", "os_type"),
      ),
    };
    const sampleTime = parseEpochSeconds(
      pickFirst(clean, "_time", "timestamp", "time"),
    );
    if (
      sampleTime !== undefined &&
      (acc.lastSampleTime === undefined || sampleTime > acc.lastSampleTime)
    ) {
      acc.lastSampleTime = sampleTime;
    }
    if (acc.osType === "unknown") {
      acc.osType = normalizeOsVariant(
        pickFirst(clean, "cisco.os.type", "os.type", "os_type"),
      );
    }

    const metricName = scalarString(clean.metric_name, 128);
    const metricVal = finiteNumber(clean.value);
    const unit = scalarString(clean.unit, 16);

    if (metricName && metricVal !== undefined) {
      if (metricName === "cisco.device.up") {
        acc.up = metricVal >= 1;
      } else if (metricName === "system.cpu.utilization") {
        acc.cpuRaw = nonNegativeNumber(metricVal);
        acc.cpuUnit = unit;
      } else if (metricName === "system.memory.utilization") {
        acc.memRaw = nonNegativeNumber(metricVal);
        acc.memUnit = unit;
      }
    } else {
      const upVal = finiteNumber(
        pickFirst(clean, "cisco_os_up", "cisco.device.up"),
      );
      if (upVal !== undefined) acc.up = upVal >= 1;
      const cpuVal = nonNegativeNumber(
        pickFirst(clean, "cpu_pct", "system.cpu.utilization"),
      );
      if (cpuVal !== undefined) {
        acc.cpuRaw = cpuVal;
        acc.cpuUnit = unit;
      }
      const memVal = nonNegativeNumber(
        pickFirst(clean, "mem_pct", "system.memory.utilization"),
      );
      if (memVal !== undefined) {
        acc.memRaw = memVal;
        acc.memUnit = unit;
      }
    }

    grouped.set(key, acc);
  }

  const allRows: CiscoOsDeviceRow[] = Array.from(grouped.values()).map(
    (acc) => {
      const cpu = normalizeUtilizationValue(acc.cpuRaw, scale, acc.cpuUnit);
      const mem = normalizeUtilizationValue(acc.memRaw, scale, acc.memUnit);
      const basis =
        cpu.basis !== "unreported"
          ? cpu.basis
          : mem.basis !== "unreported"
            ? mem.basis
            : "unreported";
      const up = acc.up ?? null;
      const reachability =
        up === true
          ? "ssh_reachable"
          : up === false
            ? "ssh_unreachable"
            : "unknown";

      const limitations: string[] = [
        "OTel cisco_os receiver is alpha/development stability and UNQUALIFIED against a live Splunk feed.",
      ];
      const hasWithheldUtilization =
        (acc.cpuRaw !== undefined && cpu.basis === "unreported") ||
        (acc.memRaw !== undefined && mem.basis === "unreported");
      if (hasWithheldUtilization) {
        limitations.push(
          "Utilization metric omitted an explicit unit (% or 1/ratio); raw value withheld rather than guessing percent vs ratio.",
        );
      }
      let status: OtelNormalizedStatus = "ok";
      if (up === false) {
        status = "attention";
        limitations.push(
          "SSH telemetry scrape failed (cisco.device.up=0); this does not prove device hardware or data-plane failure.",
        );
      } else if (
        (cpu.pct !== undefined && cpu.pct >= cpuWarn) ||
        (mem.pct !== undefined && mem.pct >= memWarn)
      ) {
        status = "attention";
      } else if (
        up === null &&
        cpu.pct === undefined &&
        mem.pct === undefined &&
        !hasWithheldUtilization
      ) {
        status = "not_covered";
        limitations.push(
          "No cisco.device.up or utilization metrics were reported for this host.",
        );
      } else if (hasWithheldUtilization) {
        status = "unknown";
      }

      return {
        schemaVersion: 1,
        adapter: CISCO_OS_ADAPTER_ID,
        maturity: CISCO_OS_MATURITY,
        schemaQualified: CISCO_OS_SCHEMA_QUALIFIED,
        device: acc.device,
        host: acc.host,
        osType: acc.osType,
        up,
        reachability,
        ...(cpu.pct !== undefined ? { cpuUtilizationPct: cpu.pct } : {}),
        ...(mem.pct !== undefined ? { memoryUtilizationPct: mem.pct } : {}),
        utilizationUnitBasis: basis,
        ...(acc.lastSampleTime !== undefined
          ? { lastSampleTime: acc.lastSampleTime }
          : {}),
        status,
        limitations,
      };
    },
  );

  const capped = Boolean(options.inputCapped) || allRows.length > maxRows;
  const normalizedRows = allRows.slice(0, maxRows);
  const limitations = [
    "cisco_os uses SSH key-file scraping in clusterReceiver (alpha, not live-verified).",
    ...(capped
      ? [`Device rows capped at ${maxRows}; additional devices were truncated.`]
      : []),
  ];

  return {
    adapter: CISCO_OS_ADAPTER_ID,
    maturity: CISCO_OS_MATURITY,
    schemaQualified: CISCO_OS_SCHEMA_QUALIFIED,
    rows: normalizedRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows,
      inputCount: rows.length,
      outputCount: normalizedRows.length,
      crossSensorSummed: false,
      maturity: CISCO_OS_MATURITY,
      liveVerified: false,
      note: `${normalizedRows.length} device row(s) normalized from OTel cisco_os (unqualified alpha).`,
    },
    limitations,
  };
}

/**
 * Normalizes raw OTel `cisco_os` interface metric datapoints or aggregated
 * `| mstats` rows (`system.network.*`) into per-(device, interface) rows.
 * Negative counter-reset rates clamp to `undefined` (`not_covered`), and
 * missing RX/TX directions stay `not_covered` (never synthetic `0`).
 */
export function normalizeCiscoOsInterfaceRows(
  rows: readonly unknown[],
  options: NormalizeCiscoOsOptions = {},
): CiscoOsNormalizedResult<CiscoOsInterfaceRow> {
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );

  type CounterSample = { time?: number; value: number };

  type IfAcc = {
    device: string;
    host: string;
    interface: string;
    operState: "up" | "down" | "unknown";
    rxBytesRate?: number;
    txBytesRate?: number;
    inErrorsRate?: number;
    outErrorsRate?: number;
    rxDropsRate?: number;
    txDropsRate?: number;
    rxPacketsRate?: number;
    txPacketsRate?: number;
    rxBytesSamples: CounterSample[];
    txBytesSamples: CounterSample[];
    inErrorsSamples: CounterSample[];
    outErrorsSamples: CounterSample[];
    rxDropsSamples: CounterSample[];
    txDropsSamples: CounterSample[];
    counterResetDetected: boolean;
    lastSampleTime?: number;
  };

  const grouped = new Map<string, IfAcc>();
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const host = scalarString(
      pickFirst(clean, "host", "host.name", "device.name", "device"),
      128,
    );
    const device =
      scalarString(pickFirst(clean, "device.name", "device", "host"), 128) ??
      host;
    const iface = scalarString(
      pickFirst(
        clean,
        "network.interface.name",
        "interface_name",
        "interface",
        "ifName",
      ),
      128,
    );
    if (!host || !device || !iface) {
      rejectedCount += 1;
      continue;
    }

    const key = `${device}|${iface}`;
    const acc: IfAcc = grouped.get(key) ?? {
      device,
      host,
      interface: iface,
      operState: "unknown",
      rxBytesSamples: [],
      txBytesSamples: [],
      inErrorsSamples: [],
      outErrorsSamples: [],
      rxDropsSamples: [],
      txDropsSamples: [],
      counterResetDetected: false,
    };

    const sampleTime = parseEpochSeconds(
      pickFirst(clean, "_time", "timestamp", "time"),
    );
    if (
      sampleTime !== undefined &&
      (acc.lastSampleTime === undefined || sampleTime > acc.lastSampleTime)
    ) {
      acc.lastSampleTime = sampleTime;
    }

    const dir = normalizeDirection(
      pickFirst(clean, "direction", "network.io.direction"),
    );
    const metricName = scalarString(clean.metric_name, 128);
    const rawVal = finiteNumber(clean.value);

    const recordClamped = (
      val: unknown,
      assign: (safe: number) => void,
    ): void => {
      if (val === undefined || val === null || val === "") return;
      const numeric = finiteNumber(val);
      if (numeric === undefined) return;
      const clamped = clampNonNegativeRate(numeric);
      if (clamped === undefined) {
        acc.counterResetDetected = true;
        return;
      }
      assign(clamped);
    };

    if (metricName && rawVal !== undefined) {
      if (metricName === "system.network.interface.status") {
        acc.operState = rawVal >= 1 ? "up" : "down";
      } else if (metricName === "system.network.io") {
        if (dir === "receive")
          recordClamped(rawVal, (v) => (acc.rxBytesRate = v));
        if (dir === "transmit")
          recordClamped(rawVal, (v) => (acc.txBytesRate = v));
      } else if (metricName === "system.network.errors") {
        if (dir === "receive")
          recordClamped(rawVal, (v) => (acc.inErrorsRate = v));
        if (dir === "transmit")
          recordClamped(rawVal, (v) => (acc.outErrorsRate = v));
      } else if (metricName === "system.network.packet.dropped") {
        if (dir === "receive")
          recordClamped(rawVal, (v) => (acc.rxDropsRate = v));
        if (dir === "transmit")
          recordClamped(rawVal, (v) => (acc.txDropsRate = v));
      } else if (metricName === "system.network.packet.count") {
        if (dir === "receive")
          recordClamped(rawVal, (v) => (acc.rxPacketsRate = v));
        if (dir === "transmit")
          recordClamped(rawVal, (v) => (acc.txPacketsRate = v));
      }
    } else {
      const statusRaw = pickFirst(
        clean,
        "if_status",
        "system.network.interface.status",
        "oper_state",
      );
      if (typeof statusRaw === "string") {
        const lower = statusRaw.toLowerCase();
        if (lower === "up" || lower === "1") acc.operState = "up";
        else if (lower === "down" || lower === "0") acc.operState = "down";
      } else {
        const statusNum = finiteNumber(statusRaw);
        if (statusNum !== undefined) {
          acc.operState = statusNum >= 1 ? "up" : "down";
        }
      }

      if (dir === "receive") {
        recordClamped(clean.io_bytes_rate, (v) => (acc.rxBytesRate = v));
        recordClamped(clean.errors_rate, (v) => (acc.inErrorsRate = v));
        recordClamped(clean.drops_rate, (v) => (acc.rxDropsRate = v));
        recordClamped(clean.packets_rate, (v) => (acc.rxPacketsRate = v));
      } else if (dir === "transmit") {
        recordClamped(clean.io_bytes_rate, (v) => (acc.txBytesRate = v));
        recordClamped(clean.errors_rate, (v) => (acc.outErrorsRate = v));
        recordClamped(clean.drops_rate, (v) => (acc.txDropsRate = v));
        recordClamped(clean.packets_rate, (v) => (acc.txPacketsRate = v));
      }

      const recordCumulativeSample = (
        val: unknown,
        target: CounterSample[],
      ): void => {
        if (val === undefined || val === null || val === "") return;
        const numeric = finiteNumber(val);
        if (numeric === undefined) return;
        if (numeric < 0) {
          acc.counterResetDetected = true;
          return;
        }
        target.push({ time: sampleTime, value: numeric });
      };

      recordCumulativeSample(
        pickFirst(clean, "rx_bytes", "in_octets"),
        acc.rxBytesSamples,
      );
      recordCumulativeSample(
        pickFirst(clean, "tx_bytes", "out_octets"),
        acc.txBytesSamples,
      );
      recordCumulativeSample(clean.in_errors, acc.inErrorsSamples);
      recordCumulativeSample(clean.out_errors, acc.outErrorsSamples);
      recordCumulativeSample(
        pickFirst(clean, "rx_drops", "in_discards"),
        acc.rxDropsSamples,
      );
      recordCumulativeSample(
        pickFirst(clean, "tx_drops", "out_discards"),
        acc.txDropsSamples,
      );
    }

    grouped.set(key, acc);
  }

  const computeDeltaRate = (
    samples: readonly CounterSample[],
    acc: IfAcc,
  ): { rate?: number; singleSampleOnly: boolean } => {
    if (samples.length === 0) return { singleSampleOnly: false };
    const timed = samples
      .filter((s): s is { time: number; value: number } => s.time !== undefined)
      .sort((a, b) => a.time - b.time);
    if (timed.length < 2) {
      return { singleSampleOnly: true };
    }
    const first = timed[0];
    const last = timed[timed.length - 1];
    if (last.time <= first.time) {
      return { singleSampleOnly: true };
    }
    for (let i = 1; i < timed.length; i++) {
      if (timed[i].value < timed[i - 1].value) {
        acc.counterResetDetected = true;
        return { singleSampleOnly: false };
      }
    }
    const delta = last.value - first.value;
    const elapsed = last.time - first.time;
    return {
      rate: Math.round((delta / elapsed) * 1000) / 1000,
      singleSampleOnly: false,
    };
  };

  const allRows: CiscoOsInterfaceRow[] = Array.from(grouped.values()).map(
    (acc) => {
      let hasSingleSampleCumulative = false;
      const resolveCumulative = (
        existingRate: number | undefined,
        samples: readonly CounterSample[],
        assign: (v: number) => void,
      ) => {
        if (existingRate !== undefined) return;
        const res = computeDeltaRate(samples, acc);
        if (res.rate !== undefined) assign(res.rate);
        if (res.singleSampleOnly) hasSingleSampleCumulative = true;
      };
      resolveCumulative(
        acc.rxBytesRate,
        acc.rxBytesSamples,
        (v) => (acc.rxBytesRate = v),
      );
      resolveCumulative(
        acc.txBytesRate,
        acc.txBytesSamples,
        (v) => (acc.txBytesRate = v),
      );
      resolveCumulative(
        acc.inErrorsRate,
        acc.inErrorsSamples,
        (v) => (acc.inErrorsRate = v),
      );
      resolveCumulative(
        acc.outErrorsRate,
        acc.outErrorsSamples,
        (v) => (acc.outErrorsRate = v),
      );
      resolveCumulative(
        acc.rxDropsRate,
        acc.rxDropsSamples,
        (v) => (acc.rxDropsRate = v),
      );
      resolveCumulative(
        acc.txDropsRate,
        acc.txDropsSamples,
        (v) => (acc.txDropsRate = v),
      );

      const missingDirections: Array<"receive" | "transmit"> = [];
      if (acc.rxBytesRate === undefined) missingDirections.push("receive");
      if (acc.txBytesRate === undefined) missingDirections.push("transmit");

      const hasErrors =
        (acc.inErrorsRate ?? 0) > 0 || (acc.outErrorsRate ?? 0) > 0;
      const hasDrops = (acc.rxDropsRate ?? 0) > 0 || (acc.txDropsRate ?? 0) > 0;

      const limitations: string[] = [
        "OTel cisco_os interface metrics are alpha/development stability and UNQUALIFIED against a live Splunk feed.",
      ];
      if (acc.counterResetDetected) {
        limitations.push(
          "Negative rate() or counter decrease detected (device reboot or counter wrap); negative value withheld rather than emitting 0.",
        );
      }
      if (hasSingleSampleCumulative) {
        limitations.push(
          "Cumulative interface counter(s) received without >=2 timestamped samples to compute a window delta rate; raw lifetime totals withheld from rate fields.",
        );
      }
      if (missingDirections.length > 0) {
        limitations.push(
          `Missing direction sample(s): ${missingDirections.join(", ")}; withheld instead of synthesizing 0.`,
        );
      }

      let status: OtelNormalizedStatus = "ok";
      if (acc.operState === "down" || hasErrors || hasDrops) {
        status = "attention";
      } else if (hasSingleSampleCumulative) {
        status = "unknown";
      } else if (
        acc.counterResetDetected ||
        missingDirections.length > 0 ||
        acc.operState === "unknown"
      ) {
        status = "not_covered";
      }

      return {
        schemaVersion: 1,
        adapter: CISCO_OS_ADAPTER_ID,
        maturity: CISCO_OS_MATURITY,
        schemaQualified: CISCO_OS_SCHEMA_QUALIFIED,
        device: acc.device,
        host: acc.host,
        interface: acc.interface,
        operState: acc.operState,
        ...(acc.rxBytesRate !== undefined
          ? { rxBytesRate: acc.rxBytesRate }
          : {}),
        ...(acc.txBytesRate !== undefined
          ? { txBytesRate: acc.txBytesRate }
          : {}),
        ...(acc.inErrorsRate !== undefined
          ? { inErrorsRate: acc.inErrorsRate }
          : {}),
        ...(acc.outErrorsRate !== undefined
          ? { outErrorsRate: acc.outErrorsRate }
          : {}),
        ...(acc.rxDropsRate !== undefined
          ? { rxDropsRate: acc.rxDropsRate }
          : {}),
        ...(acc.txDropsRate !== undefined
          ? { txDropsRate: acc.txDropsRate }
          : {}),
        ...(acc.rxPacketsRate !== undefined
          ? { rxPacketsRate: acc.rxPacketsRate }
          : {}),
        ...(acc.txPacketsRate !== undefined
          ? { txPacketsRate: acc.txPacketsRate }
          : {}),
        missingDirections,
        counterResetDetected: acc.counterResetDetected,
        ...(acc.lastSampleTime !== undefined
          ? { lastSampleTime: acc.lastSampleTime }
          : {}),
        status,
        limitations,
      };
    },
  );

  const capped = Boolean(options.inputCapped) || allRows.length > maxRows;
  const normalizedRows = allRows.slice(0, maxRows);
  return {
    adapter: CISCO_OS_ADAPTER_ID,
    maturity: CISCO_OS_MATURITY,
    schemaQualified: CISCO_OS_SCHEMA_QUALIFIED,
    rows: normalizedRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows,
      inputCount: rows.length,
      outputCount: normalizedRows.length,
      crossSensorSummed: false,
      maturity: CISCO_OS_MATURITY,
      liveVerified: false,
      note: `${normalizedRows.length} interface row(s) normalized from OTel cisco_os (unqualified alpha).`,
    },
    limitations: [
      "cisco_os interface telemetry is UNQUALIFIED (alpha); never assume missing directions are zero.",
      ...(capped
        ? [
            `Interface rows capped at ${maxRows}; additional interfaces were truncated.`,
          ]
        : []),
    ],
  };
}
