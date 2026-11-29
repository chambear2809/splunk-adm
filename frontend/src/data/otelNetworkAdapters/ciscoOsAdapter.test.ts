import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CISCO_OS_ADAPTER_ID,
  CISCO_OS_AUTH_MODE,
  CISCO_OS_COLLECTOR_MIN_VERSION,
  CISCO_OS_MATURITY,
  CISCO_OS_RECEIVER_MIN_VERSION,
  CISCO_OS_SCHEMA_QUALIFIED,
  buildCiscoOsDeviceMstatsSpl,
  buildCiscoOsInterfaceMstatsSpl,
  normalizeCiscoOsDeviceRows,
  normalizeCiscoOsInterfaceRows,
  validateCiscoOsReceiverConfig,
} from "./index";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const CISCO_OS_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/otel-network/cisco_os_metrics.ndjson",
);

function readNdjson(filePath: string): Array<Record<string, unknown>> {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  return raw
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("ciscoOsAdapter", () => {
  it("exports unqualified alpha metadata and key-file-only auth constants", () => {
    expect(CISCO_OS_ADAPTER_ID).toBe("otel_cisco_os");
    expect(CISCO_OS_COLLECTOR_MIN_VERSION).toBe("v0.164.0");
    expect(CISCO_OS_RECEIVER_MIN_VERSION).toBe("v0.149.0");
    expect(CISCO_OS_AUTH_MODE).toBe("key_file_only");
    expect(CISCO_OS_MATURITY).toBe("alpha_unqualified");
    expect(CISCO_OS_SCHEMA_QUALIFIED).toBe(false);
  });

  it("accepts SSH key_file auth with optional ${env:...} passphrase in clusterReceiver mode", () => {
    const res = validateCiscoOsReceiverConfig({
      deploymentMode: "clusterReceiver",
      devices: [
        {
          name: "nxos-leaf-01",
          host: "192.0.2.10",
          port: 22,
          auth: {
            username: "${env:CISCO_OS_SSH_USERNAME}",
            key_file: "/etc/otel/ssh/id_ed25519",
            key_passphrase: "${env:CISCO_SSH_KEY_PASSPHRASE}",
          },
        },
      ],
    });
    expect(res.valid).toBe(true);
    expect(res.authMode).toBe("key_file_only");
    expect(res.deviceCount).toBe(1);
    expect(res.warnings).toHaveLength(1);
  });

  it("rejects plaintext SSH passwords, password_key, inline PEM keys, relative paths, and warns outside clusterReceiver", () => {
    expect(() =>
      validateCiscoOsReceiverConfig({
        deploymentMode: "agent",
        devices: [
          {
            name: "iosxe-access-02",
            host: "192.0.2.10",
            auth: {
              username: "otel-ro",
              key_file: "/etc/otel/ssh/id_ed25519",
              password: "plaintext-password",
            },
          },
        ],
      }),
    ).toThrow(/forbidden/i);

    expect(() =>
      validateCiscoOsReceiverConfig({
        devices: [
          {
            name: "iosxe-access-02",
            host: "192.0.2.10",
            auth: {
              username: "otel-ro",
              key_file: "/etc/otel/ssh/id_ed25519",
              password_key: "password",
            },
          },
        ],
      }),
    ).toThrow(/forbidden/i);

    expect(() =>
      validateCiscoOsReceiverConfig({
        devices: [
          {
            name: "nxos-leaf-01",
            host: "192.0.2.11",
            auth: {
              username: "otel-ro",
              key_file: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            },
          },
        ],
      }),
    ).toThrow(/inline key material/i);

    expect(() =>
      validateCiscoOsReceiverConfig({
        devices: [
          {
            name: "nxos-leaf-01",
            host: "192.0.2.11",
            auth: {
              username: "otel-ro",
              key_file: "../relative/id_rsa",
            },
          },
        ],
      }),
    ).toThrow(/absolute path/i);

    expect(() =>
      validateCiscoOsReceiverConfig({
        devices: [
          {
            name: "nxos-leaf-01",
            host: "192.0.2.11",
            auth: {
              username: "otel-ro",
              key_file: "/etc/otel/ssh/id_ed25519",
              key_passphrase: "hardcoded-passphrase",
            },
          },
        ],
      }),
    ).toThrow(/\$\{env:VAR_NAME\}/i);

    const agentWarning = validateCiscoOsReceiverConfig({
      deploymentMode: "agent",
      devices: [
        {
          name: "nxos-leaf-01",
          host: "192.0.2.11",
          auth: {
            username: "otel-ro",
            key_file: "/etc/otel/ssh/id_ed25519",
          },
        },
      ],
    });
    expect(
      agentWarning.warnings.some((w) => w.includes("clusterReceiver")),
    ).toBe(true);
  });

  it("builds bounded | mstats queries for devices and interfaces and rejects unconfigured index", () => {
    expect(() =>
      buildCiscoOsDeviceMstatsSpl({ index: "unconfigured_optional" }),
    ).toThrow(/unconfigured/i);

    const deviceSpl = buildCiscoOsDeviceMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      device: "nxos-leaf-01",
      maxRows: 50,
    });
    expect(deviceSpl).toContain("| mstats");
    expect(deviceSpl).toContain("cisco.device.up");
    expect(deviceSpl).toContain("system.cpu.utilization");
    expect(deviceSpl).toContain("system.memory.utilization");
    expect(deviceSpl).toContain("| head 51");
    expect(deviceSpl).not.toContain("_raw");
    expect(deviceSpl).not.toContain("*");

    const ifSpl = buildCiscoOsInterfaceMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      interfaceDimension: "network.interface.name",
      maxRows: 100,
    });
    expect(ifSpl).toContain("system.network.io");
    expect(ifSpl).toContain("system.network.interface.status");
    expect(ifSpl).toContain("| head 101");
    expect(ifSpl).not.toContain("_raw");
  });

  it("normalizes fixture device rows directly, scales ratio vs percent, and marks scrape-unreachable without claiming hardware failure", () => {
    const records = readNdjson(CISCO_OS_FIXTURE).filter(
      (rec) => !rec["network.interface.name"],
    );
    records.push(
      {
        _time: 1764246900,
        host: "nxos-spine-02",
        "device.name": "nxos-spine-02",
        "cisco.os.type": "nxos",
        metric_name: "cisco.device.up",
        value: 1,
      },
      {
        _time: 1764246900,
        host: "nxos-spine-02",
        "device.name": "nxos-spine-02",
        "cisco.os.type": "nxos",
        metric_name: "system.cpu.utilization",
        value: 0.35,
        unit: "1",
        password: "should-be-stripped",
        _raw: "should-be-stripped",
      },
      {
        _time: 1764246900,
        host: "nxos-spine-02",
        "device.name": "nxos-spine-02",
        "cisco.os.type": "nxos",
        metric_name: "system.memory.utilization",
        value: 0.62,
        unit: "1",
      },
    );

    const normalized = normalizeCiscoOsDeviceRows(records, { maxRows: 20 });
    expect(normalized.maturity).toBe("alpha_unqualified");
    expect(normalized.schemaQualified).toBe(false);
    expect(normalized.rows).toHaveLength(3);

    const leaf = normalized.rows.find((r) => r.host === "nxos-leaf-01");
    expect(leaf?.up).toBe(true);
    expect(leaf?.reachability).toBe("ssh_reachable");
    expect(leaf?.cpuUtilizationPct).toBeCloseTo(24.5);
    expect(leaf?.memoryUtilizationPct).toBeCloseTo(41.2);
    expect(leaf?.status).toBe("ok");

    const unreachable = normalized.rows.find(
      (r) => r.host === "iosxe-access-02",
    );
    expect(unreachable?.up).toBe(false);
    expect(unreachable?.reachability).toBe("ssh_unreachable");
    expect(unreachable?.status).toBe("attention");
    expect(unreachable?.limitations.join(" ")).toMatch(/SSH telemetry scrape/i);

    const spine = normalized.rows.find((r) => r.host === "nxos-spine-02");
    expect(spine?.cpuUtilizationPct).toBeCloseTo(35);
    expect(spine?.memoryUtilizationPct).toBeCloseTo(62);
    expect(spine?.utilizationUnitBasis).toBe("ratio_scaled");
    expect(JSON.stringify(normalized)).not.toContain("should-be-stripped");
  });

  it("withholds unitless utilization as unreported rather than guessing 0.8 -> 80%, and respects explicit %", () => {
    const normalized = normalizeCiscoOsDeviceRows(
      [
        {
          _time: 1764246900,
          host: "iosxe-unitless-01",
          "device.name": "iosxe-unitless-01",
          "cisco.os.type": "iosxe",
          metric_name: "cisco.device.up",
          value: 1,
        },
        {
          _time: 1764246900,
          host: "iosxe-unitless-01",
          "device.name": "iosxe-unitless-01",
          "cisco.os.type": "iosxe",
          metric_name: "system.cpu.utilization",
          value: 0.8,
        },
        {
          _time: 1764246900,
          host: "iosxe-pct-01",
          "device.name": "iosxe-pct-01",
          "cisco.os.type": "iosxe",
          metric_name: "system.cpu.utilization",
          value: 0.8,
          unit: "%",
        },
      ],
      { maxRows: 20 },
    );

    const unitless = normalized.rows.find(
      (r) => r.host === "iosxe-unitless-01",
    );
    expect(unitless?.utilizationUnitBasis).toBe("unreported");
    expect(unitless?.cpuUtilizationPct).toBeUndefined();
    expect(unitless?.status).toBe("unknown");
    expect(unitless?.limitations.join(" ")).toMatch(
      /omitted an explicit unit/i,
    );

    const explicitPct = normalized.rows.find((r) => r.host === "iosxe-pct-01");
    expect(explicitPct?.utilizationUnitBasis).toBe("percent");
    expect(explicitPct?.cpuUtilizationPct).toBeCloseTo(0.8);

    // High unitless value (e.g. cpu_pct=99) with cisco_os_up=1 must also be "unknown", never "ok"
    const unitlessHigh = normalizeCiscoOsDeviceRows(
      [
        {
          _time: 1764246900,
          host: "nxos-unitless-99",
          "device.name": "nxos-unitless-99",
          "cisco.os.type": "nxos",
          cisco_os_up: 1,
          cpu_pct: 99,
        },
      ],
      { maxRows: 20 },
    );
    expect(unitlessHigh.rows[0].utilizationUnitBasis).toBe("unreported");
    expect(unitlessHigh.rows[0].cpuUtilizationPct).toBeUndefined();
    expect(unitlessHigh.rows[0].status).toBe("unknown");
  });

  it("normalizes fixture interface rows, tracks missing directions as not_covered, and clamps counter resets", () => {
    const records = readNdjson(CISCO_OS_FIXTURE).filter(
      (rec) => typeof rec["network.interface.name"] === "string",
    );
    records.push(
      {
        _time: 1764246900,
        host: "nxos-leaf-01",
        "device.name": "nxos-leaf-01",
        "network.interface.name": "Ethernet1/3",
        metric_name: "system.network.interface.status",
        value: 1,
      },
      {
        _time: 1764246900,
        host: "nxos-leaf-01",
        "device.name": "nxos-leaf-01",
        "network.interface.name": "Ethernet1/3",
        direction: "receive",
        metric_name: "system.network.io",
        value: -120,
      },
      {
        _time: 1764246900,
        host: "nxos-leaf-01",
        "device.name": "nxos-leaf-01",
        "network.interface.name": "Ethernet1/3",
        direction: "transmit",
        metric_name: "system.network.io",
        value: 500,
      },
    );

    const normalized = normalizeCiscoOsInterfaceRows(records, { maxRows: 20 });
    expect(normalized.rows).toHaveLength(3);

    const eth1 = normalized.rows.find((r) => r.interface === "Ethernet1/1");
    expect(eth1?.status).toBe("ok");
    expect(eth1?.operState).toBe("up");
    expect(eth1?.rxBytesRate).toBe(1250000);
    expect(eth1?.txBytesRate).toBe(980000);
    expect(eth1?.missingDirections).toHaveLength(0);

    const eth2 = normalized.rows.find((r) => r.interface === "Ethernet1/2");
    expect(eth2?.status).toBe("attention");
    expect(eth2?.txBytesRate).toBeUndefined();
    expect(eth2?.missingDirections).toContain("transmit");
    expect(eth2?.rxDropsRate).toBe(14);

    const eth3 = normalized.rows.find((r) => r.interface === "Ethernet1/3");
    expect(eth3?.status).toBe("not_covered");
    expect(eth3?.counterResetDetected).toBe(true);
    expect(eth3?.rxBytesRate).toBeUndefined();
    expect(eth3?.txBytesRate).toBe(500);
  });

  it("withholds single-sample cumulative counters as unknown and computes delta rates only across >=2 timestamped samples", () => {
    const singleSample = normalizeCiscoOsInterfaceRows(
      [
        {
          _time: 1764246900,
          host: "nxos-leaf-01",
          "device.name": "nxos-leaf-01",
          "network.interface.name": "Ethernet1/4",
          if_status: "up",
          in_octets: 987654321,
          out_octets: 123456789,
          in_errors: 42,
          in_discards: 7,
        },
      ],
      { maxRows: 20 },
    );
    expect(singleSample.rows[0].status).toBe("unknown");
    expect(singleSample.rows[0].rxBytesRate).toBeUndefined();
    expect(singleSample.rows[0].txBytesRate).toBeUndefined();
    expect(singleSample.rows[0].inErrorsRate).toBeUndefined();
    expect(singleSample.rows[0].rxDropsRate).toBeUndefined();
    expect(singleSample.rows[0].limitations.join(" ")).toMatch(
      /Cumulative interface counter/i,
    );

    // Two samples where flat historical in_errors=42 / in_discards=7 stays flat -> 0 delta rate, status ok
    const flatErrors = normalizeCiscoOsInterfaceRows(
      [
        {
          _time: 1764246840,
          host: "nxos-leaf-01",
          "device.name": "nxos-leaf-01",
          "network.interface.name": "Ethernet1/5",
          if_status: "up",
          in_octets: 100000,
          out_octets: 200000,
          in_errors: 42,
          in_discards: 7,
        },
        {
          _time: 1764246900,
          host: "nxos-leaf-01",
          "device.name": "nxos-leaf-01",
          "network.interface.name": "Ethernet1/5",
          if_status: "up",
          in_octets: 160000,
          out_octets: 230000,
          in_errors: 42,
          in_discards: 7,
        },
      ],
      { maxRows: 20 },
    );
    expect(flatErrors.rows[0].rxBytesRate).toBe(1000);
    expect(flatErrors.rows[0].txBytesRate).toBe(500);
    expect(flatErrors.rows[0].inErrorsRate).toBe(0);
    expect(flatErrors.rows[0].rxDropsRate).toBe(0);
    expect(flatErrors.rows[0].status).toBe("ok");

    // Increasing errors across window -> positive rate -> attention
    const risingErrors = normalizeCiscoOsInterfaceRows(
      [
        {
          _time: 1764246840,
          host: "nxos-leaf-01",
          "device.name": "nxos-leaf-01",
          "network.interface.name": "Ethernet1/6",
          if_status: "up",
          in_octets: 100000,
          out_octets: 200000,
          in_errors: 42,
        },
        {
          _time: 1764246900,
          host: "nxos-leaf-01",
          "device.name": "nxos-leaf-01",
          "network.interface.name": "Ethernet1/6",
          if_status: "up",
          in_octets: 160000,
          out_octets: 230000,
          in_errors: 48,
        },
      ],
      { maxRows: 20 },
    );
    expect(risingErrors.rows[0].inErrorsRate).toBeCloseTo(0.1);
    expect(risingErrors.rows[0].status).toBe("attention");
  });
});
