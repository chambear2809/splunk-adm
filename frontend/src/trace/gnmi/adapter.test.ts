import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { TraceHop } from "../../data/pathTrace";
import {
  GNMI_DEFAULT_MAX_SAMPLE_AGE,
  GNMI_PRODUCTION_SECURITY_POLICY,
  attachGnmiContext,
  attachGnmiExtendedContext,
  buildGnmiEventSearch,
  buildGnmiMstatsSearch,
  buildGnmiMstatsSearchJob,
  normalizeGnmiRows,
  validateGnmiCollectorSecurityConfig,
} from "./index";

function loadNdjson(relativePath: string): unknown[] {
  const full = resolve(import.meta.dirname, "../../../..", relativePath);
  return readFileSync(full, "utf8")
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as unknown);
}

const netflowHop = (device: string, ifIndex: string): TraceHop => ({
  kind: "switch",
  device,
  label: `Switch ${device}`,
  evidence: "observed",
  sources: ["Stream NetFlow"],
  seen: [`ifIndex ${ifIndex}`],
});

describe("graduated multi-vendor OpenConfig gNMI adapter", () => {
  it("normalizes pilot interface counters while preserving qualified_pilot status", () => {
    const rows = loadNdjson("fixtures/otel-gnmi/gnmi_pilot_interfaces.ndjson");
    const result = normalizeGnmiRows(rows, {
      scope: "validation-k3s-splunk",
      earliest: 0,
      latest: 120,
    });

    expect(result.maturity).toBe("alpha");
    expect(result.interfaces).toHaveLength(1);
    expect(result.interfaces[0]).toMatchObject({
      interface: "Po100",
      ifIndex: "369098851",
      authority: "192.0.2.13",
      transport: "dial_in",
      qualification: "qualified_pilot",
      operStatus: { value: "UP", sampledAt: 100 },
      counters: {
        "in-discards": { value: 2, sampledAt: 100 },
        "out-discards": { value: 5, sampledAt: 105 },
        "carrier-transitions": { value: 3, sampledAt: 105 },
      },
    });
  });

  it("extracts multi-vendor gnmireverse interface, DOM, BGP, and QoS samples as unqualified", () => {
    const rows = loadNdjson(
      "fixtures/otel-gnmi/gnmireverse_multivendor_unverified.ndjson",
    );
    const result = normalizeGnmiRows(rows, {
      scope: "prod-fabric",
      earliest: 0,
      latest: 120,
    });

    expect(result.rejectedCount).toBe(0);
    expect(result.ambiguousKeys).toEqual([]);
    expect(result.tlsRequiredNote).toBe(GNMI_PRODUCTION_SECURITY_POLICY);

    // Arista + SONiC + Cisco interfaces
    expect(result.interfaces).toHaveLength(3);
    const aristaIface = result.interfaces.find(
      (i) => i.authority === "192.0.2.21",
    );
    expect(aristaIface).toMatchObject({
      interface: "Ethernet1/1",
      ifIndex: "1001",
      vendor: "arista",
      transport: "gnmireverse",
      qualification: "unqualified",
      operStatus: { value: "UP", sampledAt: 100 },
      counters: {
        "in-discards": { value: 4, sampledAt: 102 },
        "out-discards": { value: 1, sampledAt: 102 },
        "carrier-transitions": { value: 2, sampledAt: 102 },
      },
    });
    expect(
      result.interfaces.find((i) => i.authority === "192.0.2.24")?.vendor,
    ).toBe("sonic");
    expect(
      result.interfaces.find((i) => i.authority === "192.0.2.25")?.vendor,
    ).toBe("cisco");

    // Arista Transceiver DOM (negative dBm values preserved)
    expect(result.transceiverDom).toEqual([
      expect.objectContaining({
        authority: "192.0.2.21",
        component: "Ethernet1/1",
        interface: "Ethernet1/1",
        channel: 0,
        inputPowerDbm: -3.8,
        outputPowerDbm: -1.4,
        laserBiasMa: 31.5,
        vendor: "arista",
        transport: "gnmireverse",
        qualification: "unqualified",
      }),
      expect.objectContaining({
        authority: "192.0.2.21",
        component: "Ethernet1/1",
        temperatureC: 41.2,
        qualification: "unqualified",
      }),
    ]);

    // Juniper BGP Neighbor
    expect(result.bgpNeighbors).toEqual([
      expect.objectContaining({
        authority: "192.0.2.22",
        networkInstance: "default",
        peerAddress: "198.51.100.2",
        sessionState: "ESTABLISHED",
        peerAs: 65102,
        receivedPrefixes: 1420,
        vendor: "juniper",
        transport: "gnmireverse",
        qualification: "unqualified",
      }),
    ]);

    // Nokia QoS Queue
    expect(result.qosQueues).toEqual([
      expect.objectContaining({
        authority: "192.0.2.23",
        interface: "ethernet-1/1",
        queueName: "af1",
        ifIndex: "2001",
        droppedPkts: 19,
        transmitPkts: 84200,
        vendor: "nokia",
        transport: "gnmireverse",
        qualification: "unqualified",
      }),
    ]);
  });

  it("supports | mstats alias-pivoted OpenConfig rows", () => {
    const mstatsRows = [
      {
        "atlas.scope": "prod-fabric",
        "gnmi.target": "192.0.2.21",
        "atlas.interface": "Ethernet1/1",
        "atlas.ifindex": "1001",
        vendor: "arista",
        "gnmi.mode": "gnmireverse",
        in_discards: 12,
        out_discards: 3,
        carrier_transitions: 1,
        _time: 110,
      },
      {
        "atlas.scope": "prod-fabric",
        "gnmi.target": "192.0.2.22",
        network_instance: "default",
        neighbor_address: "198.51.100.2",
        vendor: "juniper",
        bgp_session_state: 1,
        state: "ESTABLISHED",
        bgp_peer_as: 65102,
        bgp_prefixes_received: 512,
        _time: 112,
      },
      {
        "atlas.scope": "prod-fabric",
        "gnmi.target": "192.0.2.21",
        component: "Ethernet1/1",
        "atlas.interface": "Ethernet1/1",
        channel: "0",
        dom_rx_power: -5.2,
        dom_tx_power: -1.1,
        dom_laser_bias: 28.4,
        dom_temp: 39.0,
        dom_voltage: 3.31,
        _time: 113,
      },
      {
        "atlas.scope": "prod-fabric",
        "gnmi.target": "192.0.2.23",
        "atlas.interface": "ethernet-1/1",
        queue_name: "be0",
        oc_qos_queue_drops: 44,
        qos_transmit_pkts: 9000,
        _time: 114,
      },
    ];

    const result = normalizeGnmiRows(mstatsRows, {
      scope: "prod-fabric",
      earliest: 80,
      latest: 120,
    });

    expect(result.interfaces[0].counters["out-discards"].value).toBe(3);
    expect(result.bgpNeighbors[0].receivedPrefixes).toBe(512);
    expect(result.transceiverDom[0]).toMatchObject({
      inputPowerDbm: -5.2,
      supplyVoltageV: 3.31,
    });
    expect(result.qosQueues[0]).toMatchObject({
      queueName: "be0",
      droppedPkts: 44,
      transmitPkts: 9000,
    });
  });

  it("never creates or orders Path Trace hops and preserves fail-closed ambiguity & staleness", () => {
    const rows = loadNdjson(
      "fixtures/otel-gnmi/gnmireverse_multivendor_unverified.ndjson",
    );
    const hops: TraceHop[] = [
      netflowHop("192.0.2.21", "1001"),
      {
        kind: "switch",
        device: "192.0.2.23",
        label: "Inferred Nokia switch",
        evidence: "inferred",
        sources: [],
        seen: ["ifIndex 2001"],
      },
    ];

    const attached = attachGnmiExtendedContext(hops, rows, {
      scope: "prod-fabric",
      earliest: 80,
      latest: 120,
    });

    expect(attached).toHaveLength(2);
    expect(attached[0].interfaceContext?.[0]).toMatchObject({
      interface: "Ethernet1/1",
      ifIndex: "1001",
      authority: "192.0.2.21",
    });
    expect(attached[0].gnmiTelemetry).toMatchObject({
      qualification: "unqualified",
      maturity: "alpha",
      vendors: ["arista"],
      transports: ["gnmireverse"],
    });
    expect(attached[0].gnmiTelemetry?.transceiverDom).toHaveLength(2);
    // Inferred hop must remain untouched
    expect(attached[1].interfaceContext).toBeUndefined();
    expect(attached[1].gnmiTelemetry).toBeUndefined();
    // Never invents hops from unmatched rows (192.0.2.22, 192.0.2.24, 192.0.2.25)
    expect(
      attachGnmiContext([], rows, {
        scope: "prod-fabric",
        earliest: 80,
        latest: 120,
      }),
    ).toEqual([]);
  });

  it("ages each | mstats metric by its own latest_time, not the freshest", () => {
    const spl = buildGnmiMstatsSearch({
      index: "netmetrics",
      scope: "prod-fabric",
      family: "interface_counters",
      earliest: 1000,
      latest: 1300,
      transport: "gnmireverse",
    });
    expect(spl).toContain(
      'latest_time("openconfig.interfaces.interface.state.oper-status_state") AS oper_status_state_time',
    );
    expect(spl).toContain(
      "| eval _time=max(in_discards_time,out_discards_time,carrier_transitions_time,oper_status_state_time)",
    );
    expect(spl).not.toContain("| fields -");

    const row = {
      "atlas.scope": "prod-fabric",
      "gnmi.target": "192.0.2.21",
      "atlas.interface": "Ethernet1/1",
      "atlas.ifindex": "1001",
      vendor: "arista",
      "gnmi.mode": "gnmireverse",
      in_discards: 12,
      in_discards_time: 110,
      oper_status_state: "UP",
      oper_status_state_time: 60,
      _time: 110,
    };
    const result = normalizeGnmiRows([row], {
      scope: "prod-fabric",
      earliest: 0,
      latest: 120,
      maxSampleAge: GNMI_DEFAULT_MAX_SAMPLE_AGE,
    });
    expect(result.interfaces).toHaveLength(1);
    expect(result.interfaces[0].counters["in-discards"]).toEqual({
      value: 12,
      sampledAt: 110,
    });
    expect(result.interfaces[0].operStatus).toBeUndefined();
    expect(result.staleCount).toBe(1);

    const fresh = normalizeGnmiRows([{ ...row, oper_status_state_time: 105 }], {
      scope: "prod-fabric",
      earliest: 0,
      latest: 120,
      maxSampleAge: GNMI_DEFAULT_MAX_SAMPLE_AGE,
    });
    expect(fresh.interfaces[0].operStatus).toEqual({
      value: "UP",
      sampledAt: 105,
    });
    expect(fresh.staleCount).toBe(0);
  });

  it("enforces privacy stripping, scope isolation, maxSampleAge staleness, and ambiguity fail-closed", () => {
    const negRows = loadNdjson(
      "fixtures/otel-gnmi/gnmi_privacy_leak_negative.ndjson",
    );
    const result = normalizeGnmiRows(negRows, {
      scope: "prod-fabric",
      earliest: 0,
      latest: 120,
      maxSampleAge: GNMI_DEFAULT_MAX_SAMPLE_AGE,
    });

    // Only Ethernet1/2 survives (forbidden fields stripped before processing)
    expect(result.interfaces).toHaveLength(1);
    expect(result.interfaces[0].interface).toBe("Ethernet1/2");
    expect(JSON.stringify(result)).not.toContain("hunter2");
    expect(JSON.stringify(result)).not.toContain("alice");
    expect(JSON.stringify(result)).not.toContain("secret raw syslog");
    expect(JSON.stringify(result)).not.toContain("private");

    // Wrong scope rejected, _time=60 (< 120 - 30) expired, conflicting ifIndex 3002 withheld
    expect(result.rejectedCount).toBe(1);
    expect(result.staleCount).toBe(1);
    expect(result.ambiguousKeys).toContain("192.0.2.24|3002");

    // Conflicting BGP peer-as also fails closed
    const bgpConflict = normalizeGnmiRows(
      [
        {
          sourcetype: "otel:gnmireverse",
          "atlas.scope": "prod-fabric",
          "gnmi.target": "192.0.2.22",
          network_instance: "default",
          neighbor_address: "198.51.100.2",
          metric_name:
            "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.peer-as",
          value: 65102,
          _time: 100,
        },
        {
          sourcetype: "otel:gnmireverse",
          "atlas.scope": "prod-fabric",
          "gnmi.target": "192.0.2.22",
          network_instance: "default",
          neighbor_address: "198.51.100.2",
          metric_name:
            "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.peer-as",
          value: 65199,
          _time: 105,
        },
      ],
      { scope: "prod-fabric", earliest: 80, latest: 120 },
    );
    expect(bgpConflict.bgpNeighbors).toEqual([]);
    expect(bgpConflict.ambiguousKeys).toContain(
      "192.0.2.22|default|198.51.100.2",
    );
  });

  it("builds safe bounded | mstats and event SPL queries and enforces production TLS", () => {
    const mstatsJob = buildGnmiMstatsSearchJob({
      index: "netmetrics",
      scope: "prod-fabric",
      family: "transceiver_dom",
      earliest: 1000.4,
      latest: 1300.2,
      maxRows: 100,
      transport: "gnmireverse",
    });
    expect(mstatsJob.earliest).toBe(1000);
    expect(mstatsJob.latest).toBe(1301);
    const mstatsSpl = mstatsJob.search;
    expect(
      buildGnmiMstatsSearch({
        index: "netmetrics",
        scope: "prod-fabric",
        family: "transceiver_dom",
        earliest: 1000.4,
        latest: 1300.2,
        maxRows: 100,
        transport: "gnmireverse",
      }),
    ).toBe(mstatsSpl);
    expect(mstatsSpl).toContain("| mstats ");
    expect(mstatsSpl).toContain(
      "openconfig.components.component.transceiver.physical-channels.channel.state.input-power.instant",
    );
    expect(mstatsSpl).toContain('sourcetype="otel:gnmireverse"');
    expect(mstatsSpl).toContain("| head 101");
    expect(mstatsSpl).not.toMatch(/\bearliest=/);
    expect(mstatsSpl).not.toMatch(/\blatest=/);
    expect(mstatsSpl).not.toContain("AND AND");
    expect(mstatsSpl).not.toMatch(/\bAND\s+AND\b|WHERE\s+AND|AND\s+BY/);
    expect(mstatsSpl).toContain('fillnull_value="-"');
    expect(mstatsSpl).toContain("latest_time(");
    expect(mstatsSpl).toContain("| eval _time=max(");
    expect(mstatsSpl).toContain("| sort 0 - _time | head 101");
    expect(mstatsSpl).toContain('"server.address"');
    expect(mstatsSpl).not.toContain("*");

    const authoritySpl = buildGnmiMstatsSearch({
      index: "netmetrics",
      scope: "prod-fabric",
      family: "interface_counters",
      earliest: 1000,
      latest: 1300,
      maxRows: 25,
      transport: "dial_in",
      authority: "192.0.2.13:50051",
    });
    expect(authoritySpl).toContain('"gnmi.target"="192.0.2.13"');
    expect(authoritySpl).toContain('"server.address"="192.0.2.13"');
    expect(authoritySpl).toContain('"gnmi.target"="192.0.2.13:50051"');
    expect(authoritySpl).toContain('"server.address"="192.0.2.13:50051"');
    expect(authoritySpl).not.toMatch(/\bAND\s+AND\b|WHERE\s+AND|AND\s+BY/);

    const eventAuthSpl = buildGnmiEventSearch({
      index: "otel_traces",
      scope: "prod-fabric",
      family: "interface_counters",
      earliest: 1000,
      latest: 1300,
      maxRows: 50,
      transport: "dial_in",
      authority: "192.0.2.13:50051",
    });
    expect(eventAuthSpl).toContain('"server.address"="192.0.2.13:50051"');
    expect(eventAuthSpl).toContain('"gnmi.target"="192.0.2.13"');

    const bgpSpl = buildGnmiMstatsSearch({
      index: "netmetrics",
      scope: "prod-fabric",
      family: "bgp_neighbor",
      earliest: 1000,
      latest: 1300,
      maxRows: 25,
      transport: "gnmireverse",
    });
    expect(bgpSpl).toContain(
      "openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.received",
    );
    expect(mstatsSpl).not.toContain("_raw");
    expect(mstatsSpl).not.toContain("credentials");
    expect(mstatsSpl).not.toContain("community");
    expect(mstatsSpl).not.toContain("src_user");

    // Verify fillnull "-" sentinel does not break DOM temperature/voltage rows without channel
    const sentinelNormalized = normalizeGnmiRows(
      [
        {
          sourcetype: "otel:gnmireverse",
          "atlas.scope": "prod-fabric",
          "gnmi.target": "192.0.2.21:6030",
          component: "Ethernet1/1",
          "atlas.interface": "Ethernet1/1",
          channel: "-",
          vendor: "arista",
          dom_temp: 42.5,
          dom_voltage: 3.31,
          _time: 1090,
        },
      ],
      { scope: "prod-fabric", earliest: 900, latest: 1100 },
    );
    expect(sentinelNormalized.rejectedCount).toBe(0);
    expect(sentinelNormalized.transceiverDom).toHaveLength(1);
    expect(sentinelNormalized.transceiverDom[0]?.temperatureC).toBe(42.5);
    expect(sentinelNormalized.transceiverDom[0]?.supplyVoltageV).toBe(3.31);

    const eventSpl = buildGnmiEventSearch({
      index: "otel_traces",
      scope: "prod-fabric",
      family: "bgp_neighbor",
      earliest: 1000,
      latest: 1300,
      maxRows: 50,
    });
    expect(eventSpl).toContain("| head 51");
    expect(eventSpl).toContain("| table ");
    expect(eventSpl).not.toContain("_raw");

    expect(() =>
      buildGnmiMstatsSearch({
        index: "unconfigured_optional",
        scope: "prod-fabric",
        family: "interface_counters",
        earliest: 1000,
        latest: 1300,
      }),
    ).toThrow(/unconfigured/i);

    expect(
      validateGnmiCollectorSecurityConfig({
        environment: "production",
        tlsEnabled: false,
      }).valid,
    ).toBe(false);

    expect(
      validateGnmiCollectorSecurityConfig({
        environment: "production",
        tlsEnabled: true,
        insecureSkipVerify: true,
        caFile: "/etc/otel/ca.crt",
        certFile: "/etc/otel/client.crt",
        keyFile: "/etc/otel/client.key",
      }).valid,
    ).toBe(false);

    expect(
      validateGnmiCollectorSecurityConfig({
        environment: "production",
        tlsEnabled: true,
        insecure: false,
        insecureSkipVerify: false,
        caFile: "/etc/otel/ca.crt",
        certFile: "/etc/otel/client.crt",
        keyFile: "/etc/otel/client.key",
      }),
    ).toEqual({ valid: true, errors: [] });
  });
});
