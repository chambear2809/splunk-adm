import { describe, expect, it } from "vitest";
import type { TraceHop } from "../../data/pathTrace";
import {
  demoGraph,
  demoPathTraceRows,
  demoVsphereTopology,
} from "../../data/demoClient";
import { assembleTrace } from "../usePathTrace";
import {
  auditAsymmetricRouting,
  auditPathMtu,
  buildDmeMtuSearch,
  buildGnmiMtuSearch,
  buildIcmpPtbSearch,
  buildObserverDirectionSearch,
  buildSc4snmpMtuSearch,
  buildTcpStallSearch,
  buildVmwareVdsMtuSearch,
} from "./index";
import { extractMtuReadings } from "./pathMtuAudit";
import { buildGnmiMtuSearchJob, buildSc4snmpMtuSearchJob } from "./search";

const baseHops: TraceHop[] = [
  {
    kind: "endpoint",
    device: "vm-client-01",
    label: "vm-client-01",
    evidence: "observed",
    sources: [],
    seen: [],
  },
  {
    kind: "virtual_switch",
    device: "dvs-prod",
    label: "dvs-prod",
    detail: "VDS dvs-prod on esx-01",
    evidence: "inferred",
    sources: [],
    seen: ["vmnic2"],
  },
  {
    kind: "switch",
    device: "pod-1/node-101",
    label: "leaf-101",
    in: "Ethernet1/1",
    out: "Ethernet1/49",
    evidence: "observed",
    sources: ["Stream NetFlow"],
    seen: ["Ethernet1/1", "Ethernet1/49"],
  },
  {
    kind: "switch",
    label: "One of 2 spines",
    evidence: "inferred",
    sources: [],
    seen: [],
    alternatives: [
      { device: "spine-201", label: "Spine 201" },
      { device: "spine-202", label: "Spine 202" },
    ],
  },
  {
    kind: "firewall",
    device: "192.0.2.1",
    label: "ftd-edge",
    in: "inside",
    out: "outside",
    evidence: "observed",
    sources: ["FTD eStreamer"],
    seen: ["inside", "outside"],
  },
  {
    kind: "endpoint",
    device: "203.0.113.10",
    label: "api.example.test",
    evidence: "observed",
    sources: [],
    seen: [],
  },
];

describe("pathMtuAudit", () => {
  it("1. flags Hop MTU Mismatch when leaf MTU is 1500 vs overlay 9000 + ICMP PTB", () => {
    const rows = [
      {
        sourcetype: "vmware:inv:hostsystem",
        scope: "dc1:prod",
        _time: 95,
        hypervisor_name: "esx-01",
        ip: "192.0.2.101",
        changeSet: {
          config: {
            network: {
              proxySwitch: {
                HostProxySwitch: [{ dvsName: "dvs-prod", mtu: 9000 }],
              },
            },
          },
        },
      },
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 98,
        host: "leaf-101",
        component: "l1PhysIf",
        dn: "sys/intf/phys-[eth1/1]",
        interface: "Ethernet1/1",
        mtu: 1500,
      },
      {
        sourcetype: "stream:icmp",
        src_ip: "192.0.2.254",
        dest_ip: "10.10.20.11",
        type: 3,
        code: 4,
        _time: 100,
      },
      {
        sourcetype: "stream:tcp",
        src_ip: "10.10.20.11",
        dest_ip: "203.0.113.10",
        duplicate_packets_out: 4,
        missing_packets_in: 2,
        tcp_status: 1,
        _time: 105,
      },
    ];

    const result = auditPathMtu(baseHops, rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
      earliest: 0,
      latest: 200,
    });

    expect(result.status).toBe("mismatch");
    expect(result.hops).toHaveLength(baseHops.length);
    expect(result.minConfiguredMtu).toBe(1500);
    expect(result.maxConfiguredMtu).toBe(9000);
    expect(result.icmpPtbCount).toBe(1);
    expect(result.tcpStallCount).toBe(1);

    const vdsHop = result.hops[1];
    expect(vdsHop.mtuAudit?.status).toBe("ok");
    expect(vdsHop.mtuAudit?.badge).toBeUndefined();
    expect(vdsHop.mtuAudit?.configuredMtu).toBe(9000);

    const leafHop = result.hops[2];
    expect(leafHop.mtuAudit?.status).toBe("mismatch");
    expect(leafHop.mtuAudit?.badge).toBe("Hop MTU Mismatch");
    expect(leafHop.mtuAudit?.configuredMtu).toBe(1500);
    expect(leafHop.mtuAudit?.expectedPathMtu).toBe(9000);
    expect(leafHop.mtuAudit?.icmpPtbObserved).toBe(true);
    expect(leafHop.mtuAudit?.tcpStallObserved).toBe(true);
    expect(leafHop.mtuAudit?.reason).toContain("1500 B");
    expect(leafHop.mtuAudit?.reason).toContain("9000 B");
    expect(leafHop.mtuAudit?.reason).toContain("ICMP Type 3 Code 4");
  });

  it("2. produces partial status and no Hop MTU Mismatch badge when only some hops have matching MTUs", () => {
    const rows = [
      {
        sourcetype: "vmware:inv:hostsystem",
        scope: "dc1:prod",
        _time: 100,
        hypervisor_name: "esx-01",
        changeSet: {
          config: {
            network: {
              proxySwitch: {
                HostProxySwitch: [{ dvsName: "dvs-prod", mtu: 9000 }],
              },
            },
          },
        },
      },
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 100,
        host: "leaf-101",
        component: "l1PhysIf",
        interface: "Ethernet1/1",
        mtu: 9000,
      },
      {
        sourcetype: "sc4snmp:event",
        scope: "dc1:prod",
        _time: 100,
        host: "192.0.2.201:161",
        ifIndex: "1",
        "IF-MIB.ifMtu": { value: 9000, oid: "1.3.6.1.2.1.2.2.1.4.1" },
      },
    ];

    const result = auditPathMtu(baseHops, rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
      earliest: 50,
      latest: 150,
    });

    expect(result.status).toBe("partial");
    expect(result.summary).toContain("2 of 6 hops covered");
    expect(result.mismatchedHopCount).toBe(0);
    for (const hop of result.hops) {
      expect(hop.mtuAudit?.badge).toBeUndefined();
      expect(hop.mtuAudit?.status).not.toBe("mismatch");
    }
  });

  it("3. marks missing MTU telemetry as not_covered and never invents hops", () => {
    const result = auditPathMtu(baseHops, [], {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
    });

    expect(result.status).toBe("not_covered");
    expect(result.hops).toHaveLength(baseHops.length);
    for (const hop of result.hops) {
      expect(hop.mtuAudit?.coverage).toBe("not_covered");
      expect(hop.mtuAudit?.status).toBe("not_covered");
      expect(hop.mtuAudit?.badge).toBeUndefined();
    }
  });

  it("correlates SC4SNMP IF-MIB.ifMtu, OTel gNMI MTU, and ICMPv6 Packet Too Big", () => {
    const gnmiHop: TraceHop = {
      kind: "switch",
      device: "192.0.2.13",
      label: "leaf-103",
      in: "ifIndex 369098851",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["ifIndex 369098851"],
    };
    const snmpHop: TraceHop = {
      kind: "switch",
      device: "192.0.2.14",
      label: "leaf-104",
      in: "ifIndex 101",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["ifIndex 101"],
    };

    const rows = [
      {
        sourcetype: "otel:gnmi",
        "atlas.scope": "dc1:prod",
        "server.address": "192.0.2.13:50051",
        "atlas.interface": "Ethernet1/1",
        "atlas.ifindex": "369098851",
        metric_name: "openconfig.interfaces.interface.state.mtu",
        value: 9216,
        _time: 100,
      },
      {
        sourcetype: "sc4snmp_metrics",
        scope: "dc1:prod",
        host: "192.0.2.14:161",
        ifIndex: "101",
        ifName: "Ethernet1/1",
        metric_name: "sc4snmp.IF-MIB.ifMtu",
        value: 1500,
        _time: 100,
      },
      {
        sourcetype: "stream:icmp",
        src_ip: "2001:db8::1",
        dest_ip: "2001:db8::10",
        type: 2,
        code: 0,
        _time: 105,
      },
    ];

    const result = auditPathMtu([gnmiHop, snmpHop], rows, {
      src: "2001:db8::10",
      dst: "2001:db8::20",
      scope: "dc1:prod",
      earliest: 50,
      latest: 150,
    });

    expect(result.status).toBe("mismatch");
    expect(result.hops[0].mtuAudit?.configuredMtu).toBe(9216);
    expect(result.hops[1].mtuAudit?.badge).toBe("Hop MTU Mismatch");
    expect(result.hops[1].mtuAudit?.configuredMtu).toBe(1500);
    expect(result.hops[1].mtuAudit?.icmpPtbObserved).toBe(true);
    expect(result.hops[1].mtuAudit?.reason).toContain("ICMPv6 Type 2");
  });

  it("does not flag path MTU mismatch without ICMP PTB or TCP stall corroboration", () => {
    const gnmiHop: TraceHop = {
      kind: "switch",
      device: "192.0.2.13",
      label: "leaf-103",
      in: "ifIndex 369098851",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["ifIndex 369098851"],
    };
    const snmpHop: TraceHop = {
      kind: "switch",
      device: "192.0.2.14",
      label: "leaf-104",
      in: "ifIndex 101",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["ifIndex 101"],
    };

    const result = auditPathMtu(
      [gnmiHop, snmpHop],
      [
        {
          sourcetype: "otel:gnmi",
          "atlas.scope": "dc1:prod",
          "server.address": "192.0.2.13:50051",
          "atlas.interface": "Ethernet1/1",
          "atlas.ifindex": "369098851",
          metric_name: "openconfig.interfaces.interface.state.mtu",
          value: 9216,
          _time: 100,
        },
        {
          sourcetype: "sc4snmp_metrics",
          scope: "dc1:prod",
          host: "192.0.2.14:161",
          ifIndex: "101",
          ifName: "Ethernet1/1",
          metric_name: "sc4snmp.IF-MIB.ifMtu",
          value: 1500,
          _time: 100,
        },
      ],
      {
        src: "2001:db8::10",
        dst: "2001:db8::20",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );

    expect(result.status).toBe("ok");
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.hops[1].mtuAudit?.badge).toBeUndefined();
    expect(result.hops[1].mtuAudit?.status).toBe("ok");
    expect(result.summary).toMatch(/heterogeneous configured MTU/);
  });

  it("does not treat Cisco 9216 vs IEEE 9000 jumbo conventions as an intra-hop mismatch", () => {
    const hop: TraceHop = {
      kind: "switch",
      device: "192.0.2.13",
      label: "leaf-103",
      in: "ifIndex 369098851",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["ifIndex 369098851", "Ethernet1/1"],
    };

    const result = auditPathMtu(
      [hop],
      [
        {
          sourcetype: "otel:gnmi",
          "atlas.scope": "dc1:prod",
          "server.address": "192.0.2.13:50051",
          "atlas.interface": "Ethernet1/1",
          "atlas.ifindex": "369098851",
          metric_name: "openconfig.interfaces.interface.state.mtu",
          value: 9216,
          _time: 100,
        },
        {
          sourcetype: "sc4snmp_metrics",
          scope: "dc1:prod",
          host: "192.0.2.13:161",
          ifIndex: "369098851",
          ifName: "Ethernet1/1",
          metric_name: "sc4snmp.IF-MIB.ifMtu",
          value: 9000,
          _time: 100,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );

    expect(result.status).toBe("ok");
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.hops[0].mtuAudit?.badge).toBeUndefined();
    expect(result.hops[0].mtuAudit?.status).toBe("ok");
  });

  it("H3: matches two 10.x IPv4 devices by exact IP without split('.')[0] collisions", () => {
    const hopA: TraceHop = {
      kind: "switch",
      device: "10.1.1.1",
      label: "10.1.1.1",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };
    const hopB: TraceHop = {
      kind: "switch",
      device: "10.9.9.9",
      label: "10.9.9.9",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };

    const result = auditPathMtu(
      [hopA, hopB],
      [
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "10.1.1.1",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 9216,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "10.9.9.9",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 1500,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );

    expect(result.hops[0].mtuAudit?.readings).toHaveLength(1);
    expect(result.hops[0].mtuAudit?.configuredMtu).toBe(9216);
    expect(result.hops[1].mtuAudit?.readings).toHaveLength(1);
    expect(result.hops[1].mtuAudit?.configuredMtu).toBe(1500);
    expect(result.status).toBe("ok");
    expect(result.mismatchedHopCount).toBe(0);
  });

  it("M2: requires exact interface match before intra-hop comparison and drops rows missing timestamp or scope", () => {
    const hopNoIface: TraceHop = {
      kind: "switch",
      device: "leaf-105",
      label: "leaf-105",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: [],
    };
    const hopWithTwoIfaces: TraceHop = {
      kind: "switch",
      device: "leaf-106",
      label: "leaf-106",
      in: "mgmt0",
      out: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["mgmt0", "Ethernet1/1"],
    };

    const result = auditPathMtu(
      [hopNoIface, hopWithTwoIfaces],
      [
        // Should not match hopNoIface (no interface info) or trigger intra-hop mismatch on hopWithTwoIfaces
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "leaf-105",
          component: "l1PhysIf",
          interface: "mgmt0",
          mtu: 1500,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "leaf-105",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 9216,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "leaf-106",
          component: "l1PhysIf",
          interface: "mgmt0",
          mtu: 1500,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "leaf-106",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 9216,
        },
        // Missing timestamp -> must be dropped
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          host: "leaf-106",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 1500,
        },
        // Missing scope when scope is given -> must be dropped
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          _time: 100,
          host: "leaf-106",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 1500,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );

    expect(result.hops[0].mtuAudit?.coverage).toBe("not_covered");
    expect(result.hops[1].mtuAudit?.coverage).toBe("covered");
    expect(result.hops[1].mtuAudit?.readings).toHaveLength(2);
    expect(result.hops[1].mtuAudit?.status).toBe("ok");
    expect(result.status).toBe("partial");
    expect(result.mismatchedHopCount).toBe(0);
  });

  it("M2: assembleTrace passes graph window and endpoint scope into attachPathDiagnostics", () => {
    const graph = demoGraph("aci");
    const scopedGraph = {
      ...graph,
      window: {
        start: "2026-10-07T11:50:00Z",
        end: "2026-10-07T12:00:00Z",
      },
      nodes: graph.nodes.map((n) => ({
        ...n,
        attributes: { ...n.attributes, scope: "dc1:prod" },
      })),
    };
    const inWinEpoch = Math.floor(Date.parse("2026-10-07T11:55:00Z") / 1000);
    const outWinEpoch = Math.floor(Date.parse("2026-10-07T11:00:00Z") / 1000);

    const { trace } = assembleTrace(
      { src: "10.30.40.25", dst: "10.20.30.40" },
      scopedGraph,
      demoVsphereTopology(),
      [
        ...demoPathTraceRows(),
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: inWinEpoch,
          host: "leaf-103",
          component: "l1PhysIf",
          interface: "Eth1/5",
          mtu: 9216,
        },
        // Out-of-window and wrong-scope rows must be excluded
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: outWinEpoch,
          host: "leaf-103",
          component: "l1PhysIf",
          interface: "Eth1/5",
          mtu: 1500,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc2:other",
          _time: inWinEpoch,
          host: "leaf-103",
          component: "l1PhysIf",
          interface: "Eth1/5",
          mtu: 1500,
        },
      ],
    );

    expect(trace.notes.some((n) => n.includes("9216 B"))).toBe(true);
    expect(trace.notes.some((n) => n.includes("1500 B"))).toBe(false);
  });

  it("Finding 9: never returns status ok when ICMP Packet Too Big toward src is observed", () => {
    const hopA: TraceHop = {
      kind: "switch",
      device: "leaf-101",
      label: "leaf-101",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };
    const hopB: TraceHop = {
      kind: "switch",
      device: "leaf-102",
      label: "leaf-102",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };
    const rows = [
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 100,
        host: "leaf-101",
        component: "l1PhysIf",
        interface: "Ethernet1/1",
        mtu: 1500,
      },
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 100,
        host: "leaf-102",
        component: "l1PhysIf",
        interface: "Ethernet1/1",
        mtu: 1500,
      },
      {
        sourcetype: "stream:icmp",
        src_ip: "192.0.2.254",
        dest_ip: "10.10.20.11",
        type: 3,
        code: 4,
        _time: 105,
      },
    ];

    const result = auditPathMtu([hopA, hopB], rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
      earliest: 50,
      latest: 150,
    });

    expect(result.status).toBe("partial");
    expect(result.icmpPtbCount).toBe(1);
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.summary).toMatch(/ICMP Packet Too Big observed/i);
  });

  it("Finding 9: requires ICMP PTB toward trace src and respects next_hop_mtu context", () => {
    const switchHigh: TraceHop = {
      kind: "switch",
      device: "leaf-101",
      label: "leaf-101",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };
    const switchLow: TraceHop = {
      kind: "switch",
      device: "leaf-102",
      label: "leaf-102",
      in: "Ethernet1/1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: ["Ethernet1/1"],
    };
    const commonRows = [
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 100,
        host: "leaf-101",
        component: "l1PhysIf",
        interface: "Ethernet1/1",
        mtu: 9000,
      },
      {
        sourcetype: "cisco:dc:nexus9k:dme",
        scope: "dc1:prod",
        _time: 100,
        host: "leaf-102",
        component: "l1PhysIf",
        interface: "Ethernet1/1",
        mtu: 1500,
      },
    ];

    // PTB addressed to dst (not src) must not be attributed to this trace
    const ptbToDst = auditPathMtu(
      [switchHigh, switchLow],
      [
        ...commonRows,
        {
          sourcetype: "stream:icmp",
          src_ip: "192.0.2.254",
          dest_ip: "203.0.113.10",
          type: 3,
          code: 4,
          _time: 105,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );
    expect(ptbToDst.icmpPtbCount).toBe(0);
    expect(ptbToDst.mismatchedHopCount).toBe(0);
    expect(ptbToDst.status).toBe("ok");

    // PTB toward src with next_hop_mtu=1280 does not badge a 1500 hop as the constriction,
    // while keeping overall status partial so the PTB signal is not masked as ok.
    const ptbDifferentMtu = auditPathMtu(
      [switchHigh, switchLow],
      [
        ...commonRows,
        {
          sourcetype: "stream:icmp",
          src_ip: "192.0.2.254",
          dest_ip: "10.10.20.11",
          type: 3,
          code: 4,
          next_hop_mtu: 1280,
          _time: 105,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );
    expect(ptbDifferentMtu.icmpPtbCount).toBe(1);
    expect(ptbDifferentMtu.mismatchedHopCount).toBe(0);
    expect(ptbDifferentMtu.hops[1].mtuAudit?.badge).toBeUndefined();
    expect(ptbDifferentMtu.status).toBe("partial");
  });

  it("Finding 9: treats only retransmission or zero-progress signals as TCP stalls, ignoring resets/refused/single dupes", () => {
    const result = auditPathMtu(
      baseHops,
      [
        {
          sourcetype: "vmware:inv:hostsystem",
          scope: "dc1:prod",
          _time: 95,
          hypervisor_name: "esx-01",
          changeSet: {
            config: {
              network: {
                proxySwitch: {
                  HostProxySwitch: [{ dvsName: "dvs-prod", mtu: 9000 }],
                },
              },
            },
          },
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 98,
          host: "leaf-101",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 1500,
        },
        // Reset, refused, canceled, single duplicate, and capture missing packets alone must not count as stalls
        {
          sourcetype: "stream:tcp",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          tcp_status: 1,
          canceled: 1,
          refused: 1,
          duplicate_packets_out: 1,
          missing_packets_in: 3,
          bytes_out: 1200,
          bytes_in: 800,
          time_taken: 50_000,
          _time: 105,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 0,
        latest: 200,
      },
    );

    expect(result.tcpStallCount).toBe(0);
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.hops[2].mtuAudit?.badge).toBeUndefined();
  });

  it("Finding 9: does not flag normal 1500 edge/firewall hops against 9216 core fabric", () => {
    const edgeFabricPath: TraceHop[] = [
      {
        kind: "endpoint",
        device: "vm-client-01",
        label: "vm-client-01",
        in: "eth0",
        evidence: "observed",
        sources: [],
        seen: ["eth0"],
      },
      {
        kind: "switch",
        device: "leaf-101",
        label: "leaf-101",
        in: "Ethernet1/1",
        evidence: "observed",
        sources: ["Stream NetFlow"],
        seen: ["Ethernet1/1"],
      },
      {
        kind: "firewall",
        device: "ftd-edge",
        label: "ftd-edge",
        in: "inside",
        evidence: "observed",
        sources: ["FTD eStreamer"],
        seen: ["inside"],
      },
    ];
    const result = auditPathMtu(
      edgeFabricPath,
      [
        {
          sourcetype: "otel:gnmi",
          "atlas.scope": "dc1:prod",
          "server.address": "192.0.2.10:50051",
          "atlas.interface": "eth0",
          _time: 100,
          metric_name: "openconfig.interfaces.interface.state.mtu",
          value: 1500,
        },
        {
          sourcetype: "cisco:dc:nexus9k:dme",
          scope: "dc1:prod",
          _time: 100,
          host: "leaf-101",
          component: "l1PhysIf",
          interface: "Ethernet1/1",
          mtu: 9216,
        },
        {
          sourcetype: "sc4snmp:event",
          scope: "dc1:prod",
          _time: 100,
          host: "ftd-edge:161",
          ifName: "inside",
          ifMtu: 1500,
        },
        // Even with a TCP stall on the flow, 1500 edge -> 9216 fabric -> 1500 firewall is not an MTU mismatch
        {
          sourcetype: "stream:tcp",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          bytes_out: 4000,
          bytes_in: 0,
          time_taken: 2_500_000,
          _time: 105,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
        earliest: 50,
        latest: 150,
      },
    );

    expect(result.tcpStallCount).toBe(1);
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.hops[2].mtuAudit?.badge).toBeUndefined();
    expect(result.hops[2].mtuAudit?.status).toBe("ok");
  });
});

describe("asymmetricRouting", () => {
  it("4. flags forward FTD allow with absent reverse as asymmetric firewall, never a drop claim", () => {
    const rows = [
      {
        sourcetype: "cisco:sfw:estreamer",
        Device: "ftd-edge",
        DeviceIP: "192.0.2.1",
        InitiatorIP: "10.10.20.11",
        ResponderIP: "203.0.113.10",
        InitiatorPort: 51400,
        ResponderPort: 443,
        Protocol: "TCP",
        AC_RuleAction: "Allow",
        InitiatorBytes: 780,
        ResponderBytes: 0,
        InitiatorPackets: 3,
        ResponderPackets: 0,
        _time: 100,
      },
      {
        sourcetype: "stream:netflow",
        exporter_ip: "192.0.2.101",
        src_ip: "203.0.113.10",
        dest_ip: "10.10.20.11",
        src_port: 443,
        dest_port: 51400,
        protoid: 6,
        bytes: 3200,
        packets: 8,
        _time: 101,
      },
    ];

    const result = auditAsymmetricRouting(baseHops, rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
      earliest: 0,
      latest: 200,
    });

    expect(result.status).toBe("asymmetric_firewall");
    expect(result.asymmetricFirewallFindings).toHaveLength(1);
    const fwFlag = result.asymmetricFirewallFindings[0];
    expect(fwFlag.kind).toBe("asymmetric_firewall");
    expect(fwFlag.directionObserved).toBe("forward");
    expect(fwFlag.missingDirection).toBe("reverse");
    expect(fwFlag.isDropClaim).toBe(false);
    expect(fwFlag.summary).toContain("Allow observed");
    expect(fwFlag.summary).toContain("not a packet drop");

    const fwHop = result.hops[4];
    expect(fwHop.routingDiagnostics?.badges).toContain(
      "Asymmetric Firewall Path",
    );
  });

  it("does not flag a symmetric FTD ConnectionEvent with responder packets", () => {
    const rows = [
      {
        sourcetype: "cisco:sfw:estreamer",
        Device: "ftd-edge",
        DeviceIP: "192.0.2.1",
        InitiatorIP: "10.10.20.11",
        ResponderIP: "203.0.113.10",
        AC_RuleAction: "Allow",
        InitiatorPackets: 3,
        ResponderPackets: 4,
        InitiatorBytes: 500,
        ResponderBytes: 3100,
        _time: 100,
      },
    ];

    const result = auditAsymmetricRouting(baseHops, rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
    });

    expect(result.status).toBe("symmetric_observed");
    expect(result.asymmetricFirewallFindings).toHaveLength(0);
  });

  it("does not flag live FTD path-trace observations without responder counters", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          row_type: "observation",
          flow_source: "ftd",
          direction: "forward",
          observer: "ftd-edge",
          observer_device: "ftd-edge",
          src: "10.10.20.11",
          dst: "203.0.113.10",
          permits: 1,
          records: 1,
          bytes: 3580,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );

    expect(result.asymmetricFirewallFindings).toHaveLength(0);
    expect(result.status).toBe("partial");
    expect(result.limitations.join(" ")).toMatch(/responder_bytes/);
  });

  it("confirms FTD path-trace return traffic from responder_bytes on the observation row", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          row_type: "observation",
          flow_source: "ftd",
          direction: "forward",
          observer: "ftd-edge",
          observer_device: "ftd-edge",
          src: "10.10.20.11",
          dst: "203.0.113.10",
          permits: 1,
          records: 1,
          responder_bytes: 3100,
          responder_packets: 4,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );

    expect(result.asymmetricFirewallFindings).toHaveLength(0);
    expect(result.observers[0]?.firewallBidirectionalConfirmed).toBe(true);
  });

  it("does not flag FortiGate session-start or missing return counters as asymmetric", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "fortigate_traffic",
          dest_ip: "203.0.113.10",
          srcip: "10.10.20.11",
          dstip: "203.0.113.10",
          devname: "fgt-edge",
          action: "start",
          rcvdbyte: 0,
          rcvdpkt: 0,
          _time: 100,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );
    expect(result.asymmetricFirewallFindings).toHaveLength(0);
    expect(result.observers[0]?.firewallReturnUnknown).toBe(true);
  });

  it("does not flag denied firewall forward traffic with zero return bytes as asymmetric", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "pan:traffic",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          dvc_name: "pan-edge",
          vendor_action: "deny",
          bytes_in: 0,
          packets_in: 0,
          _time: 100,
        },
        {
          sourcetype: "cisco:sfw:estreamer",
          Device: "ftd-edge",
          InitiatorIP: "10.10.20.11",
          ResponderIP: "203.0.113.10",
          AC_RuleAction: "Block",
          InitiatorBytes: 400,
          ResponderBytes: 0,
          InitiatorPackets: 2,
          ResponderPackets: 0,
          _time: 101,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );
    expect(result.asymmetricFirewallFindings).toHaveLength(0);
  });

  it("still flags reverse-only allowed firewall observations as asymmetric", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "pan:traffic",
          src_ip: "203.0.113.10",
          dest_ip: "10.10.20.11",
          dvc_name: "pan-edge",
          vendor_action: "allow",
          bytes_in: 0,
          packets_in: 0,
          _time: 100,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );
    expect(result.asymmetricFirewallFindings).toHaveLength(1);
    expect(result.asymmetricFirewallFindings[0]?.directionObserved).toBe(
      "reverse",
    );
    expect(result.asymmetricFirewallFindings[0]?.missingDirection).toBe(
      "forward",
    );
  });

  it("respects FTD responder counters even when another firewall saw reverse traffic", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "cisco:sfw:estreamer",
          Device: "ftd-edge",
          DeviceIP: "192.0.2.1",
          InitiatorIP: "10.10.20.11",
          ResponderIP: "203.0.113.10",
          AC_RuleAction: "Allow",
          InitiatorPackets: 3,
          ResponderPackets: 4,
          InitiatorBytes: 500,
          ResponderBytes: 3100,
          _time: 100,
        },
        {
          sourcetype: "pan:traffic",
          src_ip: "203.0.113.10",
          dest_ip: "10.10.20.11",
          dvc_name: "pan-edge",
          vendor_action: "allow",
          bytes_in: 800,
          packets_in: 6,
          _time: 101,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );
    expect(
      result.asymmetricFirewallFindings.find((f) =>
        f.observerLabel.toLowerCase().includes("ftd"),
      ),
    ).toBeUndefined();
  });

  it("flags FTD path-trace observations with explicit zero responder counters", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          row_type: "observation",
          flow_source: "ftd",
          direction: "forward",
          observer: "ftd-edge",
          observer_device: "ftd-edge",
          src: "10.10.20.11",
          dst: "203.0.113.10",
          permits: 1,
          records: 1,
          responder_bytes: 0,
          responder_packets: 0,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );

    expect(result.status).toBe("asymmetric_firewall");
    expect(result.asymmetricFirewallFindings).toHaveLength(1);
    expect(result.asymmetricFirewallFindings[0]?.isDropClaim).toBe(false);
  });

  it("5. flags ECMP polarization when 90% of observations hit one of two equal-cost spines, not a fault", () => {
    const netflowRows = [
      ...Array.from({ length: 9 }, (_, idx) => ({
        sourcetype: "stream:netflow",
        exporter_ip: "spine-201",
        src_ip: "10.10.20.11",
        dest_ip: "203.0.113.10",
        src_port: 51400 + idx,
        dest_port: 443,
        protoid: 6,
        bytes: 1200,
        packets: 4,
        _time: 100 + idx,
      })),
      {
        sourcetype: "stream:netflow",
        exporter_ip: "spine-202",
        src_ip: "10.10.20.11",
        dest_ip: "203.0.113.10",
        src_port: 51499,
        dest_port: 443,
        protoid: 6,
        bytes: 1200,
        packets: 4,
        _time: 110,
      },
    ];

    const result = auditAsymmetricRouting(baseHops, netflowRows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
    });

    expect(result.status).toBe("ecmp_polarization");
    expect(result.ecmpPolarizationFindings).toHaveLength(1);
    const finding = result.ecmpPolarizationFindings[0];
    expect(finding.kind).toBe("ecmp_polarization");
    expect(finding.dominantObserver).toBe("Spine 201");
    expect(finding.dominantShare).toBeCloseTo(0.9, 5);
    expect(finding.isFault).toBe(false);
    expect(finding.severity).toBe("advisory");
    expect(finding.summary).toContain("not a link fault");

    const spineHop = result.hops[3];
    expect(spineHop.routingDiagnostics?.badges).toContain(
      "ECMP Hash Polarization",
    );
  });

  it("6. never sums NetFlow + sFlow bytes or merges cross-sensor totals", () => {
    const rows = [
      {
        sourcetype: "stream:netflow",
        exporter_ip: "spine-201",
        src_ip: "10.10.20.11",
        dest_ip: "203.0.113.10",
        bytes: 50000,
        packets: 50,
        _time: 100,
      },
      {
        sourcetype: "stream:sflow",
        exporter_ip: "spine-201",
        src_ip: "10.10.20.11",
        dest_ip: "203.0.113.10",
        sflow_sampling_rate: 512,
        packets: 2,
        orig_frame_len: 1400,
        _time: 101,
      },
    ];

    const result = auditAsymmetricRouting(baseHops, rows, {
      src: "10.10.20.11",
      dst: "203.0.113.10",
      scope: "dc1:prod",
    });

    expect(result.crossSensorSummed).toBe(false);
    expect(result.packetOrderProven).toBe(false);
    expect(result.observers).toHaveLength(2);
    expect(result.observers.map((o) => o.sourceFamily).sort()).toEqual([
      "stream_netflow",
      "stream_sflow",
    ]);
    for (const obs of result.observers) {
      expect(obs.crossSensorSummed).toBe(false);
      expect(Object.keys(obs)).not.toContain("totalBytes");
      expect(Object.keys(obs)).not.toContain("bytes");
    }
    const sflowObs = result.observers.find(
      (o) => o.sourceFamily === "stream_sflow",
    );
    expect(sflowObs?.samplingRateReported).toBe(512);
    expect(result.ecmpPolarizationFindings).toHaveLength(0);
  });

  it("M6: returns partial (never symmetric_observed) from a one-direction-only NetFlow view", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "stream:netflow",
          exporter_ip: "leaf-101",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          _time: 100,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );

    expect(result.status).toBe("partial");
    expect(result.forwardObserverCount).toBe(1);
    expect(result.reverseObserverCount).toBe(0);
    expect(result.summary).toContain("one-way telemetry only");
  });

  it("H3: matches two 10.x IPv4 observers strictly by normalized IP without split('.')[0] collision", () => {
    const hopA: TraceHop = {
      kind: "switch",
      device: "10.1.1.1",
      label: "10.1.1.1",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: [],
    };
    const hopB: TraceHop = {
      kind: "switch",
      device: "10.9.9.9",
      label: "10.9.9.9",
      evidence: "observed",
      sources: ["Stream NetFlow"],
      seen: [],
    };

    const result = auditAsymmetricRouting(
      [hopA, hopB],
      [
        {
          sourcetype: "stream:netflow",
          exporter_ip: "10.1.1.1",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          _time: 100,
        },
        {
          sourcetype: "stream:netflow",
          exporter_ip: "10.1.1.1",
          src_ip: "203.0.113.10",
          dest_ip: "10.10.20.11",
          _time: 101,
        },
      ],
      {
        src: "10.10.20.11",
        dst: "203.0.113.10",
        scope: "dc1:prod",
      },
    );

    expect(result.status).toBe("symmetric_observed");
    expect(result.hops[0].routingDiagnostics?.coverage).toBe("covered");
    expect(result.hops[1].routingDiagnostics?.coverage).toBe("not_covered");
  });

  it("does not flag a reverse-initiated FTD session whose responder counters confirm both directions", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "cisco:sfw:estreamer",
          Device: "ftd-edge",
          DeviceIP: "192.0.2.1",
          InitiatorIP: "203.0.113.10",
          ResponderIP: "10.10.20.11",
          AC_RuleAction: "Allow",
          InitiatorPackets: 3,
          ResponderPackets: 4,
          InitiatorBytes: 500,
          ResponderBytes: 3100,
          _time: 100,
        },
      ],
      { src: "10.10.20.11", dst: "203.0.113.10", scope: "dc1:prod" },
    );

    expect(result.asymmetricFirewallFindings).toHaveLength(0);
    expect(result.observers[0].directionRole).toBe("bidirectional");
    expect(result.status).toBe("symmetric_observed");
  });

  it("stays partial when one switch sees only forward and another only reverse", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          sourcetype: "stream:netflow",
          exporter_ip: "10.1.1.1",
          src_ip: "10.10.20.11",
          dest_ip: "203.0.113.10",
          _time: 100,
        },
        {
          sourcetype: "stream:netflow",
          exporter_ip: "10.9.9.9",
          src_ip: "203.0.113.10",
          dest_ip: "10.10.20.11",
          _time: 101,
        },
      ],
      { src: "10.10.20.11", dst: "203.0.113.10", scope: "dc1:prod" },
    );

    expect(result.forwardObserverCount).toBe(1);
    expect(result.reverseObserverCount).toBe(1);
    expect(result.status).toBe("partial");
  });

  it("treats FTD observation rows without permits as not allowed and drops rows without endpoints", () => {
    const result = auditAsymmetricRouting(
      baseHops,
      [
        {
          row_type: "observation",
          flow_source: "ftd",
          direction: "forward",
          observer: "ftd-edge",
          observer_device: "ftd-edge",
          src: "10.10.20.11",
          dst: "203.0.113.10",
          records: 1,
        },
        {
          row_type: "observation",
          flow_source: "netflow",
          direction: "reverse",
          observer: "leaf-101",
          observer_device: "leaf-101",
          records: 1,
        },
      ],
      { src: "10.10.20.11", dst: "203.0.113.10", scope: "dc1:prod" },
    );

    expect(result.observers).toHaveLength(1);
    expect(result.observers[0].firewallAllowForwardCount).toBe(0);
    expect(result.asymmetricFirewallFindings).toHaveLength(0);
  });
});

describe("pathDiagnostics SPL builders", () => {
  it("quotes literal indexes, places | head before | table, requires time bounds, and uses mstats args + fillnull_value", () => {
    expect(() =>
      buildSc4snmpMtuSearch({
        index: "unconfigured_optional",
        earliest: 100,
        latest: 200,
      }),
    ).toThrow(/fail-closed/i);
    expect(() =>
      buildDmeMtuSearch({ index: "bad;index", earliest: 100, latest: 200 }),
    ).toThrow();
    expect(() =>
      buildDmeMtuSearch({ index: "cisco_dc", earliest: 200, latest: 100 }),
    ).toThrow(/time bounds/i);

    const dmeSpl = buildDmeMtuSearch({
      index: "cisco_dc",
      device: "leaf-101",
      earliest: 100,
      latest: 200,
      maxRows: 50,
    });
    expect(dmeSpl).toContain('index="cisco_dc"');
    expect(dmeSpl).toContain("earliest=100 latest=200");
    expect(dmeSpl.indexOf("| head 51")).toBeLessThan(
      dmeSpl.indexOf("| table "),
    );
    expect(dmeSpl).not.toContain("_raw");

    const vdsSpl = buildVmwareVdsMtuSearch({
      index: "vmware-inv",
      earliest: 100,
      latest: 200,
      maxRows: 25,
    });
    expect(vdsSpl).toContain('index="vmware-inv"');
    expect(vdsSpl.indexOf("| head 26")).toBeLessThan(
      vdsSpl.indexOf("| table "),
    );

    const snmpEventSpl = buildSc4snmpMtuSearch({
      index: "netmetrics",
      mode: "event",
      exporterIp: "192.0.2.12",
      ifIndex: "101",
      earliest: 100,
      latest: 200,
    });
    expect(snmpEventSpl).toContain('index="netmetrics"');
    expect(snmpEventSpl.indexOf("| head ")).toBeLessThan(
      snmpEventSpl.indexOf("| table "),
    );
    expect(snmpEventSpl).not.toContain("_raw");

    const snmpMstatsJob = buildSc4snmpMtuSearchJob({
      index: "netmetrics",
      mode: "mstats",
      scope: "dc1:prod",
      earliest: 100,
      latest: 200,
    });
    expect(snmpMstatsJob.earliest).toBe(100);
    expect(snmpMstatsJob.latest).toBe(200);
    const snmpMstatsSpl = snmpMstatsJob.search;
    expect(snmpMstatsSpl).toContain('fillnull_value="-"');
    expect(snmpMstatsSpl).toContain("sc4snmp.IF-MIB.ifMtu");
    expect(snmpMstatsSpl).toContain('index="netmetrics"');
    expect(snmpMstatsSpl).toContain('"atlas.scope"="dc1:prod"');
    expect(snmpMstatsSpl).toContain(
      'BY "atlas.scope" sourcetype host ifName ifIndex',
    );
    expect(snmpMstatsSpl).toContain(
      'latest_time("sc4snmp.IF-MIB.ifMtu") AS _time',
    );
    expect(snmpMstatsSpl).toContain('eval metric_name="sc4snmp.IF-MIB.ifMtu"');
    expect(snmpMstatsSpl).toContain("| head ");
    expect(snmpMstatsSpl).not.toContain("earliest=");
    expect(
      buildSc4snmpMtuSearch({
        index: "netmetrics",
        mode: "mstats",
        scope: "dc1:prod",
        earliest: 100,
        latest: 200,
      }),
    ).toBe(snmpMstatsSpl);

    const gnmiJob = buildGnmiMtuSearchJob({
      index: "otel_metrics",
      scope: "dc1:prod",
      earliest: 100,
      latest: 200,
    });
    expect(gnmiJob.earliest).toBe(100);
    expect(gnmiJob.latest).toBe(200);
    const gnmiSpl = gnmiJob.search;
    expect(gnmiSpl).toContain('fillnull_value="-"');
    expect(gnmiSpl).toContain("openconfig.interfaces.interface.state.mtu");
    expect(gnmiSpl).toContain(
      'BY "atlas.scope" sourcetype "gnmi.target" "server.address" "atlas.interface" "atlas.ifindex"',
    );
    expect(gnmiSpl).toContain(
      'latest_time("openconfig.interfaces.interface.state.mtu") AS _time',
    );
    expect(gnmiSpl).toContain(
      'eval metric_name="openconfig.interfaces.interface.state.mtu"',
    );
    expect(gnmiSpl).not.toContain("earliest=");
    expect(
      buildGnmiMtuSearch({
        index: "otel_metrics",
        scope: "dc1:prod",
        earliest: 100,
        latest: 200,
      }),
    ).toBe(gnmiSpl);

    // Round-trip: rows shaped like the updated mstats builders parse cleanly in extractMtuReadings
    const roundTripReadings = extractMtuReadings(
      [
        {
          "atlas.scope": "dc1:prod",
          sourcetype: "sc4snmp_metrics",
          host: "192.0.2.14:161",
          ifName: "Ethernet1/1",
          ifIndex: "101",
          ifMtu: "1500",
          metric_name: "sc4snmp.IF-MIB.ifMtu",
          _time: 150,
        },
        {
          "atlas.scope": "dc1:prod",
          sourcetype: "otel:gnmireverse",
          "gnmi.target": "192.0.2.13",
          "server.address": "-",
          "atlas.interface": "Ethernet1/2",
          "atlas.ifindex": "102",
          mtu: "9216",
          metric_name: "openconfig.interfaces.interface.state.mtu",
          _time: 150,
        },
      ],
      { scope: "dc1:prod", earliest: 100, latest: 200 },
    );
    expect(roundTripReadings).toHaveLength(2);
    expect(roundTripReadings[0].sourceKind).toBe("sc4snmp_ifmib");
    expect(roundTripReadings[0].mtu).toBe(1500);
    expect(roundTripReadings[1].sourceKind).toBe("otel_gnmi");
    expect(roundTripReadings[1].device).toBe("192.0.2.13");
    expect(roundTripReadings[1].mtu).toBe(9216);

    const icmpSpl = buildIcmpPtbSearch({
      index: "netflow",
      srcIp: "10.10.20.11",
      dstIp: "203.0.113.10",
      earliest: 100,
      latest: 200,
    });
    expect(icmpSpl).toContain('sourcetype="stream:icmp"');
    expect(icmpSpl).toContain('cidrmatch("10.10.20.11/32",dest_ip)');
    expect(icmpSpl).toContain('cidrmatch("::ffff:10.10.20.11/128",dest_ip)');
    expect(icmpSpl.indexOf("| where ")).toBeLessThan(
      icmpSpl.indexOf("| head "),
    );
    expect(icmpSpl.indexOf("| head ")).toBeLessThan(
      icmpSpl.indexOf("| table "),
    );

    const tcpSpl = buildTcpStallSearch({
      index: "netflow",
      srcIp: "2001:0db8:0000:0000:0000:0000:0000:0001",
      dstIp: "2001:db8::2",
      earliest: 100,
      latest: 200,
    });
    expect(tcpSpl).toContain('sourcetype="stream:tcp"');
    expect(tcpSpl).toContain('cidrmatch("2001:db8::1/128",src_ip)');
    expect(tcpSpl).toContain('cidrmatch("2001:db8::2/128",dest_ip)');
    expect(tcpSpl.indexOf("| where ")).toBeLessThan(tcpSpl.indexOf("| head "));

    const sflowSpl = buildObserverDirectionSearch({
      index: "netflow",
      sourceFamily: "stream_sflow",
      srcIp: "10.10.20.11",
      dstIp: "203.0.113.10",
      earliest: 100,
      latest: 200,
    });
    expect(sflowSpl).toContain('cidrmatch("::ffff:10.10.20.11/128",src_ip)');
    expect(sflowSpl.indexOf("| where ")).toBeLessThan(
      sflowSpl.indexOf("| head "),
    );
    expect(sflowSpl).not.toContain("http_url");
    expect(sflowSpl).not.toContain("src_user");
    expect(sflowSpl).not.toContain("dest_user");
    expect(sflowSpl).not.toContain("_raw");
  });
});

describe("capped and truncated diagnostic evidence", () => {
  const SRC = "10.10.20.11";
  const DST = "203.0.113.10";
  const observation = (
    observer: string,
    direction: "forward" | "reverse",
    extra: Record<string, unknown> = {},
  ) => ({
    row_type: "observation",
    scope: "dc1:prod",
    flow_source: "netflow",
    observer,
    observer_device: observer,
    direction,
    src: direction === "forward" ? SRC : DST,
    dst: direction === "forward" ? DST : SRC,
    records: 1,
    observers_capped: "0",
    records_capped: "0",
    ...extra,
  });

  it("never reports symmetric_observed when adm_path_trace capped its observers", () => {
    const bidirectional = [
      observation("leaf-101", "forward"),
      observation("leaf-101", "reverse"),
      observation("leaf-102", "forward"),
      observation("leaf-102", "reverse"),
    ];
    const opts = { src: SRC, dst: DST, scope: "dc1:prod" };
    expect(auditAsymmetricRouting(baseHops, bidirectional, opts).status).toBe(
      "symmetric_observed",
    );

    const observersCapped = bidirectional.map((r, i) =>
      i === 0 ? { ...r, observers_capped: "1" } : r,
    );
    const capped = auditAsymmetricRouting(baseHops, observersCapped, opts);
    expect(capped.status).toBe("partial");
    expect(capped.summary).toMatch(/capped/);
    expect(capped.limitations.join(" ")).toMatch(/capped/);

    const recordsCapped = bidirectional.map((r, i) =>
      i === 3 ? { ...r, records_capped: 1 } : r,
    );
    expect(auditAsymmetricRouting(baseHops, recordsCapped, opts).status).toBe(
      "partial",
    );
  });

  it("returns partial when a raw observer search returned more than maxRows rows", () => {
    const rows = [
      { src_ip: SRC, dest_ip: DST, _time: 100 },
      { src_ip: DST, dest_ip: SRC, _time: 101 },
      { src_ip: SRC, dest_ip: DST, _time: 102 },
    ].map((r) => ({
      ...r,
      sourcetype: "stream:netflow",
      exporter_ip: "10.1.1.1",
    }));
    const opts = { src: SRC, dst: DST, scope: "dc1:prod" };
    expect(
      auditAsymmetricRouting(baseHops, rows, { ...opts, maxRows: 3 }).status,
    ).toBe("symmetric_observed");
    expect(
      auditAsymmetricRouting(baseHops, rows, { ...opts, maxRows: 2 }).status,
    ).toBe("partial");
  });

  const leafHop: TraceHop = {
    kind: "switch",
    device: "leaf-101",
    label: "leaf-101",
    in: "Ethernet1/1",
    evidence: "observed",
    sources: ["Stream NetFlow"],
    seen: ["Ethernet1/1"],
  };
  const dmeRow = (t: number) => ({
    sourcetype: "cisco:dc:nexus9k:dme",
    scope: "dc1:prod",
    _time: t,
    host: "leaf-101",
    component: "l1PhysIf",
    interface: "Ethernet1/1",
    mtu: 9216,
  });
  const mtuOpts = {
    src: SRC,
    dst: DST,
    scope: "dc1:prod",
    earliest: 50,
    latest: 150,
  };

  it("returns partial (never ok) when an MTU search exceeded its row limit", () => {
    const rows = [dmeRow(100), dmeRow(101), dmeRow(102)];
    expect(
      auditPathMtu([leafHop], rows, { ...mtuOpts, maxRows: 3 }).status,
    ).toBe("ok");
    const truncated = auditPathMtu([leafHop], rows, {
      ...mtuOpts,
      maxRows: 2,
    });
    expect(truncated.status).toBe("partial");
    expect(truncated.summary).toMatch(/row limit/);
    expect(truncated.limitations.join(" ")).toMatch(/dme_l1physif/);
  });

  it("returns partial (never ok) when TCP stalls accompany fully covered matching MTUs", () => {
    const result = auditPathMtu(
      [leafHop],
      [
        dmeRow(100),
        {
          sourcetype: "stream:tcp",
          src_ip: SRC,
          dest_ip: DST,
          duplicate_packets_out: 4,
          _time: 105,
        },
      ],
      mtuOpts,
    );
    expect(result.tcpStallCount).toBe(1);
    expect(result.mismatchedHopCount).toBe(0);
    expect(result.status).toBe("partial");
    expect(result.summary).toMatch(/stall/);
  });
});
