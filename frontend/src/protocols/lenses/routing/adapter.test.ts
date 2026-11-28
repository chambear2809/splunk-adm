import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import { SearchAccessDeniedError } from "../../../data/searchClient";
import { parseProtocolLink, parseProtocolProfiles } from "../../inputs";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  FORBIDDEN_SENSITIVE_FIELDS,
  assertNoForbiddenFieldsInSpl,
} from "../../shared/fields";
import {
  buildRoutingAnalysis,
  buildRoutingDmeSearch,
  buildRoutingMultiVendorSearches,
  buildRoutingRawEventsUrl,
  buildRoutingSc4snmpBgpSummarySpl,
  buildRoutingSc4snmpOspfSummarySpl,
  buildRoutingSc4snmpTrapsSearch,
  buildRoutingSflowBgpSearch,
  buildRoutingSyslogSearch,
  investigateRouting,
  mapBgpPeerState,
  mapOspfNbrState,
  normalizeRoutingDmeRow,
  normalizeRoutingMultiVendorRow,
  normalizeRoutingSc4snmpMetricRow,
  normalizeRoutingSc4snmpTrapRow,
  normalizeRoutingSflowBgpRow,
  normalizeRoutingSyslogRow,
  resolveRoutingThresholds,
  summarizeRouting,
  validateRoutingExtra,
} from "./adapter";

const NOW = 1764248400;
const EARLIEST = 1764246600;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "routing-dc1",
    source: "protocol_routing",
    lens: "routing",
    scope: "prod:dc1",
    index: "cisco_dc",
    observer: "sc4s-dc1",
    validFrom: EARLIEST - 3600,
    validUntil: NOW + 3600,
    ...overrides,
  };
}

function makeConfig(
  profiles: BaseProtocolProfile[],
  fingerprint = "fp-routing-initial",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "routing",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

describe("validateRoutingExtra (fail-closed profile validation)", () => {
  it("accepts valid extra options and integrates with parseProtocolProfiles", () => {
    expect(validateRoutingExtra(undefined)).toBeUndefined();
    expect(
      validateRoutingExtra({
        sourceKind: "syslog",
        flapWarnCount: 4,
        protocolFilter: "bgp",
      }),
    ).toEqual({
      sourceKind: "syslog",
      flapWarnCount: 4,
      protocolFilter: "bgp",
    });

    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "routing-dc1",
            source: "protocol_routing",
            lens: "routing",
            scope: "prod:dc1",
            index: "cisco_dc",
            observer: "sc4s-dc1",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: { flapWarnCount: 3, protocolFilter: "ospf" },
          },
        ],
      },
      { routing: validateRoutingExtra },
    );
    expect(resolveRoutingThresholds(profiles[0])).toEqual({
      sourceKind: "auto",
      flapWarnCount: 3,
      protocolFilter: "ospf",
    });
  });

  it("rejects unknown keys and out-of-bounds values", () => {
    expect(() => validateRoutingExtra({ unknownKey: true })).toThrow(
      /Unsupported routing/,
    );
    expect(() =>
      validateRoutingExtra({ sourceKind: "netflow" as any }),
    ).toThrow(/sourceKind/);
    expect(() => validateRoutingExtra({ flapWarnCount: 0 })).toThrow(
      /flapWarnCount/,
    );
    expect(() => validateRoutingExtra({ flapWarnCount: 1001 })).toThrow(
      /flapWarnCount/,
    );
    expect(() => validateRoutingExtra({ flapWarnCount: 2.5 })).toThrow(
      /flapWarnCount/,
    );
    expect(() =>
      validateRoutingExtra({ protocolFilter: "isis" as any }),
    ).toThrow(/protocolFilter/);
  });
});

describe("buildRoutingDmeSearch & buildRoutingSyslogSearch & guards", () => {
  it("builds bounded allowlisted SPL for DME with head before table", () => {
    const spl = buildRoutingDmeSearch({
      index: "cisco_dc",
      filter: { device: "leaf1.dc1", dst: "10.255.0.2" },
      maxRows: 256,
    });
    expect(spl).toContain("index=cisco_dc");
    expect(spl).toContain('sourcetype="cisco:dc:nexus9k:dme"');
    expect(spl).toContain('sourcetype="cisco:dc:nd:*"');
    expect(spl).toContain('(host="leaf1.dc1" OR device="leaf1.dc1"');
    expect(spl).toContain('peer_ip="10.255.0.2"');
    expect(spl).toContain("| head 257");
    expect(spl).toContain("| table ");
    expect(spl).not.toContain("| fields ");
    expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
    expect(() => assertNoForbiddenFieldsInSpl("routing", spl)).not.toThrow();

    for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
      expect(spl.toLowerCase()).not.toMatch(new RegExp(`\\b${forbidden}\\b`));
    }
  });

  it("delegates syslog query to shared nxosSyslog adapter without leaking auth/config", () => {
    const spl = buildRoutingSyslogSearch({
      index: "cisco_dc",
      filter: { device: "leaf1.dc1" },
      maxRows: 256,
    });
    expect(spl).toContain("index=cisco_dc");
    expect(spl).toContain('sourcetype="cisco:ios"');
    expect(spl).toContain('sourcetype="cisco:aci"');
    expect(spl).toContain('sourcetype="cisco:dc:nexus9k:syslog"');
    expect(spl).toContain('sourcetype="cisco:dc:aci:syslog"');
    expect(spl).toContain('host="leaf1.dc1"');
    expect(spl).toContain("CFGLOG_LOGGEDCMD");
    expect(spl).toContain("AUTHPRIV");
    expect(spl).not.toContain("_raw");
    expect(() => assertNoForbiddenFieldsInSpl("routing", spl)).not.toThrow();
  });

  it("rejects SPL injection in filters and raw-events link builder", () => {
    expect(() =>
      buildRoutingDmeSearch({
        index: "cisco_dc",
        filter: { device: 'leaf1" OR "1"="1' },
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);

    const safeUrl = buildRoutingRawEventsUrl({
      index: "cisco_dc",
      device: "leaf1.dc1",
      peerIp: "10.255.0.2",
      sourceCoverage: "syslog_and_dme",
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(safeUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(safeUrl).toContain("cisco%3Adc%3Anexus9k%3Adme");

    expect(() =>
      buildRoutingRawEventsUrl({
        index: "cisco_dc",
        device: "bad host!",
        peerIp: "10.255.0.2",
        sourceCoverage: "syslog_only",
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalizeRoutingSyslogRow, normalizeRoutingDmeRow & buildRoutingAnalysis", () => {
  it("parses BGP, OSPF, and BFD syslog rows and ignores non-routing/auth rows", () => {
    const bgp = normalizeRoutingSyslogRow(
      {
        _time: EARLIEST + 60,
        host: "leaf1.dc1",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%BGP-5-ADJCHANGE: bgp-65001 [vrf-prod] neighbor 10.255.0.2 Down - Hold Timer Expired",
      },
      0,
    )!;
    expect(bgp).toMatchObject({
      protocol: "BGP",
      device: "leaf1.dc1",
      vrf: "vrf-prod",
      peerIp: "10.255.0.2",
      localAsn: 65001,
      stateLabel: "Down",
      isDown: true,
      isTransition: true,
    });

    const ospf = normalizeRoutingSyslogRow(
      {
        _time: EARLIEST + 120,
        host: "leaf2.dc1",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "OSPF",
        severity_id: "5",
        mnemonics: "ADJCHG",
        syslog_msg:
          "Process 100, Nbr 10.255.0.3 on Ethernet1/2 from LOADING to FULL, Loading Done",
        interface: "Ethernet1/2",
        neighbor_ip: "10.255.0.3",
      },
      1,
    )!;
    expect(ospf).toMatchObject({
      protocol: "OSPF",
      peerIp: "10.255.0.3",
      stateLabel: "Full",
      isDown: false,
      iface: "Ethernet1/2",
    });

    const bfdDown = normalizeRoutingSyslogRow(
      {
        _time: EARLIEST + 180,
        host: "leaf1.dc1",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%BFD-5-SESSION_STATE_DOWN: BFD session 1090519041 to neighbor 10.255.0.2 on interface Ethernet1/1 has gone down",
      },
      2,
    )!;
    expect(bfdDown).toMatchObject({
      protocol: "BFD",
      peerIp: "10.255.0.2",
      stateLabel: "Down",
      isDown: true,
      iface: "Ethernet1/1",
    });

    const ethport = normalizeRoutingSyslogRow(
      {
        _time: EARLIEST + 200,
        host: "leaf1.dc1",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "ETHPORT",
        severity_id: "5",
        mnemonics: "IF_DOWN_LINK_FAILURE",
        syslog_msg: "Interface Ethernet1/10 is down",
      },
      3,
    );
    expect(ethport).toBeUndefined();

    const nonRoutingDme = normalizeRoutingDmeRow(
      {
        _time: EARLIEST + 200,
        host: "leaf1.dc1",
        sourcetype: "cisco:dc:nexus9k:dme",
        dn: "sys/intf/phys-[eth1/1]",
        operSt: "up",
      },
      0,
    );
    expect(nonRoutingDme).toBeUndefined();
  });

  it("loads committed NDJSON fixtures, merges syslog + DME, and passes ITEM_ID validation", () => {
    const syslogRows = readFileSync(
      "fixtures/protocols/routing/nxos_routing_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const dmeRows = readFileSync(
      "fixtures/protocols/routing/dcn_bgp_dme.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const events = [
      ...syslogRows
        .map((r, i) => normalizeRoutingSyslogRow(r, i))
        .filter((e): e is NonNullable<typeof e> => Boolean(e))
        .map((event) => ({ event, indexName: "cisco_dc" })),
      ...dmeRows
        .map((r, i) => normalizeRoutingDmeRow(r, i))
        .filter((e): e is NonNullable<typeof e> => Boolean(e))
        .map((event) => ({ event, indexName: "cisco_dc" })),
    ];

    const analysis = buildRoutingAnalysis({
      events,
      thresholds: resolveRoutingThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_routing", state: "complete" }],
      capped: false,
    });

    expect(analysis.sourceMode).toBe("syslog_and_dme");
    expect(analysis.rows).toHaveLength(5);
    expect(analysis.rows.filter((r) => r.attention)).toHaveLength(3);
    expect(analysis.kpis.map((k) => k.label)).toEqual([
      "Down Sessions",
      "Total Flaps",
      "Tracked Sessions",
      "Affected Devices",
    ]);
    expect(analysis.kpis.find((k) => k.id === "down-peers")?.value).toBe("2");
    expect(analysis.kpis.find((k) => k.id === "affected-devices")?.value).toBe(
      "2",
    );
    expect(analysis.timelineEvents.length).toBe(8);
    expect(analysis.adjacencyNodes.length).toBeGreaterThanOrEqual(7);
    expect(analysis.adjacencyEdges).toHaveLength(5);

    const bgpDown = analysis.rows.find(
      (r) =>
        r.device === "leaf1.dc1" &&
        r.protocol === "BGP" &&
        r.peerIp === "10.255.0.2",
    )!;
    expect(bgpDown).toMatchObject({
      attention: true,
      isDown: true,
      currentState: "Active",
      flapCount: 3,
      peerAsn: 65002,
      localAsn: 65001,
      prefixesReceived: 0,
      sourceCoverage: "syslog_and_dme",
    });

    const spineHealthy = analysis.rows.find(
      (r) => r.device === "spine1.dc1" && r.peerIp === "10.255.0.10",
    )!;
    expect(spineHealthy).toMatchObject({
      attention: false,
      isDown: false,
      currentState: "Established",
      prefixesReceived: 4820,
    });

    // Ensure HeatMatrix cell for (leaf1.dc1, 10.255.0.2) remains attention even with multiple protocols.
    const leaf1Cell = analysis.matrixCells.find(
      (c) => c.row === "leaf1.dc1" && c.col === "10.255.0.2",
    )!;
    expect(leaf1Cell.status).toBe("attention");

    for (const row of analysis.rows) {
      expect(row.id).not.toContain("->");
      const parsed = parseProtocolLink(
        new URLSearchParams({ p_lens: "routing", p_item: row.id }),
      );
      expect(parsed.item).toBe(row.id);
    }
  });

  it("marks prefixesReceived undefined (Not covered) when syslog-only", () => {
    const syslogRows = readFileSync(
      "fixtures/protocols/routing/nxos_routing_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const events = syslogRows
      .map((r, i) => normalizeRoutingSyslogRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));

    const analysis = buildRoutingAnalysis({
      events,
      thresholds: resolveRoutingThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_routing", state: "complete" }],
      capped: false,
    });
    expect(analysis.sourceMode).toBe("syslog_only");
    expect(analysis.rows.every((r) => r.prefixesReceived === undefined)).toBe(
      true,
    );
  });
});

describe("investigateRouting (runner, degraded coverage, security)", () => {
  it("runs isolated searches for sourceKind=auto (without sflow_bgp) and honors single-kind restrictions", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    await investigateRouting(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(9);
    const spls = search.mock.calls.map((c) => String(c[0].search));
    expect(spls[0]).toContain('sourcetype="cisco:ios"');
    expect(spls[1]).toContain('sourcetype="cisco:dc:nexus9k:dme"');
    expect(spls.some((s) => s.includes("sc4snmp.BGP4-MIB.bgpPeerState"))).toBe(
      true,
    );
    expect(spls.some((s) => s.includes("sc4snmp.OSPF-MIB.ospfNbrState"))).toBe(
      true,
    );
    expect(spls.some((s) => s.includes('sourcetype="sc4snmp:traps"'))).toBe(
      true,
    );
    expect(spls.some((s) => s.includes('sourcetype="arista:eos"'))).toBe(true);
    expect(
      spls.some((s) => s.includes('sourcetype="juniper:junos:structured"')),
    ).toBe(true);
    expect(spls.some((s) => s.includes('sourcetype="pan:system"'))).toBe(true);
    expect(spls.some((s) => s.includes('sourcetype="fortigate_event"'))).toBe(
      true,
    );
    expect(spls.some((s) => s.includes('sourcetype="stream:sflow"'))).toBe(
      false,
    );

    const syslogOnly = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    await investigateRouting(
      { search: syslogOnly },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(syslogOnly).toHaveBeenCalledTimes(1);
    expect(syslogOnly.mock.calls[0][0].search).toContain(
      'sourcetype="cisco:ios"',
    );
  });

  it("treats blocked/unavailable outcomes as degraded coverage (never none_observed or ok)", async () => {
    const deniedEmpty = await investigateRouting(
      { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "dme" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedEmpty.bannerState).toBe("blocked");
    expect(deniedEmpty.verdictStatus).toBe("unknown");
    expect(deniedEmpty.coverageStatus).toBe("unknown");

    const partialWithBlockedDme = await investigateRouting(
      {
        search: vi
          .fn()
          .mockResolvedValueOnce({
            rows: [
              {
                _time: String(EARLIEST + 60),
                host: "spine1.dc1",
                sourcetype: "cisco:ios",
                category: "BGP",
                severity_id: "5",
                mnemonics: "ADJCHANGE",
                syslog_msg: "bgp-65000 [default] neighbor 10.255.0.10 Up",
              },
            ],
            warnings: [],
            errors: [],
          })
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValue({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(partialWithBlockedDme.bannerState).toBe("partial");
    expect(partialWithBlockedDme.coverageStatus).toBe("attention");
    expect(partialWithBlockedDme.bannerReason).toMatch(/denied access/i);

    const failedEmpty = await investigateRouting(
      { search: vi.fn().mockRejectedValue(new Error("Search timed out")) },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "dme" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(failedEmpty.bannerState).toBe("unavailable");
    expect(failedEmpty.verdictStatus).toBe("unknown");
  });

  it("handles unconfigured scope without searching", async () => {
    const search = vi.fn();
    const res = await investigateRouting(
      { search },
      makeRequest({ scope: "prod:other" }),
      makeConfig([makeProfile({ scope: "prod:dc1" })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(res.bannerState).toBe("unavailable");
    expect(res.coverageStatus).toBe("not_covered");
  });

  it("strips sensitive fields and detects stale config via protocolConfigClient", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: String(EARLIEST + 60),
          host: "spine1.dc1",
          sourcetype: "cisco:dc:nexus9k:dme",
          dn: "sys/bgp/inst/dom-default/peer-[10.255.0.10]/ent-[10.255.0.10]",
          peer_ip: "10.255.0.10",
          operSt: "established",
          protocol: "BGP",
          password: "bgp-md5-secret-should-be-stripped",
          _raw: "raw-should-be-stripped",
        },
      ],
      warnings: [],
      errors: [],
    });

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ extra: { sourceKind: "dme" } })],
      });
    try {
      const config = await import("../../shared/runner").then((m) =>
        m.readProtocolConfiguration({ routing: validateRoutingExtra }),
      );
      const summary = await summarizeRouting(
        { search },
        makeRequest(),
        config,
        new AbortController().signal,
      );
      expect(summary.status).toBe("ok");

      spy.mockResolvedValueOnce({
        version: 1,
        profiles: [
          makeProfile({ index: "other_index", extra: { sourceKind: "dme" } }),
        ],
      });
      const stale = await investigateRouting(
        { search },
        makeRequest(),
        config,
        new AbortController().signal,
      );
      expect(stale.bannerState).toBe("stale_config");
      expect(stale.rows).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });

  it("never reports none_observed when a capped search returns 257 non-matching rows", async () => {
    const nonMatchingRows = Array.from({ length: 257 }, (_, i) => ({
      _time: String(EARLIEST + i),
      host: "leaf1.dc1",
      sourcetype: "cisco:dc:nexus9k:syslog",
      category: "ETHPORT",
      severity_id: "5",
      mnemonics: "IF_UP",
      syslog_msg: "Interface Ethernet1/1 is up",
    }));
    const res = await investigateRouting(
      {
        search: vi.fn().mockResolvedValue({
          rows: nonMatchingRows,
          warnings: [],
          errors: [],
        }),
      },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.capped).toBe(true);
    expect(res.verdictStatus).toBe("unknown");
    expect(res.bannerState).toBe("partial");
  });
});

describe("routing Task 2A.3 multi-source extensions (SC4SNMP, multi-vendor SC4S, sFlow AS-path)", () => {
  it("validates all new sourceKind values fail-closed", () => {
    for (const kind of [
      "syslog",
      "dme",
      "auto",
      "sc4snmp_metrics",
      "sc4snmp_traps",
      "multi_vendor_syslog",
      "sflow_bgp",
      "gnmi_bgp",
      "prometheus_frr",
    ] as const) {
      expect(validateRoutingExtra({ sourceKind: kind })).toEqual({
        sourceKind: kind,
      });
    }
    expect(() =>
      validateRoutingExtra({ sourceKind: "bad_kind" as any }),
    ).toThrow(
      /sc4snmp_metrics.*sc4snmp_traps.*multi_vendor_syslog.*sflow_bgp.*gnmi_bgp.*prometheus_frr/,
    );
  });

  it("builds bounded allowlisted | mstats SPL for sc4snmp_metrics and maps RFC 4273/4750 states with Not covered prefixes", async () => {
    const bgpSpl = buildRoutingSc4snmpBgpSummarySpl({
      index: "netmetrics",
      earliest: EARLIEST,
      latest: NOW,
      filter: { device: "edge-bgp-01.dc1", dst: "198.51.100.10" },
    });
    expect(bgpSpl).toContain("| mstats ");
    expect(bgpSpl).toContain(
      'latest("sc4snmp.BGP4-MIB.bgpPeerState") AS bgpPeerState',
    );
    expect(bgpSpl).toContain(
      'latest("sc4snmp.BGP4-MIB.bgpPeerRemoteAs") AS bgpPeerRemoteAs',
    );
    expect(bgpSpl).toContain("BY host peer_ip");
    expect(bgpSpl).not.toContain("bgpPeerRemoteAddr");
    expect(bgpSpl).not.toMatch(/\bspan=/);
    expect(bgpSpl).toContain("| sort 0 - bgpPeerState | head 257");
    expect(() => assertNoForbiddenFieldsInSpl("routing", bgpSpl)).not.toThrow();

    const ospfSpl = buildRoutingSc4snmpOspfSummarySpl({
      index: "netmetrics",
      earliest: EARLIEST,
      latest: NOW,
      filter: { device: "edge-ospf-01.dc1", dst: "198.51.100.12" },
    });
    expect(ospfSpl).toContain(
      'latest("sc4snmp.OSPF-MIB.ospfNbrState") AS ospfNbrState',
    );
    expect(ospfSpl).toContain("BY host neighbor_ip");
    expect(() =>
      assertNoForbiddenFieldsInSpl("routing", ospfSpl),
    ).not.toThrow();

    // RFC 4273 BGP4-MIB states: 1..5 -> attention (isDown), 6 -> ok
    expect(mapBgpPeerState(1)).toEqual({ label: "Idle", isDown: true });
    expect(mapBgpPeerState(2)).toEqual({ label: "Connect", isDown: true });
    expect(mapBgpPeerState(3)).toEqual({ label: "Active", isDown: true });
    expect(mapBgpPeerState(4)).toEqual({ label: "OpenSent", isDown: true });
    expect(mapBgpPeerState(5)).toEqual({ label: "OpenConfirm", isDown: true });
    expect(mapBgpPeerState(6)).toEqual({ label: "Established", isDown: false });
    expect(mapBgpPeerState(99)).toBeUndefined();

    // RFC 4750 OSPF-MIB states: 1..7 -> attention, 8 -> Full/ok
    expect(mapOspfNbrState(1)).toEqual({ label: "Down", isDown: true });
    expect(mapOspfNbrState(3)).toEqual({ label: "Init", isDown: true });
    expect(mapOspfNbrState(8)).toEqual({ label: "Full", isDown: false });

    const directMetric = normalizeRoutingSc4snmpMetricRow(
      {
        host: "edge-bgp-01.dc1",
        peer_ip: "198.51.100.10",
        bgpPeerState: 6,
        bgpPeerRemoteAs: 65201,
        prefixes_received: 500,
      },
      0,
    )!;
    expect(directMetric).toMatchObject({
      sourceKind: "sc4snmp_metrics",
      protocol: "BGP",
      stateLabel: "Established",
      isDown: false,
      peerAsn: 65201,
    });
    expect(directMetric.prefixesReceived).toBeUndefined();

    const metricRows = readFileSync(
      "fixtures/protocols/routing/sc4snmp_routing_metrics.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const search = vi
      .fn()
      .mockResolvedValueOnce({
        rows: metricRows.filter((r) => r.bgpPeerState !== undefined),
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: metricRows.filter((r) => r.ospfNbrState !== undefined),
        warnings: [],
        errors: [],
      });

    const res = await investigateRouting(
      { search },
      makeRequest({ windowMode: "metrics" }),
      makeConfig([
        makeProfile({
          index: "netmetrics",
          extra: { sourceKind: "sc4snmp_metrics" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(search).toHaveBeenCalledTimes(2);
    expect(res.sourceMode).toBe("sc4snmp_metrics");
    expect(res.rows).toHaveLength(4);
    expect(res.rows.every((r) => r.prefixesReceived === undefined)).toBe(true);
    expect(res.rows.every((r) => r.sourceCoverage === "sc4snmp_metrics")).toBe(
      true,
    );
    const established = res.rows.find((r) => r.peerIp === "198.51.100.10")!;
    expect(established).toMatchObject({
      status: "ok",
      currentState: "Established",
      peerAsn: 65201,
    });
    const active = res.rows.find((r) => r.peerIp === "198.51.100.11")!;
    expect(active).toMatchObject({
      status: "attention",
      isDown: true,
      currentState: "Active",
      peerAsn: 65202,
    });
    for (const row of res.rows) {
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }

    const blockedMetrics = await investigateRouting(
      { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netmetrics",
          extra: { sourceKind: "sc4snmp_metrics" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedMetrics.bannerState).toBe("blocked");
    expect(blockedMetrics.verdictStatus).toBe("unknown");
  });

  it("builds bounded allowlisted SPL for sc4snmp_traps without forbidden fields and preserves Not covered prefixes", async () => {
    const trapSpl = buildRoutingSc4snmpTrapsSearch({
      index: "netops",
      filter: { device: "edge-bgp-01.dc1", dst: "198.51.100.11" },
      maxRows: 256,
    });
    expect(trapSpl).toContain('sourcetype="sc4snmp:traps"');
    expect(trapSpl).toContain('sourcetype="sc4snmp:event"');
    expect(trapSpl).toContain("bgpBackwardTransition");
    expect(trapSpl).toContain("ospfNbrStateChange");
    expect(trapSpl).toContain("| head 257");
    expect(trapSpl).toContain("| table ");
    expect(trapSpl.indexOf("| head 257")).toBeLessThan(
      trapSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("routing", trapSpl),
    ).not.toThrow();
    for (const forbidden of [
      "community",
      "value_raw",
      "varbind_list",
      "_raw",
    ]) {
      expect(trapSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
    }

    const directTrap = normalizeRoutingSc4snmpTrapRow(
      {
        _time: EARLIEST + 90,
        host: "edge-bgp-01.dc1",
        sourcetype: "sc4snmp:traps",
        trap_name: "bgpBackwardTransition",
        peer_ip: "198.51.100.11",
        bgpPeerState: 1,
        prefixes_received: 120,
      },
      0,
    )!;
    expect(directTrap).toMatchObject({
      sourceKind: "sc4snmp_trap",
      protocol: "BGP",
      stateLabel: "Idle",
      isDown: true,
      isTransition: true,
      mnemonic: "bgpBackwardTransition",
    });
    expect(directTrap.prefixesReceived).toBeUndefined();

    const trapRows = readFileSync(
      "fixtures/protocols/routing/sc4snmp_routing_traps.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const search = vi.fn().mockResolvedValue({
      rows: trapRows.map((r) => ({
        ...r,
        community: "public-secret",
        varbind_list: "should-strip",
      })),
      warnings: [],
      errors: [],
    });

    const res = await investigateRouting(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "sc4snmp_traps" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(1);
    expect(res.sourceMode).toBe("sc4snmp_traps");
    expect(res.rows).toHaveLength(3);
    expect(res.rows.every((r) => r.prefixesReceived === undefined)).toBe(true);
    expect(res.rows.every((r) => r.sourceCoverage === "sc4snmp_traps")).toBe(
      true,
    );
    expect(res.timelineEvents).toHaveLength(3);
    const bgpTrapRow = res.rows.find((r) => r.peerIp === "198.51.100.11")!;
    expect(bgpTrapRow).toMatchObject({
      status: "attention",
      isDown: true,
      currentState: "Idle",
      flapCount: 1,
      lastMnemonic: "bgpBackwardTransition",
    });

    const deniedTrap = await investigateRouting(
      { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "sc4snmp_traps" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedTrap.bannerState).toBe("blocked");
    expect(deniedTrap.verdictStatus).toBe("unknown");
  });

  it("delegates multi_vendor_syslog to multiVendorSyslog.ts, filters to routing domains, and leaves prefixes/ASN Not covered", async () => {
    const mvSearches = buildRoutingMultiVendorSearches({
      index: "netops",
      filter: { device: "eos-spine-01.dc1.local" },
      maxRows: 256,
    });
    expect(mvSearches.map((s) => s.family)).toEqual([
      "arista_eos",
      "juniper_junos",
      "pan_system",
      "fortigate_event",
    ]);
    for (const item of mvSearches) {
      expect(item.spl).toContain("| head 257");
      expect(item.spl).toContain("| table ");
      expect(item.spl.indexOf("| head 257")).toBeLessThan(
        item.spl.indexOf("| table "),
      );
      expect(() =>
        assertNoForbiddenFieldsInSpl("routing", item.spl),
      ).not.toThrow();
    }

    const mvRows = readFileSync(
      "fixtures/protocols/routing/multi_vendor_routing_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const normalized = mvRows
      .map((r, i) => normalizeRoutingMultiVendorRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    // Excludes arista CONFIG_E and pan general login; retains 5 routing events
    expect(normalized).toHaveLength(5);
    expect(normalized.every((e) => e.prefixesReceived === undefined)).toBe(
      true,
    );
    expect(normalized.every((e) => e.peerAsn === undefined)).toBe(true);
    expect(
      normalized.find((e) => e.device === "eos-spine-01.dc1.local")?.stateLabel,
    ).toBe("Idle");
    expect(
      normalized.find((e) => e.device === "pa-fw-01.dc1.local")?.stateLabel,
    ).toBe("Down");

    // Non-routing LINEPROTO & PAN device HA failover must be excluded
    expect(
      normalizeRoutingMultiVendorRow(
        {
          _time: EARLIEST + 10,
          host: "eos-spine-01.dc1.local",
          sourcetype: "arista:eos",
          category: "LINEPROTO",
          severity_id: "5",
          mnemonics: "UPDOWN",
          syslog_msg:
            "Line protocol on Interface Ethernet1 changed state to down",
          interface: "Ethernet1",
        },
        0,
      ),
    ).toBeUndefined();
    expect(
      normalizeRoutingMultiVendorRow(
        {
          _time: EARLIEST + 20,
          host: "pa-fw-01.dc1.local",
          sourcetype: "pan:system",
          subtype: "ha",
          category: "HA",
          mnemonics: "ha-state-change",
          syslog_msg: "HA Group 1: state changed from active to passive",
        },
        1,
      ),
    ).toBeUndefined();

    // Dispatch via investigateRouting
    const mvSearch = vi
      .fn()
      .mockResolvedValueOnce({
        rows: [mvRows[0], mvRows[5]],
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: [mvRows[1], mvRows[2]],
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: [mvRows[3], mvRows[6]],
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: [
          {
            ...mvRows[4],
            // FortiGate fallback when mnemonics carries numeric logid across projection
            mnemonics: "0100020301",
          },
        ],
        warnings: [],
        errors: [],
      });

    const mvRes = await investigateRouting(
      { search: mvSearch },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "multi_vendor_syslog" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(mvSearch).toHaveBeenCalledTimes(4);
    expect(mvRes.sourceMode).toBe("multi_vendor_syslog");
    expect(mvRes.rows).toHaveLength(5);
    expect(mvRes.rows.every((r) => r.prefixesReceived === undefined)).toBe(
      true,
    );
    expect(mvRes.rows.every((r) => r.peerAsn === undefined)).toBe(true);
  });

  it("builds allowlisted sflow_bgp SPL, excludes sensitive fields, and marks sFlow-only session health Not covered", async () => {
    const sflowSpl = buildRoutingSflowBgpSearch({
      index: "sflow",
      filter: { device: "192.0.2.21", dst: "192.0.2.1" },
      maxRows: 256,
    });
    expect(sflowSpl).toContain('sourcetype="stream:sflow"');
    expect(sflowSpl).toContain("| head 257");
    expect(sflowSpl).toContain("| table ");
    expect(sflowSpl.indexOf("| head 257")).toBeLessThan(
      sflowSpl.indexOf("| table "),
    );
    for (const field of [
      "exporter_ip",
      "src_ip",
      "dest_ip",
      "as_path",
      "dest_path_as_nums",
      "next_hop_address",
      "bytes",
      "packets",
    ]) {
      expect(sflowSpl).toContain(field);
    }
    for (const forbidden of ["http_url", "src_user", "dest_user", "_raw"]) {
      expect(sflowSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
    }
    expect(() =>
      assertNoForbiddenFieldsInSpl("routing", sflowSpl),
    ).not.toThrow();

    const sflowRows = readFileSync(
      "fixtures/protocols/routing/sflow_bgp_context.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const res = await investigateRouting(
      {
        search: vi.fn().mockResolvedValue({
          rows: sflowRows.map((r) => ({
            ...r,
            http_url: "/should-strip",
            src_user: "alice",
            dest_user: "bob",
          })),
          warnings: [],
          errors: [],
        }),
      },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "sflow",
          extra: { sourceKind: "sflow_bgp" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(res.sourceMode).toBe("sflow_bgp");
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    expect(res.rows).toHaveLength(2);
    for (const row of res.rows) {
      expect(row.status).toBe("not_covered");
      expect(row.stateStatus).toBe("not_covered");
      expect(row.currentState).toBe("Not covered");
      expect(row.prefixesReceived).toBeUndefined();
      expect(row.asPath).toBeTruthy();
      expect(row.nextHopAddress).toBeTruthy();
      expect(row.sflowBytes).toBeGreaterThan(0);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
    expect(
      normalizeRoutingSflowBgpRow(
        {
          _time: EARLIEST + 10,
          host: "stream-fwd-01",
          sourcetype: "stream:netflow",
          exporter_ip: "192.0.2.21",
          next_hop_address: "192.0.2.1",
          as_path: "65200",
        },
        0,
      ),
    ).toBeUndefined();

    const deniedSflow = await investigateRouting(
      { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "sflow",
          extra: { sourceKind: "sflow_bgp" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedSflow.bannerState).toBe("blocked");
    expect(deniedSflow.verdictStatus).toBe("unknown");
  });

  it("fails closed as not_covered for unqualified gnmi_bgp and prometheus_frr without invented searches", async () => {
    for (const kind of ["gnmi_bgp", "prometheus_frr"] as const) {
      const search = vi.fn();
      const res = await investigateRouting(
        { search },
        makeRequest(),
        makeConfig([
          makeProfile({
            index: "otel_metrics",
            extra: { sourceKind: kind },
          }),
        ]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(search).not.toHaveBeenCalled();
      expect(res.verdictStatus).toBe("not_covered");
    }
  });
});
