import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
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
import { readProtocolConfiguration } from "../../shared/runner";
import {
  MOBILITY_SYSLOG_CATEGORIES,
  buildEndpointMobilityAnalysis,
  buildEndpointMobilityFocusFilter,
  buildEndpointMobilityRawEventsUrl,
  buildMobilityAciSearch,
  buildMobilityDmeSearch,
  buildMobilityIpv6NdpSearch,
  buildMobilityNdEndpointsSearch,
  buildMobilitySc4snmpNdpSummarySpl,
  buildMobilityStreamArpSearch,
  buildMobilitySyslogRawTerms,
  buildMobilitySyslogSearch,
  classifyMobilitySyslogEvent,
  expandEndpointMacVariants,
  investigateEndpointMobility,
  isSynthesizedVpcSwitchName,
  normalizeEndpointMobilityRow,
  resolveEndpointMobilityThresholds,
  shortenDeviceLabel,
  summarizeEndpointMobility,
  validateEndpointMobilityExtra,
} from "./adapter";

const NOW = 1800000500;
const EARLIEST = 1800000000;
const STRICT_ROW_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "mobility-dc1",
    source: "protocol_endpoint_mobility",
    lens: "endpoint_mobility",
    scope: "prod:dc1",
    index: "cisco_dc",
    observer: "nd-01",
    validFrom: EARLIEST - 3600,
    validUntil: NOW + 3600,
    ...overrides,
  };
}

function makeConfig(
  profiles: BaseProtocolProfile[],
  fingerprint = "fp-initial",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "endpoint_mobility",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

describe("validateEndpointMobilityExtra (fail-closed profile validation)", () => {
  it("accepts valid extra thresholds and sourceKind and integrates with parseProtocolProfiles", () => {
    expect(validateEndpointMobilityExtra(undefined)).toBeUndefined();
    expect(
      validateEndpointMobilityExtra({
        sourceKind: "nd_endpoints",
        arpSpikeWarnCount: 30,
        macMoveWarnCount: 2,
        portFlapWarnCount: 3,
        anomalyScoreWarn: 65,
      }),
    ).toEqual({
      sourceKind: "nd_endpoints",
      arpSpikeWarnCount: 30,
      macMoveWarnCount: 2,
      portFlapWarnCount: 3,
      anomalyScoreWarn: 65,
    });

    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "mobility-dc1",
            source: "protocol_endpoint_mobility",
            lens: "endpoint_mobility",
            scope: "prod:dc1",
            index: "cisco_dc",
            observer: "nd-01",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: { sourceKind: "stream_arp", arpSpikeWarnCount: 15 },
          },
        ],
      },
      { endpoint_mobility: validateEndpointMobilityExtra },
    );
    expect(resolveEndpointMobilityThresholds(profiles[0])).toEqual({
      sourceKind: "stream_arp",
      arpSpikeWarnCount: 15,
      macMoveWarnCount: 1,
      portFlapWarnCount: 2,
      anomalyScoreWarn: 50,
    });
  });

  it("rejects unknown keys and out-of-range values", () => {
    expect(() => validateEndpointMobilityExtra({ badKey: true })).toThrow(
      /Unsupported endpoint_mobility/,
    );
    expect(() =>
      validateEndpointMobilityExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/sourceKind/);
    expect(() =>
      validateEndpointMobilityExtra({ arpSpikeWarnCount: 0 }),
    ).toThrow(/arpSpikeWarnCount/);
    expect(() =>
      validateEndpointMobilityExtra({ arpSpikeWarnCount: 100001 }),
    ).toThrow(/arpSpikeWarnCount/);
    expect(() =>
      validateEndpointMobilityExtra({ macMoveWarnCount: 1.5 }),
    ).toThrow(/macMoveWarnCount/);
    expect(() =>
      validateEndpointMobilityExtra({ portFlapWarnCount: 1001 }),
    ).toThrow(/portFlapWarnCount/);
    expect(() =>
      validateEndpointMobilityExtra({ anomalyScoreWarn: 0 }),
    ).toThrow(/anomalyScoreWarn/);
    expect(() =>
      validateEndpointMobilityExtra({ anomalyScoreWarn: 101 }),
    ).toThrow(/anomalyScoreWarn/);
  });
});

describe("SPL builders, DME predicates before | head, and sensitive-field guards", () => {
  it("emits bounded allowlisted SPL with class predicates and | head before | table", () => {
    const arpSpl = buildMobilityStreamArpSearch({
      index: "netflow",
      filter: { src: "10.10.20.42", device: "stream-fwd-01", vni: "10100" },
      maxRows: 256,
    });
    expect(arpSpl).toContain('sourcetype="stream:arp"');
    expect(arpSpl.indexOf("| head 257")).toBeLessThan(
      arpSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", arpSpl),
    ).not.toThrow();

    const ndSpl = buildMobilityNdEndpointsSearch({
      index: "cisco_dc",
      filter: { device: "leaf-201", vni: "10100" },
      maxRows: 128,
    });
    expect(ndSpl).toContain('sourcetype="cisco:dc:nd:endpoints"');
    expect(ndSpl.indexOf("| head 129")).toBeLessThan(ndSpl.indexOf("| table "));
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", ndSpl),
    ).not.toThrow();

    const aciSpl = buildMobilityAciSearch({
      index: "cisco_dc",
      filter: { device: "leaf-201" },
      maxRows: 256,
    });
    expect(aciSpl).toContain('component="fvCEp"');
    expect(aciSpl.indexOf('component="fvCEp"')).toBeLessThan(
      aciSpl.indexOf("| head 257"),
    );
    expect(aciSpl.indexOf("| head 257")).toBeLessThan(
      aciSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", aciSpl),
    ).not.toThrow();

    const dmeSpl = buildMobilityDmeSearch({
      index: "cisco_dc",
      filter: { device: "leaf-101" },
      maxRows: 200,
    });
    expect(dmeSpl).toContain('component="epmMacEp"');
    expect(dmeSpl).toContain('component="l2MacAddressEntry"');
    expect(dmeSpl).toContain('dn="sys/eps/*"');
    expect(dmeSpl).toContain('dn="sys/bd/*"');
    expect(dmeSpl.indexOf('component="epmMacEp"')).toBeLessThan(
      dmeSpl.indexOf("| head 201"),
    );
    expect(dmeSpl.indexOf("| head 201")).toBeLessThan(
      dmeSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", dmeSpl),
    ).not.toThrow();

    const syslogSpl = buildMobilitySyslogSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", syslogSpl),
    ).not.toThrow();

    for (const spl of [arpSpl, ndSpl, aciSpl, dmeSpl, syslogSpl]) {
      for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
        expect(spl.toLowerCase()).not.toMatch(new RegExp(`\\b${forbidden}\\b`));
      }
    }
  });

  it("rejects SPL injection in filters and raw-events URL builder", () => {
    expect(() =>
      buildMobilityStreamArpSearch({
        index: "netflow",
        filter: { src: '10.0.0.1" OR "1"="1' },
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);

    const safeUrl = buildEndpointMobilityRawEventsUrl({
      index: "cisco_dc",
      sourcetypes: ["stream:arp", "cisco:dc:nd:endpoints"],
      macs: ["00:50:56:aa:10:40"],
      ips: ["10.20.30.40"],
      switches: ["leaf-201"],
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(safeUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(safeUrl).toContain("sourcetype%3D%22stream%3Aarp%22");

    expect(() =>
      buildEndpointMobilityRawEventsUrl({
        index: "cisco_dc",
        sourcetypes: ["stream:arp"],
        macs: ["bad mac!"],
        ips: [],
        switches: [],
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalizeEndpointMobilityRow & buildEndpointMobilityAnalysis", () => {
  it("detects duplicate IP (2 MACs for 1 IP), MAC move across 2 ports/switches, ARP rate spike, and port flap correlation", () => {
    const arpLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/stream_arp.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const ndLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/nd_endpoints_mobility.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const aciNxosLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/aci_nxos_mobility.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const events = [
      ...arpLines.map((r, i) => ({
        event: normalizeEndpointMobilityRow(r, i)!,
        indexName: "netflow",
      })),
      ...ndLines.map((r, i) => ({
        event: normalizeEndpointMobilityRow(r, 100 + i)!,
        indexName: "cisco_dc",
      })),
      ...aciNxosLines.map((r, i) => ({
        event: normalizeEndpointMobilityRow(r, 200 + i)!,
        indexName: "cisco_dc",
      })),
    ];
    expect(events.every((e) => Boolean(e.event))).toBe(true);

    const analysis = buildEndpointMobilityAnalysis({
      events,
      thresholds: {
        ...resolveEndpointMobilityThresholds(),
        arpSpikeWarnCount: 5,
      },
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["auto"],
    });

    expect(analysis.kpis).toHaveLength(4);
    expect(analysis.kpis.find((k) => k.id === "duplicate-ips")?.value).toBe(
      "2",
    );
    expect(
      Number(analysis.kpis.find((k) => k.id === "mac-moves")?.value),
    ).toBeGreaterThanOrEqual(2);
    expect(analysis.kpis.find((k) => k.id === "arp-spikes")?.value).toBe("1");
    expect(analysis.kpis.find((k) => k.id === "port-flaps")?.value).toBe("2");

    // Duplicate IP 10.10.20.42 across 2 MACs (never claims spoofing)
    const dupRow = analysis.rows.find((r) => r.ips.includes("10.10.20.42"))!;
    expect(dupRow).toBeDefined();
    expect(dupRow.attention).toBe(true);
    expect(dupRow.macs).toContain("00:50:56:aa:00:01");
    expect(dupRow.macs).toContain("00:50:56:aa:00:02");
    expect(dupRow.reasons.join(" ")).toMatch(/Duplicate IP 10\.10\.20\.42/);
    expect(dupRow.reasons.join(" ").toLowerCase()).not.toContain("spoof");

    // ND replacement duplicate IP 10.10.20.13
    const ndDupRow = analysis.rows.find((r) => r.ips.includes("10.10.20.13"))!;
    expect(ndDupRow).toBeDefined();
    expect(ndDupRow.attention).toBe(true);
    expect(ndDupRow.macs).toHaveLength(2);

    // MAC move across leaf-201 eth1/5 -> leaf-202 eth1/8 with port flap correlation on leaf-202 Ethernet1/8
    const moveRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:aa:10:40",
    )!;
    expect(moveRow).toBeDefined();
    expect(moveRow.attention).toBe(true);
    expect(moveRow.moveCount).toBeGreaterThanOrEqual(1);
    expect(moveRow.portFlapCount).toBe(2);
    expect(moveRow.reasons.some((r) => r.includes("MAC moved"))).toBe(true);
    expect(
      moveRow.reasons.some((r) => r.includes("Port flap correlation")),
    ).toBe(true);

    // ARP spike on 00:50:56:aa:00:55 (6 packets >= 5)
    const spikeRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:aa:00:55",
    )!;
    expect(spikeRow).toBeDefined();
    expect(spikeRow.attention).toBe(true);
    expect(spikeRow.arpCount).toBe(6);
    expect(spikeRow.reasons.some((r) => r.includes("ARP rate spike"))).toBe(
      true,
    );

    // Healthy endpoint 02:00:0a:0a:14:0b (10.10.20.11) sorts after flagged rows
    const okRow = analysis.rows.find(
      (r) => r.primaryMac === "02:00:0a:0a:14:0b",
    )!;
    expect(okRow).toBeDefined();
    expect(okRow.attention).toBe(false);
    expect(okRow.status).toBe("ok");

    // Every row ID must match ^[A-Za-z0-9._:/-]{1,128}$ (using __, never ->)
    for (const row of analysis.rows) {
      expect(row.id).toMatch(STRICT_ROW_ID_RE);
      expect(row.id).not.toContain("->");
      const parsed = parseProtocolLink(
        new URLSearchParams({ p_lens: "endpoint_mobility", p_item: row.id }),
      );
      expect(parsed.item).toBe(row.id);
    }

    // Matrix has flagged switches first
    expect(analysis.matrixRows.length).toBeGreaterThan(0);
    expect(analysis.matrixCols.length).toBeGreaterThan(0);
    expect(analysis.timeline.length).toBeGreaterThan(0);
  });

  it("marks uncollected capabilities as not_covered in stream_arp-only mode", () => {
    const arpEvent = normalizeEndpointMobilityRow(
      {
        _time: EARLIEST + 10,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "10.10.20.99",
        sender_mac: "00:50:56:aa:99:01",
        arp_opcode: 1,
        vlan_id: 20,
      },
      0,
    )!;
    const analysis = buildEndpointMobilityAnalysis({
      events: [{ event: arpEvent, indexName: "netflow" }],
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["stream_arp"],
    });
    expect(analysis.kpis.find((k) => k.id === "mac-moves")?.status).toBe(
      "not_covered",
    );
    expect(analysis.kpis.find((k) => k.id === "port-flaps")?.status).toBe(
      "not_covered",
    );
    expect(analysis.rows[0].hasAttachmentCoverage).toBe(false);
    expect(analysis.rows[0].hasMoveCoverage).toBe(false);
    expect(analysis.rows[0].hasFlapCoverage).toBe(false);
    expect(analysis.rows[0].hasArpCoverage).toBe(true);
  });

  it("preserves distinct IPv4 and IPv6 addresses in timeline lane labels without truncation", () => {
    expect(shortenDeviceLabel("10.10.20.42")).toBe("10.10.20.42");
    expect(shortenDeviceLabel("2001:db8:1::10")).toBe("2001:db8:1::10");
    expect(shortenDeviceLabel("leaf1.dc1.example")).toBe("leaf1");

    const rows = [
      {
        _time: EARLIEST + 10,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "10.10.20.42",
        sender_mac: "00:50:56:aa:00:01",
        arp_opcode: 1,
      },
      {
        _time: EARLIEST + 20,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "10.10.20.42",
        sender_mac: "00:50:56:aa:00:02",
        arp_opcode: 2,
      },
      {
        _time: EARLIEST + 30,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "10.10.20.43",
        sender_mac: "00:50:56:aa:00:03",
        arp_opcode: 1,
      },
      {
        _time: EARLIEST + 40,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "10.10.20.43",
        sender_mac: "00:50:56:aa:00:04",
        arp_opcode: 2,
      },
      {
        _time: EARLIEST + 50,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "2001:db8:1::10",
        sender_mac: "00:50:56:aa:00:05",
        arp_opcode: 1,
      },
      {
        _time: EARLIEST + 60,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "2001:db8:1::10",
        sender_mac: "00:50:56:aa:00:06",
        arp_opcode: 2,
      },
      {
        _time: EARLIEST + 70,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "2001:db8:1::20",
        sender_mac: "00:50:56:aa:00:07",
        arp_opcode: 1,
      },
      {
        _time: EARLIEST + 80,
        host: "stream-fwd-01",
        sourcetype: "stream:arp",
        sender_ip: "2001:db8:1::20",
        sender_mac: "00:50:56:aa:00:08",
        arp_opcode: 2,
      },
    ];
    const events = rows.map((r, i) => ({
      event: normalizeEndpointMobilityRow(r, i)!,
      indexName: "netflow",
    }));
    const analysis = buildEndpointMobilityAnalysis({
      events,
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["stream_arp"],
    });
    const lanes = new Set(analysis.timeline.map((t) => t.lane));
    expect(lanes).toContain("10.10.20.42");
    expect(lanes).toContain("10.10.20.43");
    expect(lanes).toContain("2001:db8:1::10");
    expect(lanes).toContain("2001:db8:1::20");
    expect(lanes).not.toContain("10");
  });

  it("keeps MOBILITY_SYSLOG_CATEGORIES aligned between SPL filter and classifier and strips auth/config syslog", async () => {
    const search = vi
      .fn()
      .mockResolvedValue({ rows: [], warnings: [], errors: [] });
    await investigateEndpointMobility(
      { search },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    const spl = String(search.mock.calls[0][0].search);
    for (const cat of MOBILITY_SYSLOG_CATEGORIES) {
      expect(spl).toContain(`"${cat}"`);
      expect(
        classifyMobilitySyslogEvent(cat, "TEST_MNEM", "test", 4),
      ).toBeDefined();
    }
    expect(
      classifyMobilitySyslogEvent("BGP", "ADJCHANGE", "bgp peer", 5),
    ).toBeUndefined();
    expect(spl).not.toContain('"BGP"');

    // Auth & config-change syslog events must be filtered out
    expect(
      normalizeEndpointMobilityRow(
        {
          _time: EARLIEST + 10,
          host: "leaf1.dc1.example",
          sourcetype: "cisco:ios",
          syslog_msg: "%AUTHPRIV-6-LOGIN_SUCCESS: user admin logged in",
        },
        0,
      ),
    ).toBeUndefined();
    expect(
      normalizeEndpointMobilityRow(
        {
          _time: EARLIEST + 20,
          host: "leaf1.dc1.example",
          sourcetype: "cisco:dc:nexus9k:syslog",
          category: "VSHD",
          severity_id: "5",
          mnemonics: "VSHD_SYSLOG_CONFIG_I",
          syslog_msg: "Configured from vty",
        },
        1,
      ),
    ).toBeUndefined();
  });
});

describe("investigateEndpointMobility & summarizeEndpointMobility (Estimate mode, degraded/capped, config recheck)", () => {
  it("checks Stream Estimate mode for arp when stream:arp returns 0 rows", async () => {
    const search = vi
      .fn()
      .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] })
      .mockResolvedValueOnce({
        rows: [{ host: "stream-fwd-01", stream_id: "arp", stats_only: "true" }],
        warnings: [],
        errors: [],
      });
    const result = await investigateEndpointMobility(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          id: "mob-arp",
          index: "netflow",
          extra: { sourceKind: "stream_arp" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(2);
    expect(search.mock.calls[1][0].search).toContain(
      'sourcetype="stream:stats"',
    );
    expect(search.mock.calls[1][0].search).toContain('"arp"');
    expect(result.bannerState).toBe("estimate_only");
    expect(result.verdictStatus).toBe("unknown");
  });

  it("downgrades degraded and capped results truthfully instead of none_observed or ok", async () => {
    const twoProfiles = makeConfig([
      makeProfile({
        id: "mob-arp",
        index: "netflow",
        extra: { sourceKind: "stream_arp" },
      }),
      makeProfile({
        id: "mob-nd",
        index: "cisco_dc",
        extra: { sourceKind: "nd_endpoints" },
      }),
    ]);

    // 1. Blocked + empty -> blocked / unknown
    const blockedEmpty = await investigateEndpointMobility(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      twoProfiles,
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    expect(blockedEmpty.bannerState).toBe("blocked");
    expect(blockedEmpty.verdictStatus).toBe("unknown");

    // 2. Unavailable + empty -> unavailable / unknown
    const unavailEmpty = await investigateEndpointMobility(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new Error("Search dispatch timed out"))
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      twoProfiles,
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    expect(unavailEmpty.bannerState).toBe("unavailable");
    expect(unavailEmpty.verdictStatus).toBe("unknown");

    // 3. Capped + empty -> partial / unknown (never none_observed)
    const cappedEmpty = await investigateEndpointMobility(
      {
        search: vi.fn().mockResolvedValue({
          rows: [],
          warnings: [],
          errors: [],
          truncated: true,
        }),
      },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "nd_endpoints" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    expect(cappedEmpty.bannerState).toBe("partial");
    expect(cappedEmpty.verdictStatus).toBe("unknown");
    expect(cappedEmpty.coverageStatus).toBe("unknown");

    // 4. summarizeEndpointMobility downgrades degraded ok -> attention and none_observed -> unknown
    const summaryCappedOk = await summarizeEndpointMobility(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({
            rows: [
              {
                _time: EARLIEST + 20,
                host: "splunk-hf-01",
                sourcetype: "cisco:dc:nd:endpoints",
                mac: "02:00:0a:0a:14:0b",
                ip: ["10.10.20.11"],
                nodeName: "leaf-101",
                displayInterface: ["eth1/11"],
                modType: "creation",
              },
            ],
            warnings: [],
            errors: [],
          }),
      },
      makeRequest(),
      twoProfiles,
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    expect(summaryCappedOk.status).toBe("attention");

    const summaryBlockedEmpty = await summarizeEndpointMobility(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      twoProfiles,
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    expect(summaryBlockedEmpty.status).toBe("unknown");
  });

  it("strips sensitive fields and detects stale config via protocolConfigClient.readProtocolProfileDocument", async () => {
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "splunk-hf-01",
            sourcetype: "cisco:dc:nd:endpoints",
            mac: "02:00:0a:0a:14:0b",
            ip: ["10.10.20.11"],
            nodeName: "leaf-101",
            displayInterface: ["eth1/11"],
            modType: "creation",
            _raw: "strip-me",
            cookie: "secret",
            payload: "secret",
          },
        ],
        warnings: [],
        errors: [],
      }),
    };

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ extra: { sourceKind: "nd_endpoints" } })],
      });

    try {
      const config = await readProtocolConfiguration({
        endpoint_mobility: validateEndpointMobilityExtra,
      });
      const okSummary = await summarizeEndpointMobility(
        client,
        makeRequest(),
        config,
        new AbortController().signal,
      );
      expect(okSummary.status).toBe("ok");

      // Mutate profile document so fingerprint mismatches -> stale_config
      spy.mockResolvedValueOnce({
        version: 1,
        profiles: [
          makeProfile({
            index: "other_idx",
            extra: { sourceKind: "nd_endpoints" },
          }),
        ],
      });
      const stale = await investigateEndpointMobility(
        client,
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

  it("marks Duplicate IPs KPI as none_observed when endpoints have no IP fields and omits uncovered claims from clean verdict", async () => {
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: String(EARLIEST + 120),
            host: "nd-1",
            sourcetype: "cisco:dc:nd:endpoints",
            mac: "00:50:56:aa:00:01",
            switchName: "leaf1",
            interfaceName: "Eth1/1",
            vlan: "100",
          },
        ],
        truncated: false,
        warnings: [],
        errors: [],
      }),
    };
    const res = await investigateEndpointMobility(
      client,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "nd_endpoints" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    const dupKpi = res.kpis.find((k) => k.id === "duplicate-ips");
    expect(dupKpi?.value).toBe("None observed");
    expect(dupKpi?.status).toBe("none_observed");
    expect(res.verdict).toContain("no endpoint IPs reported");
    expect(res.verdict).toContain("ARP spikes");
    expect(res.verdict).toContain("not covered");
  });
});

describe("buildEndpointMobilityFocusFilter (M2 pivot construction)", () => {
  it("pivots on the conflict IP and omits device for duplicate-IP conflict groups", () => {
    const events = [
      {
        event: normalizeEndpointMobilityRow(
          {
            _time: EARLIEST + 10,
            host: "leaf-101",
            sourcetype: "stream:arp",
            sender_ip: "10.10.20.42",
            sender_mac: "00:50:56:aa:00:01",
            arp_opcode: 1,
            vlan_id: 20,
          },
          0,
        )!,
        indexName: "netflow",
      },
      {
        event: normalizeEndpointMobilityRow(
          {
            _time: EARLIEST + 20,
            host: "leaf-101",
            sourcetype: "stream:arp",
            sender_ip: "10.10.20.42",
            sender_mac: "00:50:56:aa:00:02",
            arp_opcode: 2,
            vlan_id: 20,
          },
          1,
        )!,
        indexName: "netflow",
      },
    ];
    const analysis = buildEndpointMobilityAnalysis({
      events,
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["stream_arp"],
    });
    const dupRow = analysis.rows[0];
    expect(dupRow.primaryMac).toBe("00:50:56:aa:00:01");
    expect(dupRow.switches).toEqual(["leaf-101"]);

    // Focusing one MAC or pinning device would drop the second MAC / other switches
    expect(buildEndpointMobilityFocusFilter(dupRow)).toEqual({
      src: "10.10.20.42",
    });
  });

  it("omits device for MAC moves across leaves so prior leaves stay in scope", () => {
    const events = [
      {
        event: normalizeEndpointMobilityRow(
          {
            _time: EARLIEST + 10,
            host: "splunk-hf-01",
            sourcetype: "cisco:dc:nd:endpoints",
            mac: "00:50:56:aa:10:40",
            ip: ["10.20.30.40"],
            nodeName: "leaf-201",
            displayInterface: ["eth1/5"],
            encap: "vlan-1040",
            modType: "creation",
          },
          0,
        )!,
        indexName: "cisco_dc",
      },
      {
        event: normalizeEndpointMobilityRow(
          {
            _time: EARLIEST + 90,
            host: "splunk-hf-01",
            sourcetype: "cisco:dc:nd:endpoints",
            mac: "00:50:56:aa:10:40",
            ip: ["10.20.30.40"],
            nodeName: "leaf-202",
            displayInterface: ["eth1/8"],
            encap: "vlan-1040",
            modType: "move",
          },
          1,
        )!,
        indexName: "cisco_dc",
      },
    ];
    const analysis = buildEndpointMobilityAnalysis({
      events,
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["nd_endpoints"],
    });
    const moveRow = analysis.rows[0];
    expect(moveRow.switches).toEqual(["leaf-202", "leaf-201"]);
    expect(moveRow.moveCount).toBeGreaterThanOrEqual(1);
    expect(buildEndpointMobilityFocusFilter(moveRow)).toEqual({
      src: "00:50:56:aa:10:40",
    });
  });

  it("omits synthesized ACI vPC pair switch names like leaf-101-102 while keeping single real switches", () => {
    expect(isSynthesizedVpcSwitchName("leaf-101-102")).toBe(true);
    expect(isSynthesizedVpcSwitchName("leaf-101")).toBe(false);

    const vpcEvent = normalizeEndpointMobilityRow(
      {
        _time: EARLIEST + 30,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:aci:stats",
        component: "fvCEp",
        dn: "uni/tn-shop/ap-orders/epg-db/cep-00:50:56:AA:40:10",
        mac: "00:50:56:AA:40:10",
        ip: "10.10.40.10",
        tDn: "topology/pod-1/protpaths-101-102/pathep-[vpc-pg]",
        encap: "vlan-1040",
      },
      0,
    )!;
    const singleLeafEvent = normalizeEndpointMobilityRow(
      {
        _time: EARLIEST + 40,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:aci:stats",
        component: "fvCEp",
        dn: "uni/tn-shop/ap-orders/epg-db/cep-00:50:56:AA:40:11",
        mac: "00:50:56:AA:40:11",
        ip: "10.10.40.11",
        tDn: "topology/pod-1/paths-101/pathep-[eth1/1]",
        encap: "vlan-1040",
      },
      1,
    )!;

    const analysis = buildEndpointMobilityAnalysis({
      events: [
        { event: vpcEvent, indexName: "cisco_dc" },
        { event: singleLeafEvent, indexName: "cisco_dc" },
      ],
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["aci_fvcep"],
    });
    const vpcRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:aa:40:10",
    )!;
    const singleRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:aa:40:11",
    )!;

    expect(vpcRow.switches).toEqual(["leaf-101-102"]);
    expect(buildEndpointMobilityFocusFilter(vpcRow)).toEqual({
      src: "00:50:56:aa:40:10",
    });
    expect(buildEndpointMobilityFocusFilter(singleRow)).toEqual({
      src: "00:50:56:aa:40:11",
      device: "leaf-101",
    });
  });

  it("handles unmatched port-flap rows safely without emitting space-containing src", () => {
    const flapEvent = normalizeEndpointMobilityRow(
      {
        _time: EARLIEST + 50,
        host: "leaf-202",
        sourcetype: "cisco:ios",
        interface: "Ethernet1/8",
        syslog_msg:
          "%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/8 is down",
      },
      0,
    )!;
    const analysis = buildEndpointMobilityAnalysis({
      events: [{ event: flapEvent, indexName: "cisco_dc" }],
      thresholds: resolveEndpointMobilityThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["syslog"],
    });
    expect(buildEndpointMobilityFocusFilter(analysis.rows[0])).toEqual({
      device: "leaf-202",
    });
  });
});

describe("buildMobilitySyslogRawTerms & syslog pre-head endpoint filtering (M6)", () => {
  it("expands MACs into colon, hyphen, and Cisco dotted lowercase notations before | head", () => {
    expect(buildMobilitySyslogRawTerms({ src: "00:50:56:AA:10:40" })).toEqual([
      "00:50:56:AA:10:40",
      "00:50:56:aa:10:40",
      "00-50-56-aa-10-40",
      "0050.56aa.1040",
    ]);
    expect(buildMobilitySyslogRawTerms({ src: "0050.56aa.1040" })).toEqual([
      "0050.56aa.1040",
      "00:50:56:aa:10:40",
      "00-50-56-aa-10-40",
    ]);
    expect(buildMobilitySyslogRawTerms({ src: "10.10.20.42" })).toEqual([
      "10.10.20.42",
    ]);

    const spl = buildMobilitySyslogSearch({
      index: "cisco_dc",
      rawTerms: buildMobilitySyslogRawTerms({ src: "00:50:56:aa:10:40" }),
      maxRows: 256,
    });
    expect(spl).toContain(
      '("00:50:56:aa:10:40" OR "00-50-56-aa-10-40" OR "0050.56aa.1040")',
    );
    expect(spl.indexOf('"0050.56aa.1040"')).toBeLessThan(
      spl.indexOf("| head 257"),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", spl),
    ).not.toThrow();
  });

  it("passes rawTerms before | head in investigateEndpointMobility syslog branch and keeps client-side check", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 30,
          host: "leaf-202",
          sourcetype: "cisco:ios",
          syslog_msg:
            "%L2FM-4-L2FM_MAC_MOVE: Mac 0050.56aa.1040 in vlan 1040 has moved from Eth1/5 to Eth1/8",
        },
        {
          _time: EARLIEST + 35,
          host: "leaf-202",
          sourcetype: "cisco:ios",
          syslog_msg:
            "%L2FM-4-L2FM_MAC_MOVE: Mac 0050.56aa.9999 in vlan 1040 has moved from Eth1/1 to Eth1/2",
        },
      ],
      warnings: [],
      errors: [],
    });

    const result = await investigateEndpointMobility(
      { search },
      makeRequest({ filter: { src: "00:50:56:aa:10:40" } }),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    const spl = String(search.mock.calls[0][0].search);
    expect(spl).toContain(
      '("00:50:56:aa:10:40" OR "00-50-56-aa-10-40" OR "0050.56aa.1040")',
    );
    expect(spl.indexOf('"0050.56aa.1040"')).toBeLessThan(
      spl.indexOf("| head 257"),
    );
    // Client-side matchesEntityFilter still excludes unrelated rows
    expect(result.rows).toHaveLength(1);
    expect(result.rows[0].primaryMac).toBe("00:50:56:aa:10:40");
  });

  it("matches Cisco dotted filter against colon-formatted syslog MACs in client-side check", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 40,
          host: "leaf-101",
          sourcetype: "cisco:dc:nexus9k:syslog",
          category: "ARP",
          severity_id: "3",
          mnemonics: "DUP_V4_ADDR",
          interface: "Ethernet1/11",
          syslog_msg:
            "Duplicate IP 10.10.20.42 on vlan 20 between 00:50:56:aa:00:01 and 00:50:56:aa:00:02",
        },
      ],
      warnings: [],
      errors: [],
    });

    const result = await investigateEndpointMobility(
      { search },
      makeRequest({ filter: { src: "0050.56aa.0002" } }),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    const spl = String(search.mock.calls[0][0].search);
    expect(spl).toContain(
      '("0050.56aa.0002" OR "00:50:56:aa:00:02" OR "00-50-56-aa-00-02")',
    );
    expect(result.rows).toHaveLength(1);
    expect(result.rows[0].macs).toContain("00:50:56:aa:00:02");
  });
});

describe("Task 2D.3: IPv6 NDP, RA Guard, and SC4SNMP IP-MIB neighbor table", () => {
  it("validates ipv6_ndp and sc4snmp_ndp sourceKinds and rejects unknown keys", () => {
    expect(validateEndpointMobilityExtra({ sourceKind: "ipv6_ndp" })).toEqual({
      sourceKind: "ipv6_ndp",
    });
    expect(
      validateEndpointMobilityExtra({
        sourceKind: "sc4snmp_ndp",
        arpSpikeWarnCount: 10,
      }),
    ).toEqual({
      sourceKind: "sc4snmp_ndp",
      arpSpikeWarnCount: 10,
    });
    expect(() =>
      validateEndpointMobilityExtra({
        sourceKind: "ipv6_ndp",
        unknownFlag: true,
      }),
    ).toThrow(/Unsupported endpoint_mobility/);
  });

  it("emits bounded allowlisted SPL for stream:icmp NDP and | mstats SPL for sc4snmp_ndp", () => {
    const ndpSpl = buildMobilityIpv6NdpSearch({
      index: "netflow",
      filter: { src: "2001:db8:20::42", device: "leaf-201", vni: "10100" },
      maxRows: 256,
    });
    expect(ndpSpl).toContain('sourcetype="stream:icmp"');
    expect(ndpSpl).toContain("type IN (133, 134, 135, 136, 137)");
    expect(ndpSpl.indexOf("| head 257")).toBeLessThan(
      ndpSpl.indexOf("| eval "),
    );
    expect(ndpSpl.indexOf("| eval ")).toBeLessThan(ndpSpl.indexOf("| table "));
    const tablePart = ndpSpl.slice(ndpSpl.indexOf("| table "));
    expect(tablePart).toContain("ndp_type");
    expect(tablePart).toContain("icmpv6_type");
    expect(tablePart).toContain("ra_guard");
    expect(tablePart).toContain("neighbor");
    expect(tablePart).not.toMatch(/\btype_string\b/);
    expect(() =>
      assertNoForbiddenFieldsInSpl("endpoint_mobility", ndpSpl),
    ).not.toThrow();

    const mstatsSpl = buildMobilitySc4snmpNdpSummarySpl({
      index: "net_metrics",
      earliest: EARLIEST,
      latest: NOW,
      filter: { device: "leaf-101.dc1.example", iface: "Vlan20" },
      maxRows: 256,
    });
    expect(mstatsSpl).toContain("| mstats");
    expect(mstatsSpl).toContain(
      'latest("sc4snmp.IP-MIB.ipNetToPhysicalType") AS ipNetToPhysicalType',
    );
    expect(mstatsSpl).toContain(
      "BY host neighbor interface ipNetToPhysicalPhysAddress ipNetToPhysicalNetAddress",
    );
    expect(mstatsSpl).toContain("BY host neighbor interface");
    expect(mstatsSpl).toContain("host=");
    expect(mstatsSpl).toContain("interface=");
  });

  it("detects IPv6 NDP duplicate IPv6, RA Guard violation, ICMPv6 NS/NA spike, and isolates row IDs from ARP", () => {
    const arpLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/stream_arp.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const ndpLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/ipv6_ndp.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const events = [
      ...arpLines.map((r, i) => ({
        event: normalizeEndpointMobilityRow(r, i)!,
        indexName: "netflow",
      })),
      ...ndpLines.map((r, i) => ({
        event: normalizeEndpointMobilityRow(r, 100 + i)!,
        indexName: "netflow",
      })),
    ];
    expect(events.every((e) => Boolean(e.event))).toBe(true);

    const analysis = buildEndpointMobilityAnalysis({
      events,
      thresholds: {
        ...resolveEndpointMobilityThresholds(),
        arpSpikeWarnCount: 5,
      },
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_endpoint_mobility", state: "complete" }],
      capped: false,
      activeSourceKinds: ["stream_arp", "ipv6_ndp"],
    });

    const dupV6 = analysis.rows.find((r) => r.ips.includes("2001:db8:20::42"))!;
    expect(dupV6).toBeDefined();
    expect(dupV6.attention).toBe(true);
    expect(dupV6.sourceKind).toBe("ipv6_ndp");
    expect(dupV6.macs).toEqual(["00:50:56:bb:00:01", "00:50:56:bb:00:02"]);
    expect(dupV6.reasons.join(" ")).toMatch(/Duplicate IPv6 2001:db8:20::42/);
    expect(dupV6.id).toMatch(/^ndp_ip__/);

    const raGuardRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:bb:00:66",
    )!;
    expect(raGuardRow).toBeDefined();
    expect(raGuardRow.attention).toBe(true);
    expect(raGuardRow.raGuardViolationCount).toBe(1);
    expect(
      raGuardRow.reasons.some((r) => r.includes("RA Guard violation")),
    ).toBe(true);

    const ndpSpikeRow = analysis.rows.find(
      (r) => r.primaryMac === "00:50:56:bb:00:55",
    )!;
    expect(ndpSpikeRow).toBeDefined();
    expect(ndpSpikeRow.attention).toBe(true);
    expect(ndpSpikeRow.ndpNsNaCount).toBe(5);
    expect(
      ndpSpikeRow.reasons.some((r) => r.includes("ICMPv6 NS/NA rate spike")),
    ).toBe(true);

    // Dual-stack steady MAC 02:00:0a:0a:14:0b produces distinct ARP vs NDP row IDs (never collides)
    const dualMacRows = analysis.rows.filter(
      (r) => r.primaryMac === "02:00:0a:0a:14:0b",
    );
    expect(dualMacRows).toHaveLength(2);
    expect(new Set(dualMacRows.map((r) => r.id)).size).toBe(2);
    expect(dualMacRows.map((r) => r.id).sort()).toEqual([
      "mac__02:00:0a:0a:14:0b",
      "ndp_mac__02:00:0a:0a:14:0b",
    ]);

    for (const row of analysis.rows) {
      expect(row.id).toMatch(STRICT_ROW_ID_RE);
      expect(row.id).not.toContain("->");
      const parsed = parseProtocolLink(
        new URLSearchParams({ p_lens: "endpoint_mobility", p_item: row.id }),
      );
      expect(parsed.item).toBe(row.id);
    }
  });

  it("marks missing NDP fields as Not covered and never claims no IPv6 endpoints", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 20,
          host: "stream-fwd-01",
          sourcetype: "stream:icmp",
          src_ip: "2001:db8:20::10",
          src_mac: "00:50:56:bb:00:10",
        },
      ],
      warnings: [],
      errors: [],
    });

    const result = await investigateEndpointMobility(
      { search },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "ipv6_ndp" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(result.verdictStatus).toBe("not_covered");
    expect(result.coverageStatus).toBe("not_covered");
    expect(result.coverageLabel).toBe("Not covered");
    expect(result.verdict.toLowerCase()).not.toContain("no ipv6 endpoints");
    expect(result.kpis.find((k) => k.id === "ndp-spikes")?.status).toBe(
      "not_covered",
    );
    expect(result.kpis.find((k) => k.id === "ra-guard")?.status).toBe(
      "not_covered",
    );
  });

  it("treats sc4snmp_ndp IP-MIB neighbor table as context only (table presence != duplicate) and keeps it opt-in", async () => {
    const sc4snmpLines = readFileSync(
      "fixtures/protocols/endpoint_mobility/sc4snmp_ndp.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    // Even if two hosts report the same IP/MAC or same IP across metrics rows, table presence != duplicate
    const sc4snmpSearch = vi.fn().mockResolvedValue({
      rows: [
        ...sc4snmpLines,
        {
          host: "leaf-102.dc1.example",
          neighbor: "2001:db8:20::42",
          interface: "Vlan20",
          ipNetToPhysicalPhysAddress: "00:50:56:bb:00:02",
          ipNetToPhysicalNetAddress: "2001:db8:20::42",
        },
      ],
      warnings: [],
      errors: [],
    });

    const sc4Result = await investigateEndpointMobility(
      { search: sc4snmpSearch },
      makeRequest({ windowMode: "metrics" }),
      makeConfig([
        makeProfile({
          id: "mob-sc4snmp",
          index: "net_metrics",
          extra: { sourceKind: "sc4snmp_ndp" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(sc4snmpSearch).toHaveBeenCalledTimes(1);
    expect(String(sc4snmpSearch.mock.calls[0][0].search)).toContain("| mstats");
    expect(sc4Result.rows).toHaveLength(3);
    expect(sc4Result.rows.every((r) => r.sourceKind === "sc4snmp_ndp")).toBe(
      true,
    );
    expect(sc4Result.rows.every((r) => !r.attention && r.status === "ok")).toBe(
      true,
    );
    expect(sc4Result.rows.every((r) => r.id.startsWith("sc4snmp_ndp__"))).toBe(
      true,
    );
    expect(sc4Result.kpis.find((k) => k.id === "duplicate-ips")?.status).toBe(
      "not_covered",
    );

    // auto runs stream_arp + ipv6_ndp + nd_endpoints + aci_fvcep + dme + syslog (6 searches), NEVER sc4snmp_ndp
    const autoSearch = vi
      .fn()
      .mockResolvedValue({ rows: [], warnings: [], errors: [] });
    await investigateEndpointMobility(
      { search: autoSearch },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "auto" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );
    const autoSpls = autoSearch.mock.calls.map((c) => String(c[0].search));
    expect(autoSpls.some((s) => s.includes('sourcetype="stream:icmp"'))).toBe(
      true,
    );
    expect(autoSpls.some((s) => s.includes("| mstats"))).toBe(false);
  });

  it("maps blocked ipv6_ndp search to blocked/unknown and rechecks config fingerprint", async () => {
    const blockedRes = await investigateEndpointMobility(
      {
        search: vi.fn().mockRejectedValueOnce(new SearchAccessDeniedError()),
      },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "ipv6_ndp" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedRes.bannerState).toBe("blocked");
    expect(blockedRes.verdictStatus).toBe("unknown");

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ extra: { sourceKind: "ipv6_ndp" } })],
      });
    try {
      const config = await readProtocolConfiguration({
        endpoint_mobility: validateEndpointMobilityExtra,
      });
      const okRes = await investigateEndpointMobility(
        {
          search: vi.fn().mockResolvedValue({
            rows: [
              {
                _time: EARLIEST + 10,
                host: "leaf-201",
                sourcetype: "stream:icmp",
                src_ip: "fe80::66",
                src_mac: "00:50:56:bb:00:66",
                ndp_type: "RA",
                icmpv6_type: 134,
                ra_guard: "dropped",
              },
            ],
            warnings: [],
            errors: [],
          }),
        },
        makeRequest(),
        config,
        new AbortController().signal,
      );
      expect(spy).toHaveBeenCalled();
      expect(okRes.verdictStatus).toBe("attention");
      expect(okRes.rows[0].sourceKind).toBe("ipv6_ndp");
    } finally {
      spy.mockRestore();
    }
  });
});

describe("bidirectional p_bidir filtering & cross-source MAC notation expansion", () => {
  it("keeps non-bidirectional SPL unchanged and emits both directions when bidirectional is true", () => {
    // Non-bidirectional: src-only stays directional
    const nonBidirArp = buildMobilityStreamArpSearch({
      index: "netflow",
      filter: { src: "10.10.20.42" },
      maxRows: 256,
    });
    expect(nonBidirArp).toContain(
      '(src_ip="10.10.20.42" OR sender_ip="10.10.20.42" OR src_mac="10.10.20.42" OR sender_mac="10.10.20.42")',
    );
    expect(nonBidirArp).not.toContain('dest_ip="10.10.20.42"');
    expect(nonBidirArp).not.toContain('target_ip="10.10.20.42"');

    // Bidirectional single endpoint: matches either direction before | head
    const bidirSingleArp = buildMobilityStreamArpSearch({
      index: "netflow",
      filter: { src: "10.10.20.42", bidirectional: true },
      maxRows: 256,
    });
    expect(bidirSingleArp).toContain('sender_ip="10.10.20.42"');
    expect(bidirSingleArp).toContain('dest_ip="10.10.20.42"');
    expect(bidirSingleArp).toContain('target_ip="10.10.20.42"');
    expect(bidirSingleArp).toContain('dest_mac="10.10.20.42"');
    expect(bidirSingleArp).toContain('target_mac="10.10.20.42"');
    expect(bidirSingleArp.indexOf('target_mac="10.10.20.42"')).toBeLessThan(
      bidirSingleArp.indexOf("| head 257"),
    );

    // Bidirectional pair: emits both (src->dst) and (dst->src) before | head
    const bidirPairArp = buildMobilityStreamArpSearch({
      index: "netflow",
      filter: { src: "10.10.20.42", dst: "10.10.20.1", bidirectional: true },
      maxRows: 256,
    });
    expect(bidirPairArp).toContain(") AND (");
    expect(bidirPairArp).toContain(") OR (");
    expect(bidirPairArp).toContain(
      '(src_ip="10.10.20.42" OR sender_ip="10.10.20.42" OR src_mac="10.10.20.42" OR sender_mac="10.10.20.42") AND (dest_ip="10.10.20.1"',
    );
    expect(bidirPairArp).toContain(
      '(src_ip="10.10.20.1" OR sender_ip="10.10.20.1" OR src_mac="10.10.20.1" OR sender_mac="10.10.20.1") AND (dest_ip="10.10.20.42"',
    );
    expect(bidirPairArp.indexOf('target_mac="10.10.20.42"')).toBeLessThan(
      bidirPairArp.indexOf("| head 257"),
    );

    // IPv6 NDP: non-bidirectional vs bidirectional single & pair
    const nonBidirNdp = buildMobilityIpv6NdpSearch({
      index: "netflow",
      filter: { src: "2001:db8:20::42" },
      maxRows: 256,
    });
    expect(nonBidirNdp).toContain(
      '(src_ip="2001:db8:20::42" OR src_mac="2001:db8:20::42" OR neighbor="2001:db8:20::42")',
    );
    expect(nonBidirNdp).not.toContain('dest_ip="2001:db8:20::42"');

    const bidirNdp = buildMobilityIpv6NdpSearch({
      index: "netflow",
      filter: {
        src: "2001:db8:20::42",
        dst: "2001:db8:20::1",
        bidirectional: true,
      },
      maxRows: 256,
    });
    expect(bidirNdp).toContain(
      '(src_ip="2001:db8:20::42" OR src_mac="2001:db8:20::42" OR neighbor="2001:db8:20::42") AND (dest_ip="2001:db8:20::1"',
    );
    expect(bidirNdp).toContain(
      '(src_ip="2001:db8:20::1" OR src_mac="2001:db8:20::1" OR neighbor="2001:db8:20::1") AND (dest_ip="2001:db8:20::42"',
    );
    expect(bidirNdp.indexOf('dest_mac="2001:db8:20::42"')).toBeLessThan(
      bidirNdp.indexOf("| head 257"),
    );

    // ND endpoints, ACI fvCEp, NX-OS DME bidirectional pair & dst->endpointId
    const bidirNd = buildMobilityNdEndpointsSearch({
      index: "cisco_dc",
      filter: { dst: "314201563", bidirectional: true },
      maxRows: 256,
    });
    expect(bidirNd).toContain('endpointId="314201563"');

    const bidirAci = buildMobilityAciSearch({
      index: "cisco_dc",
      filter: { src: "10.20.30.40", dst: "10.20.30.1", bidirectional: true },
      maxRows: 256,
    });
    expect(bidirAci).toContain(
      '(ip="10.20.30.40" OR addr="10.20.30.40" OR mac="10.20.30.40") AND (ip="10.20.30.1"',
    );
    expect(bidirAci).toContain(
      '(ip="10.20.30.1" OR addr="10.20.30.1" OR mac="10.20.30.1") AND (ip="10.20.30.40"',
    );

    const bidirDme = buildMobilityDmeSearch({
      index: "cisco_dc",
      filter: { src: "10.10.30.10", dst: "10.10.30.1", bidirectional: true },
      earliest: EARLIEST,
      latest: NOW,
      maxRows: 256,
    });
    expect(bidirDme).toContain(
      '(mac="10.10.30.10" OR ip="10.10.30.10" OR addr="10.10.30.10" OR Row_info.mac="10.10.30.10" OR Row_info.ip="10.10.30.10" OR Row_info.addr="10.10.30.10") AND (mac="10.10.30.1"',
    );
    expect(bidirDme).toContain(
      '(mac="10.10.30.1" OR ip="10.10.30.1" OR addr="10.10.30.1" OR Row_info.mac="10.10.30.1" OR Row_info.ip="10.10.30.1" OR Row_info.addr="10.10.30.1") AND (mac="10.10.30.10"',
    );
    expect(bidirDme).toContain("_index_earliest=");
    expect(bidirDme).toContain("| dedup _dk_host _dk_comp _dk_dn");
    expect(bidirDme).toContain("_pre_dedup_count");

    for (const spl of [
      nonBidirArp,
      bidirSingleArp,
      bidirPairArp,
      nonBidirNdp,
      bidirNdp,
      bidirNd,
      bidirAci,
      bidirDme,
    ]) {
      expect(() =>
        assertNoForbiddenFieldsInSpl("endpoint_mobility", spl),
      ).not.toThrow();
    }
  });

  it("includes both directions in raw-events drill-in URL only when bidirectional is true", () => {
    const dirUrl = buildEndpointMobilityRawEventsUrl({
      index: "netflow",
      sourcetypes: ["stream:arp"],
      macs: ["00:50:56:aa:10:40"],
      ips: ["10.20.30.40"],
      switches: ["leaf-201"],
      earliest: EARLIEST,
      latest: NOW,
    });
    const dirQuery = new URL(dirUrl, "https://splunk.local").searchParams.get(
      "q",
    )!;
    expect(dirQuery).toContain('sender_mac="00:50:56:aa:10:40"');
    expect(dirQuery).toContain('sender_ip="10.20.30.40"');
    expect(dirQuery).not.toContain("dest_mac=");
    expect(dirQuery).not.toContain("target_mac=");
    expect(dirQuery).not.toContain("dest_ip=");
    expect(dirQuery).not.toContain("target_ip=");

    const bidirUrl = buildEndpointMobilityRawEventsUrl({
      index: "netflow",
      sourcetypes: ["stream:arp"],
      macs: ["00:50:56:aa:10:40"],
      ips: ["10.20.30.40"],
      switches: ["leaf-201"],
      earliest: EARLIEST,
      latest: NOW,
      bidirectional: true,
    });
    const bidirQuery = new URL(
      bidirUrl,
      "https://splunk.local",
    ).searchParams.get("q")!;
    expect(bidirQuery).toContain('dest_mac="00:50:56:aa:10:40"');
    expect(bidirQuery).toContain('target_mac="00:50:56:aa:10:40"');
    expect(bidirQuery).toContain('dest_ip="10.20.30.40"');
    expect(bidirQuery).toContain('target_ip="10.20.30.40"');
    expect(bidirQuery).toContain('mac="0050.56AA.1040"');
  });

  it("expands MAC notations (colon, hyphen, Cisco dotted, upper/lower) across all mobility sources without misclassifying IPv6", () => {
    expect(expandEndpointMacVariants("0050.56aa.1040")).toEqual([
      "00:50:56:aa:10:40",
      "00:50:56:AA:10:40",
      "00-50-56-aa-10-40",
      "00-50-56-AA-10-40",
      "0050.56aa.1040",
      "0050.56AA.1040",
    ]);
    expect(expandEndpointMacVariants("10.10.20.42")).toEqual([]);
    expect(expandEndpointMacVariants("::ffff:10.1.2.3")).toEqual([]);
    expect(expandEndpointMacVariants("fe80::1234:5678")).toEqual([]);
    expect(buildMobilitySyslogRawTerms({ src: "fe80::1234:5678" })).toEqual([
      "fe80::1234:5678",
    ]);

    const expectedVariants = [
      "00:50:56:aa:10:40",
      "00:50:56:AA:10:40",
      "00-50-56-aa-10-40",
      "00-50-56-AA-10-40",
      "0050.56aa.1040",
      "0050.56AA.1040",
    ];

    for (const inputNotation of [
      "00:50:56:aa:10:40",
      "00:50:56:AA:10:40",
      "00-50-56-aa-10-40",
      "0050.56aa.1040",
    ]) {
      const builders = [
        buildMobilityStreamArpSearch({
          index: "netflow",
          filter: { src: inputNotation },
          maxRows: 256,
        }),
        buildMobilityIpv6NdpSearch({
          index: "netflow",
          filter: { src: inputNotation },
          maxRows: 256,
        }),
        buildMobilityNdEndpointsSearch({
          index: "cisco_dc",
          filter: { src: inputNotation },
          maxRows: 256,
        }),
        buildMobilityAciSearch({
          index: "cisco_dc",
          filter: { src: inputNotation },
          maxRows: 256,
        }),
        buildMobilityDmeSearch({
          index: "cisco_dc",
          filter: { src: inputNotation },
          maxRows: 256,
        }),
      ];

      for (const spl of builders) {
        const headIdx = spl.indexOf("| head 257");
        expect(headIdx).toBeGreaterThan(-1);
        for (const variant of expectedVariants) {
          expect(spl).toContain(`"${variant}"`);
          expect(spl.indexOf(`"${variant}"`)).toBeLessThan(headIdx);
        }
        expect(() =>
          assertNoForbiddenFieldsInSpl("endpoint_mobility", spl),
        ).not.toThrow();
      }
    }
  });

  it("supports LEADING_COLON_IPV6 and rejects injection attempts in directional, bidirectional, and MAC paths", () => {
    for (const ipv6 of ["::ffff:10.1.2.3", "::1"]) {
      const spls = [
        buildMobilityStreamArpSearch({
          index: "netflow",
          filter: { src: ipv6, bidirectional: true },
          maxRows: 256,
        }),
        buildMobilityIpv6NdpSearch({
          index: "netflow",
          filter: { src: ipv6, bidirectional: true },
          maxRows: 256,
        }),
        buildMobilityNdEndpointsSearch({
          index: "cisco_dc",
          filter: { src: ipv6 },
          maxRows: 256,
        }),
        buildMobilityAciSearch({
          index: "cisco_dc",
          filter: { src: ipv6 },
          maxRows: 256,
        }),
        buildMobilityDmeSearch({
          index: "cisco_dc",
          filter: { src: ipv6 },
          maxRows: 256,
        }),
      ];
      for (const spl of spls) {
        expect(spl).toContain(`"${ipv6}"`);
      }
      const url = buildEndpointMobilityRawEventsUrl({
        index: "netflow",
        sourcetypes: ["stream:icmp"],
        macs: [],
        ips: [ipv6],
        switches: [],
        earliest: EARLIEST,
        latest: NOW,
        bidirectional: true,
      });
      expect(
        new URL(url, "https://splunk.local").searchParams.get("q"),
      ).toContain(`dest_ip="${ipv6}"`);
    }

    for (const bad of [
      '00:50:56:aa:10:40" OR "1"="1',
      "bad mac!",
      "10.0.0.1; | delete",
    ]) {
      expect(() =>
        buildMobilityStreamArpSearch({
          index: "netflow",
          filter: { src: bad, bidirectional: true },
          maxRows: 256,
        }),
      ).toThrow(/Invalid literal/);
      expect(() =>
        buildMobilityIpv6NdpSearch({
          index: "netflow",
          filter: { dst: bad, bidirectional: true },
          maxRows: 256,
        }),
      ).toThrow(/Invalid literal/);
      expect(() =>
        buildMobilityNdEndpointsSearch({
          index: "cisco_dc",
          filter: { src: bad },
          maxRows: 256,
        }),
      ).toThrow(/Invalid literal/);
      expect(() =>
        buildMobilityAciSearch({
          index: "cisco_dc",
          filter: { dst: bad },
          maxRows: 256,
        }),
      ).toThrow(/Invalid literal/);
      expect(() =>
        buildMobilityDmeSearch({
          index: "cisco_dc",
          filter: { src: bad },
          maxRows: 256,
        }),
      ).toThrow(/Invalid literal/);
      expect(() => buildMobilitySyslogRawTerms({ src: bad })).toThrow(
        /Invalid literal/,
      );
    }
  });

  it("dispatches bidirectional + MAC-expanded SPL across auto sources in investigateEndpointMobility", async () => {
    const search = vi
      .fn()
      .mockResolvedValue({ rows: [], warnings: [], errors: [] });
    await investigateEndpointMobility(
      { search },
      makeRequest({
        filter: { src: "0050.56aa.1040", bidirectional: true },
      }),
      makeConfig([makeProfile({ extra: { sourceKind: "auto" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );

    const spls = search.mock.calls.map((c) => String(c[0].search));
    const arpSpl = spls.find((s) => s.includes('sourcetype="stream:arp"'))!;
    const ndpSpl = spls.find((s) => s.includes('sourcetype="stream:icmp"'))!;
    const ndSpl = spls.find((s) =>
      s.includes('sourcetype="cisco:dc:nd:endpoints"'),
    )!;
    const aciSpl = spls.find((s) => s.includes('component="fvCEp"'))!;
    const dmeSpl = spls.find((s) =>
      s.includes('sourcetype="cisco:dc:nexus9k:dme"'),
    )!;
    const syslogSpl = spls.find((s) => s.includes('sourcetype="cisco:ios"'))!;

    expect(arpSpl).toContain('dest_mac="00:50:56:AA:10:40"');
    expect(arpSpl).toContain('target_mac="00-50-56-aa-10-40"');
    expect(ndpSpl).toContain('dest_mac="0050.56AA.1040"');
    expect(ndSpl).toContain('mac="00:50:56:AA:10:40"');
    expect(aciSpl).toContain('mac="00-50-56-AA-10-40"');
    expect(dmeSpl).toContain('mac="0050.56aa.1040"');
    expect(dmeSpl).toContain('Row_info.mac="0050.56aa.1040"');
    expect(dmeSpl).toContain("_index_earliest=");
    const dmeCall = search.mock.calls.find((c) =>
      String(c[0].search).includes('sourcetype="cisco:dc:nexus9k:dme"'),
    )?.[0];
    expect(Number(dmeCall?.earliest)).toBeLessThan(EARLIEST);
    expect(syslogSpl).toContain('"0050.56aa.1040"');
    expect(syslogSpl).toContain('"00:50:56:aa:10:40"');
  });
});
