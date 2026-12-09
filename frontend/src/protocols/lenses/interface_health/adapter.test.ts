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
import {
  buildInterfaceCatalystSearch,
  buildInterfaceDmeSearch,
  buildInterfaceHealthAnalysis,
  buildInterfaceMerakiSwitchSearch,
  buildInterfaceRawEventsUrl,
  buildInterfaceSc4snmpSummarySpl,
  buildInterfaceSc4snmpTrendSpl,
  buildInterfaceSflowPhySearch,
  buildInterfaceSyslogSearch,
  computeIfMibUtilizationPct,
  investigateInterfaceHealth,
  normalizeCatalystInterfaceRow,
  normalizeInterfaceDmeRow,
  normalizeInterfaceSyslogRow,
  normalizeMerakiSwitchRow,
  normalizeMerakiSwitchRows,
  normalizeSc4snmpMetricRow,
  normalizeSflowPhyRow,
  resolveInterfaceHealthThresholds,
  summarizeInterfaceHealth,
  validateInterfaceHealthExtra,
} from "./adapter";

const NOW = 1800000500;
const EARLIEST = 1800000000;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "intf-dc1",
    source: "protocol_interface_health",
    lens: "interface_health",
    scope: "prod:dc1",
    index: "cisco_dc",
    observer: "n9k-dme-01",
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
    lens: "interface_health",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

describe("validateInterfaceHealthExtra (fail-closed profile validation)", () => {
  it("accepts valid extra thresholds and sourceKind and integrates with parseProtocolProfiles", () => {
    expect(validateInterfaceHealthExtra(undefined)).toBeUndefined();
    expect(
      validateInterfaceHealthExtra({
        sourceKind: "dme",
        errorWarnCount: 5,
        discardWarnCount: 25,
        flapWarnCount: 3,
        utilizationWarnPct: 75.5,
      }),
    ).toEqual({
      sourceKind: "dme",
      errorWarnCount: 5,
      discardWarnCount: 25,
      flapWarnCount: 3,
      utilizationWarnPct: 75.5,
    });

    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "intf-dc1",
            source: "protocol_interface_health",
            lens: "interface_health",
            scope: "prod:dc1",
            index: "cisco_dc",
            observer: "n9k-dme-01",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: { sourceKind: "syslog", flapWarnCount: 4 },
          },
        ],
      },
      { interface_health: validateInterfaceHealthExtra },
    );
    expect(resolveInterfaceHealthThresholds(profiles[0])).toEqual({
      sourceKind: "syslog",
      errorWarnCount: 1,
      discardWarnCount: 10,
      flapWarnCount: 4,
      utilizationWarnPct: 80,
    });
  });

  it("rejects unknown keys and out-of-bounds values", () => {
    expect(() => validateInterfaceHealthExtra({ unknownKey: true })).toThrow(
      /Unsupported interface_health/,
    );
    expect(() =>
      validateInterfaceHealthExtra({ sourceKind: "snmp" as any }),
    ).toThrow(/sourceKind/);
    expect(() => validateInterfaceHealthExtra({ errorWarnCount: 0 })).toThrow(
      /errorWarnCount/,
    );
    expect(() =>
      validateInterfaceHealthExtra({ errorWarnCount: 1_000_001 }),
    ).toThrow(/errorWarnCount/);
    expect(() => validateInterfaceHealthExtra({ errorWarnCount: 1.5 })).toThrow(
      /errorWarnCount/,
    );
    expect(() => validateInterfaceHealthExtra({ discardWarnCount: 0 })).toThrow(
      /discardWarnCount/,
    );
    expect(() =>
      validateInterfaceHealthExtra({ discardWarnCount: 1_000_001 }),
    ).toThrow(/discardWarnCount/);
    expect(() => validateInterfaceHealthExtra({ flapWarnCount: 0 })).toThrow(
      /flapWarnCount/,
    );
    expect(() => validateInterfaceHealthExtra({ flapWarnCount: 1001 })).toThrow(
      /flapWarnCount/,
    );
    expect(() =>
      validateInterfaceHealthExtra({ utilizationWarnPct: 0 }),
    ).toThrow(/utilizationWarnPct/);
    expect(() =>
      validateInterfaceHealthExtra({ utilizationWarnPct: 101 }),
    ).toThrow(/utilizationWarnPct/);
    expect(() =>
      validateInterfaceHealthExtra({ utilizationWarnPct: Number.NaN }),
    ).toThrow(/utilizationWarnPct/);
  });
});

describe("buildInterfaceDmeSearch, buildInterfaceSyslogSearch & security guards", () => {
  it("emits head before table for DME and delegates syslog to nxosSyslog", () => {
    const dmeSpl = buildInterfaceDmeSearch({
      index: "cisco_dc",
      filter: { device: "leaf1.dc1.example" },
      maxRows: 256,
    });
    expect(dmeSpl).toContain("index=cisco_dc");
    expect(dmeSpl).toContain('sourcetype="cisco:dc:nexus9k:dme"');
    expect(dmeSpl).toContain('sourcetype="cisco:dc:nd:*"');
    expect(dmeSpl).toContain('host="leaf1.dc1.example"');
    expect(dmeSpl).toContain("| table ");
    expect(dmeSpl).not.toContain("| fields ");
    expect(dmeSpl.indexOf("| head 257")).toBeLessThan(
      dmeSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", dmeSpl),
    ).not.toThrow();

    const sysSpl = buildInterfaceSyslogSearch({
      index: "cisco_dc",
      device: "leaf1.dc1.example",
      maxRows: 256,
    });
    expect(sysSpl).toContain("index=cisco_dc");
    expect(sysSpl).toContain('sourcetype="cisco:ios"');
    expect(sysSpl).toContain('sourcetype="cisco:dc:nexus9k:syslog"');
    expect(sysSpl).toContain("VSHD_SYSLOG_CONFIG_I");
    expect(sysSpl).toContain("AUTHPRIV");
    expect(sysSpl).toContain("| head 257");
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", sysSpl),
    ).not.toThrow();

    for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
      expect(dmeSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
      expect(sysSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
    }
  });

  it("supports explicitly qualified APIC class interface state", () => {
    const spl = buildInterfaceDmeSearch({
      index: "cisco_aci",
      filter: { device: "leaf101", iface: "eth1/22" },
      maxRows: 64,
      sourceKind: "aci_class",
      aciProducer: "10.110.7.110",
    });
    expect(spl).toContain('sourcetype="cisco:dc:aci:class"');
    expect(spl).toContain('sourcetype="cisco:dc:aci:health"');
    expect(spl).toContain('component="l1PhysIf"');
    expect(spl).toContain('component="ethpmPhysIf"');
    expect(spl).toContain('interface="eth1/22"');
    expect(spl).toContain("10.110.7.110");
    expect(spl).toContain("pod-[0-9]+/node-[0-9]+");
    expect(spl).toContain("apic_iface");
    expect(spl).not.toContain('sourcetype="cisco:dc:nexus9k:dme"');
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", spl),
    ).not.toThrow();
  });

  it("normalizes APIC DN topology into interface identity", () => {
    const row = normalizeInterfaceDmeRow({
      _time: NOW,
      sourcetype: "cisco:dc:aci:class",
      host: "splunk-ta",
      dn: "topology/pod-1/node-201/sys/phys-[eth1/23]/phys",
      oper_state: "up",
      speed: "100 Gbps",
    });
    expect(row).toMatchObject({
      device: "splunk-ta",
      interface: "eth1/23",
      operState: "up",
      speed: "100 Gbps",
    });
  });

  it("rejects SPL injection in filters and raw-events link builder", () => {
    expect(() =>
      buildInterfaceDmeSearch({
        index: "cisco_dc",
        filter: { device: 'leaf1" OR "1"="1' },
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);

    const safeUrl = buildInterfaceRawEventsUrl({
      index: "cisco_dc",
      device: "leaf1.dc1.example",
      iface: "Ethernet1/49",
      sourceMode: "mixed",
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(safeUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(safeUrl).toContain("Ethernet1%2F49");

    expect(() =>
      buildInterfaceRawEventsUrl({
        index: "cisco_dc",
        device: "bad host!",
        iface: "Ethernet1/1",
        sourceMode: "dme",
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalizeInterfaceDmeRow, normalizeInterfaceSyslogRow & buildInterfaceHealthAnalysis", () => {
  it("flags admin=up + oper=down, ignores admin=down + oper=down, and avoids double-counting DME polls", () => {
    const mismatched = normalizeInterfaceDmeRow({
      _time: EARLIEST + 30,
      host: "leaf1.dc1",
      sourcetype: "cisco:dc:nexus9k:dme",
      interface: "Ethernet1/1",
      admin_state: "up",
      oper_state: "down",
      speed: "25G",
      mtu: 9216,
      crc_errors: 0,
      in_errors: 0,
      out_errors: 0,
    })!;
    const adminShut = normalizeInterfaceDmeRow({
      _time: EARLIEST + 30,
      host: "leaf1.dc1",
      sourcetype: "cisco:dc:nexus9k:dme",
      interface: "Ethernet1/2",
      adminSt: "down",
      operSt: "down",
      speed: "10G",
      mtu: 1500,
    })!;
    const poll1 = normalizeInterfaceDmeRow({
      _time: EARLIEST + 30,
      host: "leaf1.dc1",
      sourcetype: "cisco:dc:nexus9k:dme",
      dn: "sys/intf/phys-[eth1/49]",
      admin_state: "up",
      oper_state: "up",
      crc_errors: 20,
      in_errors: 22,
      utilization_pct: 55,
    })!;
    const poll2 = normalizeInterfaceDmeRow({
      _time: EARLIEST + 90,
      host: "leaf1.dc1",
      sourcetype: "cisco:dc:nexus9k:dme",
      dn: "sys/intf/phys-[eth1/49]",
      crc_errors: 42,
      in_errors: 45,
      out_errors: 0,
      utilization_pct: 88,
    })!;

    const analysis = buildInterfaceHealthAnalysis({
      dmeEvents: [
        { event: mismatched, indexName: "cisco_dc" },
        { event: adminShut, indexName: "cisco_dc" },
        { event: poll1, indexName: "cisco_dc" },
        { event: poll2, indexName: "cisco_dc" },
      ],
      syslogEvents: [],
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_interface_health", state: "complete" }],
      capped: false,
    });

    const row1 = analysis.rows.find((r) => r.interface === "Ethernet1/1")!;
    expect(row1.attention).toBe(true);
    expect(row1.adminUpOperDown).toBe(true);
    expect(row1.reasons[0]).toContain("Admin up / Oper down");

    const row2 = analysis.rows.find((r) => r.interface === "Ethernet1/2")!;
    expect(row2.attention).toBe(false);
    expect(row2.status).toBe("ok");

    const row49 = analysis.rows.find((r) => r.interface === "eth1/49")!;
    expect(row49.attention).toBe(true);
    // Uses latest poll (42 CRC, 45 in_errors) rather than summing 20+42 across polls
    expect(row49.crcErrors).toBe(42);
    expect(row49.totalErrors).toBe(87);
    expect(row49.utilizationPct).toBe(88);
    expect(row49.adminState).toBe("up");
    expect(row49.operState).toBe("up");
  });

  it("filters out non-interface and auth/config syslog events and flags ETHPORT/DOM faults", () => {
    const bgp = normalizeInterfaceSyslogRow(
      {
        _time: EARLIEST + 10,
        host: "leaf1",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%BGP-5-ADJCHANGE: neighbor 10.0.0.1 Down - Hold Timer Expired",
      },
      0,
    );
    expect(bgp).toBeUndefined();

    const auth = normalizeInterfaceSyslogRow(
      {
        _time: EARLIEST + 20,
        host: "leaf1",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "AUTHPRIV",
        severity_id: "6",
        mnemonics: "LOGIN_SUCCESS",
        syslog_msg: "user admin logged in",
      },
      1,
    );
    expect(auth).toBeUndefined();

    const errEv = normalizeInterfaceSyslogRow(
      {
        _time: EARLIEST + 30,
        host: "leaf1",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%ETHPORT-3-IF_ERROR_VLANS_SUSPENDED: Interface Ethernet1/5 error vlans suspended",
      },
      2,
    )!;
    expect(errEv.interface).toBe("Ethernet1/5");
    expect(errEv.isError).toBe(true);

    const domEv = normalizeInterfaceSyslogRow(
      {
        _time: EARLIEST + 40,
        host: "leaf1",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%TRANSCEIVER-4-DOM_HIGH_RX_POWER_WARN: Interface Ethernet1/6, Rx power high",
      },
      3,
    )!;
    expect(domEv.interface).toBe("Ethernet1/6");
    expect(domEv.isDomWarning).toBe(true);
  });

  it("loads committed DME and syslog NDJSON fixtures and verifies ITEM_ID round-trip", () => {
    const dmeLines = readFileSync(
      "fixtures/protocols/interface_health/dcn_interface_dme.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const syslogLines = readFileSync(
      "fixtures/protocols/interface_health/nxos_interface_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const dmeEvents = dmeLines.map((row) => ({
      event: normalizeInterfaceDmeRow(row)!,
      indexName: "cisco_dc",
    }));
    const syslogEvents = syslogLines.map((row, idx) => ({
      event: normalizeInterfaceSyslogRow(row, idx)!,
      indexName: "cisco_dc",
    }));

    expect(dmeEvents.every((e) => Boolean(e.event))).toBe(true);
    expect(syslogEvents.every((e) => Boolean(e.event))).toBe(true);

    const combined = buildInterfaceHealthAnalysis({
      dmeEvents,
      syslogEvents,
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        { source: "protocol_interface_health", state: "complete" },
        { source: "protocol_interface_health", state: "complete" },
      ],
      capped: false,
    });

    // 4 DME interfaces + 2 syslog-only interfaces (leaf1 Eth1/10, leaf2 Eth1/12) = 6 rows
    expect(combined.rows).toHaveLength(6);
    expect(combined.sourceMode).toBe("mixed");
    expect(combined.verdictStatus).toBe("attention");
    expect(combined.timelineEvents).toHaveLength(7);

    // Every row ID must round-trip through parseProtocolLink's strict ITEM_ID regex.
    for (const row of combined.rows) {
      const parsed = parseProtocolLink(
        new URLSearchParams({ p_lens: "interface_health", p_item: row.id }),
      );
      expect(parsed.item).toBe(row.id);
    }

    // Syslog-only fixture mode: never fake zeros, never mark benign syslog-only row ok
    const syslogOnly = buildInterfaceHealthAnalysis({
      dmeEvents: [],
      syslogEvents,
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_interface_health", state: "complete" }],
      capped: false,
    });
    expect(syslogOnly.sourceMode).toBe("syslog_only");
    expect(syslogOnly.kpis.find((k) => k.id === "crc-errors")?.value).toBe(
      "Not covered",
    );
    expect(
      syslogOnly.kpis.find((k) => k.id === "peak-utilization")?.value,
    ).toBe("Not covered");

    const benignSyslogRow = syslogOnly.rows.find(
      (r) => r.device === "leaf2.dc1.example" && r.interface === "Ethernet1/10",
    )!;
    expect(benignSyslogRow.status).toBe("not_covered");
    expect(benignSyslogRow.hasCounterCoverage).toBe(false);
    expect(benignSyslogRow.utilizationPct).toBeUndefined();
  });
});

describe("investigateInterfaceHealth (runner, degraded coverage, stale config)", () => {
  it("runs DME and syslog for sourceKind=auto and correlates into unified rows", async () => {
    const search = vi
      .fn()
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "leaf1.dc1",
            sourcetype: "cisco:dc:nexus9k:dme",
            interface: "Ethernet1/10",
            admin_state: "up",
            oper_state: "up",
            speed: "25G",
            mtu: 9216,
            crc_errors: 0,
            in_errors: 0,
            out_errors: 0,
            utilization_pct: 42,
          },
        ],
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 20,
            host: "leaf1.dc1",
            sourcetype: "cisco:ios",
            syslog_msg:
              "%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/10 is down",
          },
          {
            _time: EARLIEST + 40,
            host: "leaf1.dc1",
            sourcetype: "cisco:ios",
            syslog_msg:
              "%ETHPORT-5-IF_UP: Interface Ethernet1/10 is up in mode trunk",
          },
        ],
        warnings: [],
        errors: [],
      });

    const result = await investigateInterfaceHealth(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(search).toHaveBeenCalledTimes(2);
    expect(result.sourceMode).toBe("mixed");
    expect(result.rows).toHaveLength(1);
    expect(result.rows[0]).toMatchObject({
      device: "leaf1.dc1",
      interface: "Ethernet1/10",
      flapCount: 2,
      attention: true,
      sourceKind: "dme_and_syslog",
    });
  });

  it("treats blocked and unavailable outcomes as degraded coverage (never none_observed or ok)", async () => {
    const blockedZero = await investigateInterfaceHealth(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedZero.bannerState).toBe("blocked");
    expect(blockedZero.verdictStatus).toBe("unknown");
    expect(blockedZero.coverageStatus).toBe("unknown");

    const unavailableZero = await investigateInterfaceHealth(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new Error("Indexer timeout"))
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(unavailableZero.bannerState).toBe("unavailable");
    expect(unavailableZero.verdictStatus).toBe("unknown");

    const blockedPrimaryWithSyslog = await investigateInterfaceHealth(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({
            rows: [
              {
                _time: EARLIEST + 15,
                host: "leaf1.dc1",
                sourcetype: "cisco:ios",
                syslog_msg:
                  "%ETHPORT-5-IF_DOWN_LINK_FAILURE: Interface Ethernet1/1 is down",
              },
            ],
            warnings: [],
            errors: [],
          }),
      },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedPrimaryWithSyslog.bannerState).toBe("partial");
    expect(blockedPrimaryWithSyslog.coverageStatus).toBe("attention");
    expect(blockedPrimaryWithSyslog.bannerReason).toMatch(
      /Primary DME source blocked/i,
    );
  });

  it("handles unconfigured scope without searching and detects stale config", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 10,
          host: "leaf1.dc1",
          sourcetype: "cisco:dc:nexus9k:dme",
          interface: "Ethernet1/1",
          admin_state: "up",
          oper_state: "up",
          crc_errors: 0,
          _raw: "should be stripped",
          password: "secret",
        },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };

    const unconfigured = await investigateInterfaceHealth(
      client,
      makeRequest({ scope: "prod:other" }),
      makeConfig([makeProfile({ scope: "prod:dc1" })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(unconfigured.bannerState).toBe("unavailable");
    expect(unconfigured.coverageStatus).toBe("not_covered");

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ extra: { sourceKind: "dme" } })],
      });
    try {
      const config = await import("../../shared/runner").then((m) =>
        m.readProtocolConfiguration({
          interface_health: validateInterfaceHealthExtra,
        }),
      );
      const summary = await summarizeInterfaceHealth(
        client,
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
      const stale = await investigateInterfaceHealth(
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

  it("includes every classified IOS and NX-OS interface syslog category in SPL", () => {
    const spl = buildInterfaceSyslogSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    for (const cat of [
      "ETHPORT",
      "ETH_PORT",
      "LINK",
      "LINEPROTO",
      "TRANSCEIVER",
      "SFP",
      "DOM",
      "ETH_PORT_CHANNEL",
      "PM",
    ]) {
      expect(spl).toContain(`"${cat}"`);
    }
  });

  it("maps DCN 2.0.10 rmonIfIn/rmonIfOut/rmonEtherStats Row_info counters in SPL and never reports ok when all rows are not_covered", async () => {
    const spl = buildInterfaceDmeSearch({ index: "cisco_dc", maxRows: 256 });
    expect(spl).toContain(
      "if(component==\"rmonIfIn\", 'Row_info.errors', null())",
    );
    expect(spl).toContain(
      "if(component==\"rmonIfOut\", 'Row_info.errors', null())",
    );
    expect(spl).toContain("'Row_info.cRCAlignErrors'");
    expect(spl).toContain(
      "if(component==\"rmonIfIn\", 'Row_info.discards', null())",
    );
    expect(spl).toContain(
      "if(component==\"rmonIfOut\", 'Row_info.discards', null())",
    );
    expect(spl).toContain("'Row_info.dropEvents'");

    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/1]/dbgIfIn",
          },
        ],
        truncated: false,
        warnings: [],
        errors: [],
      }),
    };
    const res = await investigateInterfaceHealth(
      client,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "dme" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].status).toBe("not_covered");
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    expect(res.verdict).toContain("not covered");
  });

  it("computes window deltas for cumulative RMON counters, ignores single-snapshot lifetime counts, and clamps counter resets to 0", async () => {
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          // eth1/1: 2 snapshots with +5 in_errors delta -> attention
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/1]/dbgIfIn",
            in_errors: "1000",
          },
          {
            _time: String(EARLIEST + 360),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/1]/dbgIfIn",
            in_errors: "1005",
          },
          // eth1/2: 1 snapshot with lifetime 50000 errors -> single RMON poll must NOT trigger alert
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/2]/dbgIfIn",
            in_errors: "50000",
          },
          // eth1/3: 2 snapshots with counter reset (500 -> 10) -> clamped to 0, healthy
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/3]/dbgIfIn",
            in_errors: "500",
          },
          {
            _time: String(EARLIEST + 360),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            dn: "sys/intf/phys-[eth1/3]/dbgIfIn",
            in_errors: "10",
          },
        ],
        truncated: false,
        warnings: [],
        errors: [],
      }),
    };

    const res = await investigateInterfaceHealth(
      client,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "dme" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    const byIface = new Map(res.rows.map((r) => [r.interface, r]));
    expect(byIface.get("eth1/1")?.inErrors).toBe(5);
    expect(byIface.get("eth1/1")?.status).toBe("attention");
    expect(byIface.get("eth1/2")?.inErrors).toBeUndefined();
    expect(byIface.get("eth1/2")?.status).toBe("not_covered");
    expect(byIface.get("eth1/3")?.inErrors).toBe(0);
    expect(byIface.get("eth1/3")?.status).toBe("ok");
  });

  it("pushes interface filter into DME SPL before head and filters rows by canonical interface key", async () => {
    const spl = buildInterfaceDmeSearch({
      index: "cisco_dc",
      filter: { device: "198.18.131.1", iface: "eth1/1" },
      maxRows: 256,
    });
    const baseSearch = spl.split("| eval")[0] ?? "";
    expect(baseSearch).toContain('host="198.18.131.1"');
    expect(baseSearch).toContain('dn="*[eth1/1]*"');
    expect(baseSearch).toContain('Row_info.dn="*[eth1/1]*"');
    expect(baseSearch).not.toContain("'Row_info.dn'");
    expect(spl.indexOf("| dedup ")).toBeGreaterThan(-1);
    expect(spl.indexOf("| dedup ")).toBeLessThan(spl.indexOf("| head 257"));
    expect(spl).toContain('_dk_edge=if(_time=_dk_first_t, "f", "l")');
    expect(spl.indexOf("eth1/1")).toBeLessThan(spl.indexOf("| head"));

    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            interface: "Ethernet1/1",
            admin_state: "up",
            oper_state: "up",
          },
          {
            _time: String(EARLIEST + 60),
            host: "198.18.131.1",
            sourcetype: "cisco:dc:nexus9k:dme",
            interface: "Ethernet1/2",
            admin_state: "up",
            oper_state: "up",
          },
        ],
        truncated: false,
        warnings: [],
        errors: [],
      }),
    };
    const res = await investigateInterfaceHealth(
      client,
      makeRequest({ filter: { device: "198.18.131.1", iface: "eth1/1" } }),
      makeConfig([makeProfile({ extra: { sourceKind: "dme" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].interface).toBe("Ethernet1/1");
  });
});

describe("SC4SNMP metrics, Campus/Meraki/sFlow PHY, and unqualified Arista 1918", () => {
  it("validates all new sourceKinds fail-closed", () => {
    for (const kind of [
      "dme",
      "syslog",
      "auto",
      "sc4snmp_metrics",
      "catalyst_interface",
      "meraki_switch",
      "arista_telemetry",
      "sflow_phy",
      "cisco_os",
      "gnmi",
      "aci_class",
    ] as const) {
      expect(validateInterfaceHealthExtra({ sourceKind: kind })).toEqual({
        sourceKind: kind,
      });
    }
    expect(() =>
      validateInterfaceHealthExtra({ sourceKind: "bad_kind" as any }),
    ).toThrow(
      /sc4snmp_metrics.*catalyst_interface.*meraki_switch.*arista_telemetry.*sflow_phy.*cisco_os.*gnmi/,
    );
  });

  it("1. sc4snmp_metrics summary SPL omits span= and ranks before head", () => {
    const spl = buildInterfaceSc4snmpSummarySpl({
      index: "netmetrics",
      earliest: EARLIEST,
      latest: NOW,
      maxRows: 256,
    });
    expect(spl).toContain("| mstats ");
    expect(spl).toContain(
      'rate("sc4snmp.IF-MIB.ifHCInOctets") AS ifInOctets_rate',
    );
    expect(spl).toContain(
      'rate("sc4snmp.IF-MIB.ifHCOutOctets") AS ifOutOctets_rate',
    );
    expect(spl).toContain(
      'latest("sc4snmp.IF-MIB.ifHighSpeed") AS ifHighSpeed',
    );
    expect(spl).not.toMatch(/\bspan=/);
    expect(spl).toContain("| sort 0 - ifInOctets_rate | head 257");
    expect(spl.indexOf("| sort 0 -")).toBeLessThan(spl.indexOf("| head 257"));
  });

  it("2. trend SPL enforces <= 8 entities and auto-scales buckets <= 32", async () => {
    const trendSpl = buildInterfaceSc4snmpTrendSpl({
      index: "netmetrics",
      entityField: "ifName",
      entityValues: ["Eth1/1", "Eth1/2", "Eth1/3"],
      earliest: EARLIEST,
      latest: EARLIEST + 7 * 86400,
    });
    expect(trendSpl).toContain('ifName IN ("Eth1/1", "Eth1/2", "Eth1/3")');
    const spanMatch = /span=(\d+)s/.exec(trendSpl);
    expect(spanMatch).not.toBeNull();
    const spanSec = Number(spanMatch![1]);
    expect(Math.ceil((7 * 86400) / spanSec)).toBeLessThanOrEqual(32);

    // Passing > 8 entities in investigateInterfaceHealth still bounds trend query to <= 8
    const summaryRows = Array.from({ length: 12 }, (_, idx) => ({
      host: "dist-sw-01.campus",
      ifName: `TenGigabitEthernet1/1/${idx + 1}`,
      ifIndex: String(100 + idx),
      ifHighSpeed: "10000",
      ifInOctets_rate: 100_000_000 * (idx + 1),
      ifOutOctets_rate: 50_000_000 * (idx + 1),
      ifInErrors_rate: 0,
      ifOutErrors_rate: 0,
    }));
    const trendRows = Array.from({ length: 4 }, (_, b) => ({
      _time: String(EARLIEST + b * 120),
      host: "dist-sw-01.campus",
      ifName: "TenGigabitEthernet1/1/12",
      ifIndex: "111",
      ifHighSpeed: "10000",
      ifInOctets_rate: 1_200_000_000,
      ifOutOctets_rate: 600_000_000,
      ifInErrors_rate: 0,
      ifOutErrors_rate: 0,
    }));
    const search = vi
      .fn()
      .mockResolvedValueOnce({ rows: summaryRows, warnings: [], errors: [] })
      .mockResolvedValueOnce({ rows: trendRows, warnings: [], errors: [] });

    const res = await investigateInterfaceHealth(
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
    const firstSpl = String(search.mock.calls[0][0].search);
    expect(firstSpl).not.toMatch(/\bspan=/);
    const secondSpl = String(search.mock.calls[1][0].search);
    expect(secondSpl).toContain("span=");
    const inMatch = /ifName IN \(([^)]+)\)/.exec(secondSpl);
    expect(inMatch).not.toBeNull();
    const quotedEntities = inMatch![1].match(/"[^"]+"/g) ?? [];
    expect(quotedEntities.length).toBeLessThanOrEqual(8);
    expect(res.sourceMode).toBe("metrics_only");
    expect(res.rows).toHaveLength(12);
    expect(
      res.kpis.find((k) => k.id === "peak-utilization")?.sparkline?.length,
    ).toBe(4);
  });

  it("3 & 4. computes 64-bit IF-MIB utilization, clamps negative counter-reset rates to undefined, and never marks missing direction ok", () => {
    // 10 Gbps (10000 Mbps) at 625,000,000 bytes/s = 5 Gbps = 50%
    expect(computeIfMibUtilizationPct(625_000_000, 10000)).toBeCloseTo(50, 5);
    // Negative rate (counter reset) -> undefined, never 0
    expect(computeIfMibUtilizationPct(-42.5, 10000)).toBeUndefined();
    expect(computeIfMibUtilizationPct(625_000_000, 0)).toBeUndefined();

    const healthyPort = normalizeSc4snmpMetricRow({
      host: "dist-sw-01",
      ifName: "Eth1/1",
      ifIndex: 1,
      ifHighSpeed: 10000,
      ifInOctets_rate: 625_000_000,
      ifOutOctets_rate: 312_500_000,
      ifInErrors_rate: 0,
      ifOutErrors_rate: 0,
    })!;
    expect(healthyPort.utilInPct).toBeCloseTo(50, 5);
    expect(healthyPort.utilOutPct).toBeCloseTo(25, 5);
    expect(healthyPort.utilizationPct).toBeCloseTo(50, 5);
    expect(healthyPort.missingMetricDirection).toBe(false);

    const resetBothPort = normalizeSc4snmpMetricRow({
      host: "dist-sw-01",
      ifName: "Eth1/2",
      ifIndex: 2,
      ifHighSpeed: 10000,
      ifInOctets_rate: -120,
      ifOutOctets_rate: -50,
    })!;
    expect(resetBothPort.utilInPct).toBeUndefined();
    expect(resetBothPort.utilOutPct).toBeUndefined();
    expect(resetBothPort.utilizationPct).toBeUndefined();
    expect(resetBothPort.missingMetricDirection).toBe(true);

    const missingTxPort = normalizeSc4snmpMetricRow({
      host: "dist-sw-01",
      ifName: "Eth1/3",
      ifIndex: 3,
      ifHighSpeed: 10000,
      ifInOctets_rate: 625_000_000,
      ifInErrors_rate: 0,
      ifOutErrors_rate: 0,
    })!;
    expect(missingTxPort.utilInPct).toBeCloseTo(50, 5);
    expect(missingTxPort.utilOutPct).toBeUndefined();
    expect(missingTxPort.missingMetricDirection).toBe(true);

    const analysis = buildInterfaceHealthAnalysis({
      dmeEvents: [
        { event: healthyPort, indexName: "netmetrics" },
        { event: resetBothPort, indexName: "netmetrics" },
        { event: missingTxPort, indexName: "netmetrics" },
      ],
      syslogEvents: [],
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_interface_health", state: "complete" }],
      capped: false,
    });

    const r1 = analysis.rows.find((r) => r.interface === "Eth1/1")!;
    const r2 = analysis.rows.find((r) => r.interface === "Eth1/2")!;
    const r3 = analysis.rows.find((r) => r.interface === "Eth1/3")!;
    expect(r1.status).toBe("ok");
    expect(r2.utilizationPct).toBeUndefined();
    expect(r2.status).toBe("not_covered");
    expect(r3.utilInPct).toBeCloseTo(50, 5);
    expect(r3.utilOutPct).toBeUndefined();
    expect(r3.status).toBe("not_covered");

    // When only negative rates exist across all rows, Peak Utilization KPI is Not covered (never 0%)
    const allReset = buildInterfaceHealthAnalysis({
      dmeEvents: [{ event: resetBothPort, indexName: "netmetrics" }],
      syslogEvents: [],
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_interface_health", state: "complete" }],
      capped: false,
    });
    expect(allReset.kpis.find((k) => k.id === "peak-utilization")?.value).toBe(
      "Not covered",
    );
    expect(allReset.kpis.find((k) => k.id === "peak-utilization")?.status).toBe(
      "not_covered",
    );
    expect(allReset.verdictStatus).toBe("not_covered");
  });

  it("5. maps catalyst_interface and meraki_switch fields from TA extracts with head before table", async () => {
    const catSpl = buildInterfaceCatalystSearch({
      index: "cisco_catalyst",
      filter: { device: "cat9300-access-01" },
      maxRows: 256,
    });
    expect(catSpl).toContain('sourcetype="cisco:dnac:devicehealth:interface"');
    expect(catSpl.indexOf("| head 257")).toBeLessThan(
      catSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", catSpl),
    ).not.toThrow();

    const catLines = readFileSync(
      "fixtures/protocols/interface_health/catalyst_interface.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => normalizeCatalystInterfaceRow(JSON.parse(l))!);
    expect(catLines).toHaveLength(2);
    expect(catLines[0]).toMatchObject({
      device: "cat9300-access-01",
      interface: "GigabitEthernet1/0/1",
      adminState: "up",
      operState: "up",
      utilInPct: 42.5,
      utilOutPct: 31,
      utilizationPct: 42.5,
    });
    expect(catLines[1]).toMatchObject({
      interface: "TenGigabitEthernet1/1/1",
      adminState: "up",
      operState: "down",
      inErrors: 14,
      inDiscards: 18,
    });

    const merakiSpl = buildInterfaceMerakiSwitchSearch({
      index: "cisco_meraki",
      maxRows: 256,
    });
    expect(merakiSpl).toContain('sourcetype="meraki:switchportsbyswitch"');
    expect(merakiSpl).toContain('sourcetype="meraki:switchportsoverview"');
    expect(merakiSpl).toContain(
      'sourcetype="meraki:wirelessdevicesethernetstatuses"',
    );
    expect(merakiSpl.indexOf("| head 257")).toBeLessThan(
      merakiSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", merakiSpl),
    ).not.toThrow();

    const merakiRaw = readFileSync(
      "fixtures/protocols/interface_health/meraki_switch.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .flatMap((l) => normalizeMerakiSwitchRows(JSON.parse(l)));
    expect(merakiRaw.length).toBeGreaterThanOrEqual(4);
    expect(merakiRaw.every((e) => !e.hasErrorCounters)).toBe(true);
    const configOnlyMeraki = normalizeMerakiSwitchRow({
      _time: EARLIEST,
      sourcetype: "meraki:switchportsbyswitch",
      host: "ms390-01",
      portId: "5",
      enabled: true,
      speedMbps: 1000,
    })!;
    const merakiAnalysis = buildInterfaceHealthAnalysis({
      dmeEvents: [{ event: configOnlyMeraki, indexName: "cisco_meraki" }],
      syslogEvents: [],
      thresholds: resolveInterfaceHealthThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_interface_health", state: "complete" }],
      capped: false,
    });
    expect(merakiAnalysis.rows[0].status).toBe("not_covered");
    expect(merakiAnalysis.kpis.find((k) => k.id === "crc-errors")?.value).toBe(
      "Not covered",
    );
  });

  it("6. maps sflow_phy dot3_stats_fcs_errs and dot3_stats_symbol_errors and never selects http_url/src_user/dest_user", async () => {
    const sflowSpl = buildInterfaceSflowPhySearch({
      index: "netflow",
      filter: { device: "leaf-sflow-01" },
      maxRows: 256,
    });
    expect(sflowSpl).toContain('sourcetype="stream:sflow"');
    expect(sflowSpl).toContain("dot3_stats_fcs_errs");
    expect(sflowSpl).toContain("dot3_stats_symbol_errors");
    expect(sflowSpl.indexOf("| head 257")).toBeLessThan(
      sflowSpl.indexOf("| table "),
    );
    expect(sflowSpl.toLowerCase()).not.toMatch(/\bhttp_url\b/);
    expect(sflowSpl.toLowerCase()).not.toMatch(/\bsrc_user\b/);
    expect(sflowSpl.toLowerCase()).not.toMatch(/\bdest_user\b/);
    expect(() =>
      assertNoForbiddenFieldsInSpl("interface_health", sflowSpl),
    ).not.toThrow();

    const sflowRows = readFileSync(
      "fixtures/protocols/interface_health/sflow_phy.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const directNormalized = sflowRows.map((r) => normalizeSflowPhyRow(r)!);
    expect(directNormalized).toHaveLength(2);
    expect(directNormalized[1].device).toBe("198.18.132.11");

    // Mock search results post SPL eval (`host=coalesce(host, exporter_ip) | table ...`)
    const projectedSflowRows = sflowRows.map((r) => ({
      ...r,
      host: r.host ?? r.exporter_ip,
    }));
    const search = vi.fn().mockResolvedValueOnce({
      rows: projectedSflowRows,
      warnings: [],
      errors: [],
    });

    const res = await investigateInterfaceHealth(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netflow",
          extra: { sourceKind: "sflow_phy" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(res.rows).toHaveLength(2);
    const faulty = res.rows.find((r) => r.device === "leaf-sflow-01")!;
    expect(faulty.fcsErrors).toBe(12);
    expect(faulty.symbolErrors).toBe(3);
    expect(faulty.totalErrors).toBe(15);
    expect(faulty.attention).toBe(true);
    expect(faulty.reasons[0]).toContain("FCS errors");
    const clean = res.rows.find((r) => r.device === "198.18.132.11")!;
    expect(clean.fcsErrors).toBe(0);
    expect(clean.symbolErrors).toBe(0);
    expect(clean.status).toBe("ok");

    const ifIndexOnly = normalizeSflowPhyRow({
      _time: EARLIEST + 30,
      exporter_ip: "198.18.132.12",
      interface_index: 42,
      dot3_stats_fcs_errs: 7,
      dot3_stats_symbol_errors: 2,
    })!;
    expect(ifIndexOnly.device).toBe("198.18.132.12");
    expect(ifIndexOnly.interface).toBe("ifIndex-42");
    expect(ifIndexOnly.fcsErrors).toBe(7);
    expect(ifIndexOnly.symbolErrors).toBe(2);
  });

  it("7. fails closed as not_covered for unqualified arista_telemetry without issuing invented searches", async () => {
    const search = vi.fn();
    const res = await investigateInterfaceHealth(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "arista_cvp",
          extra: { sourceKind: "arista_telemetry" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    expect(res.verdict).toMatch(/Arista Telemetry.*1918.*unqualified/i);
  });

  it("fails closed as not_covered for unqualified cisco_os and gnmi without issuing invented searches", async () => {
    for (const kind of ["cisco_os", "gnmi"] as const) {
      const search = vi.fn();
      const res = await investigateInterfaceHealth(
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
      expect(res.coverageStatus).toBe("not_covered");
      expect(res.verdict.toLowerCase()).toMatch(/unqualified|not covered/);
    }
  });

  it("spies protocolConfigClient.readProtocolProfileDocument during recheck for new sourceKinds", async () => {
    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [
          makeProfile({
            index: "netflow",
            extra: { sourceKind: "sflow_phy" },
          }),
        ],
      });
    try {
      const config = await import("../../shared/runner").then((m) =>
        m.readProtocolConfiguration({
          interface_health: validateInterfaceHealthExtra,
        }),
      );
      const res = await investigateInterfaceHealth(
        {
          search: vi.fn().mockResolvedValue({
            rows: [
              {
                _time: EARLIEST + 10,
                host: "sw1",
                sourcetype: "stream:sflow",
                interface_name: "Eth1/1",
                dot3_stats_fcs_errs: 0,
                dot3_stats_symbol_errors: 0,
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
      expect(res.rows).toHaveLength(1);
    } finally {
      spy.mockRestore();
    }
  });
});
