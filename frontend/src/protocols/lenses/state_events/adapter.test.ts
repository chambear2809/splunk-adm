import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type RunResult,
  type SearchClient,
} from "../../../data/searchClient";
import { SEARCH_QUEUE_TIMEOUT_DETAIL } from "../../shared/searchDeadline";
import { parseProtocolLink, parseProtocolProfiles } from "../../inputs";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  FORBIDDEN_SENSITIVE_FIELDS,
  LENS_FIELD_ALLOWLISTS,
  assertNoForbiddenFieldsInSpl,
} from "../../shared/fields";
import {
  ACI_FAULT_EVENT_FIELDS,
  CONFIG_CHANGE_MNEMONICS,
  EXCLUDED_AUTH_CATEGORIES,
  MULTI_VENDOR_SOURCE_KINDS,
  buildAciFaultEventSearch,
  buildChangeCorrelationOverlaySearch,
  buildMultiVendorStateSearch,
  buildPanConfigChangeSearch,
  buildSnowChangeWindowSearch,
  buildStateEventsAnalysis,
  buildStateEventsRawEventsUrl,
  buildStateSyslogSearch,
  investigateStateEvents,
  normalizeAciFaultEventRow,
  normalizeChangeMarkerRow,
  normalizeStateMultiVendorRow,
  normalizeStateSyslogRow,
  resolveStateEventsThresholds,
  shortenDeviceLabel,
  summarizeStateEvents,
  validateStateEventsExtra,
} from "./adapter";

afterEach(() => {
  vi.useRealTimers();
});

const EARLIEST = 1764246600;
const NOW = 1764248400;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "state-events-dc1",
    source: "protocol_state_events",
    lens: "state_events",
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
  fingerprint = "fp-state-events-initial",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "state_events",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

describe("validateStateEventsExtra (fail-closed profile validation)", () => {
  it("accepts valid extra options and integrates with parseProtocolProfiles", () => {
    expect(validateStateEventsExtra(undefined)).toBeUndefined();
    expect(
      validateStateEventsExtra({
        sourceKind: "syslog",
        burstWarnCount: 10,
        maxSeverityAttention: 2,
        includeAci: false,
      }),
    ).toEqual({
      sourceKind: "syslog",
      burstWarnCount: 10,
      maxSeverityAttention: 2,
      includeAci: false,
    });

    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "state-dc1",
            source: "protocol_state_events",
            lens: "state_events",
            scope: "prod:dc1",
            index: "cisco_dc",
            observer: "sc4s-dc1",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: { burstWarnCount: 8, maxSeverityAttention: 4 },
          },
        ],
      },
      { state_events: validateStateEventsExtra },
    );

    expect(resolveStateEventsThresholds(profiles[0])).toEqual({
      sourceKind: "auto",
      burstWarnCount: 8,
      maxSeverityAttention: 4,
      includeAci: true,
      includeChangeMarkers: true,
    });
  });

  it("rejects unknown keys and out-of-range thresholds", () => {
    expect(() => validateStateEventsExtra({ unknownKey: 1 })).toThrow(
      /Unsupported state_events/,
    );
    expect(() =>
      validateStateEventsExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/sourceKind/);
    expect(() => validateStateEventsExtra({ burstWarnCount: 0 })).toThrow(
      /burstWarnCount/,
    );
    expect(() => validateStateEventsExtra({ burstWarnCount: 1001 })).toThrow(
      /burstWarnCount/,
    );
    expect(() => validateStateEventsExtra({ burstWarnCount: 2.5 })).toThrow(
      /burstWarnCount/,
    );
    expect(() =>
      validateStateEventsExtra({ maxSeverityAttention: -1 }),
    ).toThrow(/maxSeverityAttention/);
    expect(() => validateStateEventsExtra({ maxSeverityAttention: 8 })).toThrow(
      /maxSeverityAttention/,
    );
    expect(() =>
      validateStateEventsExtra({ includeAci: "yes" as never }),
    ).toThrow(/includeAci/);
    expect(() =>
      validateStateEventsExtra({ sourceKind: "aci_faults", includeAci: false }),
    ).toThrow(/includeAci cannot be false/);
    expect(() =>
      validateStateEventsExtra({ includeChangeMarkers: "false" as never }),
    ).toThrow(/includeChangeMarkers must be a boolean/);
    expect(validateStateEventsExtra({ includeChangeMarkers: false })).toEqual({
      includeChangeMarkers: false,
    });
  });
});

describe("shortenDeviceLabel", () => {
  it("preserves IPv4 and IPv6 literals intact while shortening DNS hostnames", () => {
    expect(shortenDeviceLabel("192.0.2.11")).toBe("192.0.2.11");
    expect(shortenDeviceLabel("2001:db8::1")).toBe("2001:db8::1");
    expect(shortenDeviceLabel("leaf-01.dc1.local")).toBe("leaf-01");
    expect(shortenDeviceLabel("pod-1/node-201")).toBe("pod-1/node-201");
  });
});

describe("SPL builders & sensitive-field guards", () => {
  it("delegates syslog SPL to shared nxosSyslog adapter and respects includeAci", () => {
    const withAci = buildStateSyslogSearch({
      index: "cisco_dc",
      filter: { device: "leaf-01.dc1.local" },
      includeAci: true,
      maxRows: 256,
    });
    expect(withAci).toContain("index=cisco_dc");
    expect(withAci).toContain('sourcetype="cisco:ios"');
    expect(withAci).toContain('sourcetype="cisco:dc:nexus9k:syslog"');
    expect(withAci).toContain('sourcetype="cisco:aci"');
    expect(withAci).toContain('sourcetype="cisco:dc:aci:syslog"');
    expect(withAci).toContain('host="leaf-01.dc1.local"');
    expect(withAci).toContain("| head 257");
    expect(withAci.indexOf("| head 257")).toBeLessThan(
      withAci.indexOf("| table "),
    );
    for (const mnem of CONFIG_CHANGE_MNEMONICS) {
      expect(withAci).toContain(mnem);
    }
    for (const cat of EXCLUDED_AUTH_CATEGORIES) {
      expect(withAci).toContain(cat);
    }
    for (const cat of ["AUDIT", "SESSION", "LOGIN"]) {
      expect(withAci).toContain(cat);
    }
    expect(withAci.indexOf("AUDIT")).toBeLessThan(
      withAci.indexOf("| head 257"),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("state_events", withAci),
    ).not.toThrow();

    const withoutAci = buildStateSyslogSearch({
      index: "cisco_dc",
      includeAci: false,
      maxRows: 256,
    });
    expect(withoutAci).toContain('sourcetype="cisco:ios"');
    expect(withoutAci).not.toContain('sourcetype="cisco:aci"');
    expect(withoutAci).not.toContain('sourcetype="cisco:dc:aci:syslog"');
  });

  it("builds bounded allowlisted ACI fault/event SPL with head before table and no post-head where", () => {
    const spl = buildAciFaultEventSearch({
      index: "cisco_dc",
      filter: { device: "apic-01.dc1.local" },
      maxRows: 256,
    });
    expect(spl).toContain("index=cisco_dc");
    expect(spl).toContain('sourcetype="cisco:dc:aci:fault"');
    expect(spl).toContain('sourcetype="cisco:dc:aci:event"');
    expect(spl).toContain('sourcetype="cisco:dc:aci:class"');
    expect(spl).toContain('component="faultInst"');
    expect(spl).toContain('component="eventRecord"');
    expect(spl).toContain(
      '(host="apic-01.dc1.local" OR device="apic-01.dc1.local" OR apic_host="apic-01.dc1.local")',
    );
    expect(spl).toContain('sourcetype="cisco:dc:nexus9k:dme"');
    expect(spl).toContain("| head 257");
    expect(spl).toContain("| table ");
    expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
    const afterHead = spl.slice(spl.indexOf("| head 257"));
    expect(afterHead.toLowerCase()).not.toContain("| where");
    expect(() =>
      assertNoForbiddenFieldsInSpl("state_events", spl),
    ).not.toThrow();

    const allowSet = new Set(LENS_FIELD_ALLOWLISTS.state_events);
    for (const field of ACI_FAULT_EVENT_FIELDS) {
      expect(allowSet.has(field)).toBe(true);
    }
    for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
      expect(spl.toLowerCase()).not.toMatch(new RegExp(`\\b${forbidden}\\b`));
    }
  });

  it("filters APIC class repolls by native transition time before cap and dedup", () => {
    const spl = buildAciFaultEventSearch({
      index: "cisco_aci",
      maxRows: 256,
      earliest: 1796795280,
      latest: 1796796180,
    });
    const native = spl.indexOf("aci_native_epoch=if(");
    const where = spl.indexOf("aci_native_epoch>=1796795280");
    const head = spl.indexOf("| head 257");
    expect(native).toBeGreaterThan(0);
    expect(spl).toContain("`adm_iso_time(lastTransition)`");
    expect(spl).toContain("`adm_iso_time(created)`");
    expect(where).toBeGreaterThan(native);
    expect(head).toBeGreaterThan(where);
    expect(spl).toContain(
      "aci_is_class=1 AND isnotnull(coalesce(apic_host, host))",
    );
    expect(spl).toContain("| dedup _dk | head 257");
  });

  it("rejects SPL injection in filters and raw-events URL builder", () => {
    expect(() =>
      buildAciFaultEventSearch({
        index: "cisco_dc",
        filter: { device: 'apic" OR "1"="1' },
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);

    const url = buildStateEventsRawEventsUrl({
      index: "cisco_dc",
      rawHosts: ["192.0.2.11"],
      sourceCoverage: "syslog_only",
      includeAci: true,
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(url).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(url).toContain("192.0.2.11");

    expect(() =>
      buildStateEventsRawEventsUrl({
        index: "cisco_dc",
        rawHosts: ["bad host!"],
        sourceCoverage: "syslog_only",
        includeAci: true,
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalization & exclusions", () => {
  it("excludes config-change mnemonics and AAA/auth categories client-side", () => {
    const configRow = normalizeStateSyslogRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-01.dc1.local",
        sourcetype: "cisco:ios",
        syslog_msg:
          "%VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin on pts/0",
      },
      0,
    );
    expect(configRow).toBeUndefined();

    const cfgLogRow = normalizeStateSyslogRow(
      {
        _time: EARLIEST + 90,
        host: "leaf-01.dc1.local",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "PARSER",
        severity_id: "5",
        mnemonics: "CFGLOG_LOGGEDCMD",
        syslog_msg: "Logged command: router bgp 65001",
      },
      1,
    );
    expect(cfgLogRow).toBeUndefined();

    const authRow = normalizeStateSyslogRow(
      {
        _time: EARLIEST + 120,
        host: "leaf-01.dc1.local",
        sourcetype: "cisco:dc:nexus9k:syslog",
        category: "AUTHPRIV",
        severity_id: "6",
        mnemonics: "LOGIN_SUCCESS",
        syslog_msg: "user admin logged in",
      },
      2,
    );
    expect(authRow).toBeUndefined();

    const aciAuditRow = normalizeStateSyslogRow(
      {
        _time: EARLIEST + 130,
        host: "apic-01.dc1.local",
        sourcetype: "cisco:aci",
        syslog_msg:
          "%AUDIT-6-USER_LOGIN: user alice logged in from 198.51.100.5",
      },
      3,
    );
    expect(aciAuditRow).toBeUndefined();

    const aciSessionEvent = normalizeAciFaultEventRow(
      {
        _time: EARLIEST + 140,
        host: "apic-01.dc1.local",
        sourcetype: "cisco:dc:aci:event",
        component: "eventRecord",
        code: "E4200001",
        severity: "info",
        domain: "session",
        descr: "Session opened for user alice",
      },
      4,
    );
    expect(aciSessionEvent).toBeUndefined();
  });

  it("normalizes ACI faultInst and eventRecord rows while ignoring unrelated classes", () => {
    const fault = normalizeAciFaultEventRow(
      {
        _time: EARLIEST + 100,
        host: "apic-01.dc1.local",
        sourcetype: "cisco:dc:aci:fault",
        apic_host: "apic-01.dc1.local",
        component: "faultInst",
        code: "F0546",
        severity: "critical",
        domain: "infra",
        cause: "port-down",
        lifecycle: "raised",
        affected: "topology/pod-1/node-201/sys/phys-[eth1/1]/phys",
        descr: "Port eth1/1 is operationally down",
      },
      0,
    );
    expect(fault).toMatchObject({
      device: "pod-1/node-201",
      rawHost: "apic-01.dc1.local",
      domain: "aci_faults",
      domainLabel: "ACI Faults",
      severity: 2,
      codeOrMnemonic: "F0546",
    });

    const clearedFault = normalizeAciFaultEventRow(
      {
        _time: EARLIEST + 150,
        host: "apic-01.dc1.local",
        sourcetype: "cisco:dc:aci:class",
        component: "faultInst",
        code: "F0546",
        severity: "cleared",
        lifecycle: "cleared",
        affected: "topology/pod-1/node-201/sys/phys-[eth1/1]/phys",
      },
      1,
    );
    expect(clearedFault?.severity).toBe(6);

    const unrelated = normalizeAciFaultEventRow(
      {
        _time: EARLIEST + 180,
        host: "apic-01.dc1.local",
        sourcetype: "cisco:dc:aci:class",
        component: "topSystem",
        dn: "topology/pod-1/node-201/sys",
      },
      2,
    );
    expect(unrelated).toBeUndefined();
  });
});

describe("fixture aggregation, timelines, coverage & config recheck", () => {
  it("loads committed NDJSON fixtures and produces valid ITEM_IDs, KPIs, Matrix, Timeline, and DistributionBar", () => {
    const syslogRows = readFileSync(
      "fixtures/protocols/state_events/nxos_state_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const aciRows = readFileSync(
      "fixtures/protocols/state_events/aci_fault_event.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const events = [
      ...syslogRows
        .map((r, i) => normalizeStateSyslogRow(r, i))
        .filter((e): e is NonNullable<typeof e> => Boolean(e))
        .map((event) => ({ event, indexName: "cisco_dc" })),
      ...aciRows
        .map((r, i) => normalizeAciFaultEventRow(r, i))
        .filter((e): e is NonNullable<typeof e> => Boolean(e))
        .map((event) => ({ event, indexName: "cisco_dc" })),
    ];

    // topSystem row from aci_fault_event.ndjson is ignored -> 11 syslog + 3 aci = 14 events
    expect(events).toHaveLength(14);

    const analysis = buildStateEventsAnalysis({
      events,
      thresholds: resolveStateEventsThresholds(makeProfile()),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          profile: "state-events-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(analysis.verdictStatus).toBe("attention");
    expect(analysis.verdict).toContain("14 state changes across 6 devices");
    expect(analysis.kpis).toHaveLength(4);
    expect(analysis.rows.map((r) => r.device)).toEqual([
      "pod-1/node-201",
      "192.0.2.11",
      "leaf-01",
      "leaf-02",
      "spine-01",
      "apic-01",
    ]);
    // First 3 rows are flagged (pod-1/node-201 critical/major, 192.0.2.11 error + burst=5, leaf-01 critical)
    expect(analysis.rows.filter((r) => r.attention)).toHaveLength(3);
    expect(analysis.timelineEvents).toHaveLength(14);
    expect(analysis.matrixCols).toEqual([
      "Link",
      "BGP/OSPF/BFD",
      "STP/LACP",
      "HSRP/VRRP",
      "PIM",
      "ACI Faults",
    ]);
    expect(analysis.distribution.length).toBe(6);

    // Every row ID must pass parseProtocolLink ITEM_ID validation
    for (const row of analysis.rows) {
      const parsed = parseProtocolLink(
        new URLSearchParams({
          p_lens: "state_events",
          p_scope: "prod:dc1",
          p_earliest: String(EARLIEST),
          p_latest: String(NOW),
          p_item: row.id,
        }),
        NOW + 100,
      );
      expect(parsed.item).toBe(row.id);
    }
  });

  it("distinguishes none_observed from unknown when blocked, unavailable, or capped", async () => {
    const emptyComplete = buildStateEventsAnalysis({
      events: [],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_state_events", state: "complete" }],
      capped: false,
    });
    expect(emptyComplete.verdictStatus).toBe("none_observed");
    expect(emptyComplete.coverageStatus).toBe("none_observed");
    expect(emptyComplete.bannerState).toBe("empty");

    const emptyBlocked = buildStateEventsAnalysis({
      events: [],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          state: "blocked",
          detail: "Access denied",
        },
      ],
      capped: false,
    });
    expect(emptyBlocked.verdictStatus).toBe("unknown");
    expect(emptyBlocked.coverageStatus).toBe("unknown");
    expect(emptyBlocked.bannerState).toBe("blocked");

    const emptyCapped = buildStateEventsAnalysis({
      events: [],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_state_events", state: "partial" }],
      capped: true,
    });
    expect(emptyCapped.verdictStatus).toBe("unknown");
    expect(emptyCapped.bannerState).toBe("partial");

    // Partial multi-source: syslog succeeds with healthy event, ACI faults blocked
    const search = vi
      .fn()
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 60,
            host: "leaf-02.dc1.local",
            sourcetype: "cisco:ios",
            syslog_msg:
              "%LINK-5-CHANGED: Interface eth1/1, changed state to up",
          },
        ],
        warnings: [],
        errors: [],
        truncated: false,
      })
      .mockRejectedValueOnce(new SearchAccessDeniedError());

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile()],
      });

    try {
      const summary = await summarizeStateEvents(
        { search },
        makeRequest(),
        makeConfig([makeProfile()]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(summary.status).toBe("attention");
    } finally {
      spy.mockRestore();
    }
  });

  it("triggers stale_config when adm_protocol_profiles fingerprint changes mid-run", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
      truncated: false,
    });
    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile({ index: "other_index" })],
      });

    try {
      const res = await investigateStateEvents(
        { search },
        makeRequest(),
        makeConfig([makeProfile()], "stale-fingerprint"),
        new AbortController().signal,
      );
      expect(res.bannerState).toBe("stale_config");
      expect(res.coverageLabel).toBe("Stale config");
    } finally {
      spy.mockRestore();
    }
  });

  it("skips ACI fault queries and ACI syslog sourcetypes when includeAci is false", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
      truncated: false,
    });
    const profile = makeProfile({
      extra: { includeAci: false, includeChangeMarkers: false },
    });
    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([profile]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(1 + MULTI_VENDOR_SOURCE_KINDS.length);
    const spls = search.mock.calls.map((c) => c[0].search as string);
    expect(spls.some((s) => s.includes('sourcetype="cisco:ios"'))).toBe(true);
    for (const spl of spls) {
      expect(spl).not.toContain('sourcetype="cisco:aci"');
      expect(spl).not.toContain('sourcetype="cisco:dc:aci:syslog"');
      expect(spl).not.toContain("faultInst");
    }
    expect(res.includeAci).toBe(false);
    expect(res.verdictStatus).toBe("none_observed");

    // In syslog-only mode with includeAci: false and includeChangeMarkers: false, only the single Cisco syslog search runs.
    search.mockClear();
    await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          extra: {
            sourceKind: "syslog",
            includeAci: false,
            includeChangeMarkers: false,
          },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(1);
    const syslogOnlySpl = search.mock.calls[0][0].search as string;
    expect(syslogOnlySpl).toContain('sourcetype="cisco:ios"');
    expect(syslogOnlySpl).not.toContain('sourcetype="cisco:aci"');
    expect(syslogOnlySpl).not.toContain("faultInst");
  });

  it("preserves ACI events from a second profile when profile 1 sets includeAci: false", async () => {
    const profile1 = makeProfile({
      id: "state-syslog-only",
      index: "nxos_idx",
      extra: {
        sourceKind: "syslog",
        includeAci: false,
        includeChangeMarkers: false,
      },
    });
    const profile2 = makeProfile({
      id: "state-aci-faults",
      index: "aci_idx",
      extra: {
        sourceKind: "aci_faults",
        includeAci: true,
        includeChangeMarkers: false,
      },
    });

    const search = vi
      .fn()
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 60,
            host: "leaf-02.dc1.local",
            sourcetype: "cisco:ios",
            syslog_msg:
              "%LINK-5-CHANGED: Interface eth1/1, changed state to up",
          },
        ],
        warnings: [],
        errors: [],
        truncated: false,
      })
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 120,
            host: "apic-01.dc1.local",
            sourcetype: "cisco:dc:aci:fault",
            component: "faultInst",
            code: "F0546",
            severity: "critical",
            domain: "infra",
            affected: "topology/pod-1/node-201/sys/phys-[eth1/1]/phys",
            descr: "Port eth1/1 is operationally down",
          },
        ],
        warnings: [],
        errors: [],
        truncated: false,
      });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([profile1, profile2]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(2);
    expect(res.includeAci).toBe(true);
    expect(res.sourceMode).toBe("syslog_and_aci_faults");
    expect(res.rows.map((r) => r.device)).toContain("pod-1/node-201");
    expect(res.rows.map((r) => r.device)).toContain("leaf-02");
  });

  it("reports unknown (never none_observed) when returned rows could not be normalized", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 60,
          host: "leaf-01.dc1.local",
          sourcetype: "cisco:ios",
          syslog_msg: "unstructured log without mnemonic",
        },
        {
          _time: EARLIEST + 90,
          host: "leaf-02.dc1.local",
          sourcetype: "cisco:dc:nexus9k:syslog",
        },
      ],
      warnings: [],
      errors: [],
      truncated: false,
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest({ filter: undefined }),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.verdictStatus).toBe("unknown");
    expect(res.coverageStatus).toBe("unknown");
    expect(res.bannerState).toBe("unavailable");
    expect(res.bannerReason).toBe(
      "2 rows returned but could not be normalized.",
    );
    expect(res.verdict).toBe("2 rows returned but could not be normalized.");
  });

  it("pushes canonical interface variants before head and matches Ethernet1/1 without matching Ethernet1/10", async () => {
    const syslogSpl = buildStateSyslogSearch({
      index: "cisco_dc",
      filter: { device: "leaf-01", iface: "eth1/1" },
      maxRows: 256,
    });
    expect(syslogSpl).toContain('"eth1/1"');
    expect(syslogSpl).toContain('"Ethernet1/1"');
    expect(syslogSpl.indexOf('"Ethernet1/1"')).toBeLessThan(
      syslogSpl.indexOf("| head"),
    );

    const aciSpl = buildAciFaultEventSearch({
      index: "cisco_dc",
      filter: { iface: "eth1/1" },
      maxRows: 256,
    });
    expect(aciSpl).toContain('dn="*[eth1/1]*"');
    expect(aciSpl.indexOf('dn="*[eth1/1]*"')).toBeLessThan(
      aciSpl.indexOf("| head"),
    );

    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 60,
          host: "leaf-01.dc1.local",
          sourcetype: "cisco:dc:nexus9k:syslog",
          mnemonic: "ETHPORT-3-IF_DOWN_LINK_FAILURE",
          facility: "ETHPORT",
          severity: "3",
          interface: "Ethernet1/1",
          syslog_msg: "Interface Ethernet1/1 is down (Link failure)",
        },
        {
          _time: EARLIEST + 90,
          host: "leaf-01.dc1.local",
          sourcetype: "cisco:dc:nexus9k:syslog",
          mnemonic: "ETHPORT-3-IF_DOWN_LINK_FAILURE",
          facility: "ETHPORT",
          severity: "3",
          interface: "Ethernet1/10",
          syslog_msg: "Interface Ethernet1/10 is down (Link failure)",
        },
      ],
      warnings: [],
      errors: [],
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest({ filter: { iface: "eth1/1" } }),
      makeConfig([makeProfile({ extra: { sourceKind: "syslog" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].eventCount).toBe(1);
    expect(res.rows[0].transitions[0].interfaceOrDn).toBe("Ethernet1/1");
  });

  it("scopes _index_earliest only to nexus9k:dme faults and dedupes repeated polled NX-OS faults", async () => {
    const spl = buildAciFaultEventSearch({
      index: "cisco_dc",
      maxRows: 256,
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(spl).toContain(
      `sourcetype="cisco:dc:aci:fault" OR sourcetype="cisco:dc:aci:event"`,
    );
    expect(spl).toContain(`earliest=${EARLIEST} latest=${NOW}`);
    const idxEarliest = Math.max(EARLIEST, NOW - 1800);
    expect(spl).toContain(
      `sourcetype="cisco:dc:nexus9k:dme" (component="faultInst" OR component="eventRecord") ((earliest=${EARLIEST} latest=${NOW}) OR (_index_earliest=${idxEarliest} _index_latest=${NOW}))`,
    );
    expect(spl.indexOf("| dedup ")).toBeGreaterThan(-1);
    expect(spl.indexOf("| dedup ")).toBeLessThan(spl.indexOf("| head 257"));

    const repeatedFault = {
      _time: EARLIEST - 86400,
      host: "198.18.131.4",
      sourcetype: "cisco:dc:nexus9k:dme",
      component: "faultInst",
      dn: "sys/intf/encrtd-[spo512.10]/rtvrfMbr/fault-F1680",
      code: "F1680",
      severity: "warning",
      lifecycle: "raised",
      cause: "config-failure",
      descr: "RtVrfMbr configuration failure.",
    };
    const search = vi.fn().mockResolvedValue({
      rows: [repeatedFault, repeatedFault, repeatedFault],
      warnings: [],
      errors: [],
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "aci_faults" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].eventCount).toBe(1);
    expect(res.rows[0].transitions[0].domainLabel).toBe("NX-OS Faults");
  });
});

describe("multi-vendor SC4S operational syslog upgrade (Task 1B.2)", () => {
  it("accepts all vendor sourceKinds in validateStateEventsExtra and names them in errors", () => {
    for (const kind of MULTI_VENDOR_SOURCE_KINDS) {
      expect(validateStateEventsExtra({ sourceKind: kind })).toEqual({
        sourceKind: kind,
      });
      const resolved = resolveStateEventsThresholds(
        makeProfile({ extra: { sourceKind: kind } }),
      );
      expect(resolved.sourceKind).toBe(kind);
    }
    expect(() =>
      validateStateEventsExtra({ sourceKind: "invalid_vendor" as never }),
    ).toThrow(
      /arista_eos.*juniper_junos.*pan_system.*fortigate_event.*f5_syslog.*cisco_asa_ftd.*k8s_events/,
    );
  });

  it("dispatches matching multiVendorSyslog builder per vendor sourceKind and all builders in auto mode with | head before | table and no forbidden fields", async () => {
    const expectedSourcetypeSnippets: Record<
      (typeof MULTI_VENDOR_SOURCE_KINDS)[number],
      string
    > = {
      arista_eos: 'sourcetype="arista:eos"',
      juniper_junos: 'sourcetype="juniper:junos:structured"',
      pan_system: 'sourcetype="pan:system"',
      fortigate_event: 'sourcetype="fortigate_event"',
      f5_syslog: 'sourcetype="f5:bigip:syslog"',
      cisco_asa_ftd: 'sourcetype="cisco:asa"',
    };

    for (const kind of MULTI_VENDOR_SOURCE_KINDS) {
      const spl = buildMultiVendorStateSearch({
        kind,
        index: "netops",
        filter: { device: "edge-01" },
        maxRows: 256,
      });
      expect(spl).toContain(expectedSourcetypeSnippets[kind]);
      expect(spl).toContain("| head 257");
      expect(spl).toContain("| table ");
      expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
      const afterHead = spl.slice(spl.indexOf("| head 257"));
      expect(afterHead.toLowerCase()).not.toContain("| where");
      expect(() =>
        assertNoForbiddenFieldsInSpl("state_events", spl),
      ).not.toThrow();
      for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
        expect(spl.toLowerCase()).not.toMatch(new RegExp(`\\b${forbidden}\\b`));
      }

      const search = vi.fn().mockResolvedValue({
        rows: [],
        warnings: [],
        errors: [],
        truncated: false,
      });
      await investigateStateEvents(
        { search },
        makeRequest({ filter: { device: "edge-01" } }),
        makeConfig([
          makeProfile({
            index: "netops",
            extra: { sourceKind: kind, includeChangeMarkers: false },
          }),
        ]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(search).toHaveBeenCalledTimes(1);
      expect(search.mock.calls[0][0].search).toBe(spl);
    }

    // Auto mode dispatches Cisco syslog + ACI faults + all 6 multi-vendor searches in parallel.
    const autoSearch = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
      truncated: false,
    });
    const autoRes = await investigateStateEvents(
      { search: autoSearch },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "auto", includeChangeMarkers: false },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(autoSearch).toHaveBeenCalledTimes(
      2 + MULTI_VENDOR_SOURCE_KINDS.length,
    );
    const autoSpls = autoSearch.mock.calls.map((c) => c[0].search as string);
    expect(autoSpls.some((s) => s.includes('sourcetype="cisco:ios"'))).toBe(
      true,
    );
    expect(autoSpls.some((s) => s.includes('component="faultInst"'))).toBe(
      true,
    );
    for (const kind of MULTI_VENDOR_SOURCE_KINDS) {
      expect(
        autoSpls.some((s) => s.includes(expectedSourcetypeSnippets[kind])),
      ).toBe(true);
    }
    expect(autoRes.outcomes).toHaveLength(2 + MULTI_VENDOR_SOURCE_KINDS.length);
  });

  it("excludes AAA/CLI-audit/config-change/VPN-user leak attempts across every vendor", async () => {
    const leakRows = readFileSync(
      "fixtures/protocols/state_events/multi_vendor_excluded_leaks.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    expect(leakRows.length).toBeGreaterThanOrEqual(11);
    for (let i = 0; i < leakRows.length; i += 1) {
      expect(normalizeStateMultiVendorRow(leakRows[i], i)).toBeUndefined();
    }

    // Even if a Splunk query returned leak rows, investigateStateEvents drops them
    // and never leaks usernames/config/audit events or misreports unparsed rows.
    const search = vi.fn().mockImplementation(async ({ search: spl }) => {
      const s = String(spl);
      if (s.includes('sourcetype="cisco:ios"')) {
        return {
          rows: leakRows.filter(
            (r) =>
              String(r.sourcetype).startsWith("cisco:dc:") ||
              r.sourcetype === "cisco:ios",
          ),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="arista:eos"')) {
        return {
          rows: leakRows.filter((r) => r.sourcetype === "arista:eos"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="juniper:junos:structured"')) {
        return {
          rows: leakRows.filter(
            (r) => r.sourcetype === "juniper:junos:structured",
          ),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="pan:system"')) {
        return {
          rows: leakRows.filter((r) => r.sourcetype === "pan:system"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="fortigate_event"')) {
        return {
          rows: leakRows.filter(
            (r) =>
              r.sourcetype === "fortigate_event" ||
              r.sourcetype === "fgt_event",
          ),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="f5:bigip:syslog"')) {
        return {
          rows: leakRows.filter((r) => r.sourcetype === "f5:bigip:syslog"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="cisco:asa"')) {
        return {
          rows: leakRows.filter((r) => r.sourcetype === "cisco:asa"),
          warnings: [],
          errors: [],
        };
      }
      return { rows: [], warnings: [], errors: [] };
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toEqual([]);
    expect(res.timelineEvents).toEqual([]);
    expect(res.verdictStatus).toBe("none_observed");
  });

  it("unions multi-vendor operational events (BGP/OSPF/HA/interface) with Cisco/ACI onto SwimlaneTimeline and Device × Domain HeatMatrix", async () => {
    const mvRows = readFileSync(
      "fixtures/protocols/state_events/multi_vendor_state_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const normalizedMv = mvRows
      .map((r, i) => normalizeStateMultiVendorRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    expect(normalizedMv).toHaveLength(mvRows.length);
    expect(new Set(normalizedMv.map((e) => e.sourceKind))).toEqual(
      new Set([
        "sc4s_arista_eos",
        "sc4s_juniper_junos",
        "sc4s_pan_system",
        "sc4s_fortigate_event",
        "sc4s_f5_syslog",
        "sc4s_cisco_asa_ftd",
      ]),
    );

    const search = vi.fn().mockImplementation(async ({ search: spl }) => {
      const s = String(spl);
      if (s.includes('sourcetype="cisco:ios"')) {
        return {
          rows: [
            {
              _time: EARLIEST + 60,
              host: "leaf-01.dc1.local",
              sourcetype: "cisco:ios",
              syslog_msg:
                "%ETHPORT-3-IF_DOWN_LINK_FAILURE: Interface Ethernet1/10 is down (Link failure)",
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('component="faultInst"')) {
        return {
          rows: [
            {
              _time: EARLIEST + 120,
              host: "apic-01.dc1.local",
              sourcetype: "cisco:dc:aci:fault",
              component: "faultInst",
              code: "F0546",
              severity: "critical",
              domain: "infra",
              affected: "topology/pod-1/node-201/sys/phys-[eth1/1]/phys",
              descr: "Port eth1/1 is operationally down",
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="arista:eos"')) {
        return {
          rows: mvRows.filter((r) => r.sourcetype === "arista:eos"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="juniper:junos:structured"')) {
        return {
          rows: mvRows.filter(
            (r) => r.sourcetype === "juniper:junos:structured",
          ),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="pan:system"')) {
        return {
          rows: mvRows.filter((r) => r.sourcetype === "pan:system"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="fortigate_event"')) {
        return {
          rows: mvRows.filter(
            (r) =>
              r.sourcetype === "fortigate_event" ||
              r.sourcetype === "fgt_event",
          ),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="f5:bigip:syslog"')) {
        return {
          rows: mvRows.filter((r) => r.sourcetype === "f5:bigip:syslog"),
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="cisco:asa"')) {
        return {
          rows: mvRows.filter(
            (r) =>
              r.sourcetype === "cisco:asa" ||
              r.sourcetype === "cisco:ftd:syslog",
          ),
          warnings: [],
          errors: [],
        };
      }
      return { rows: [], warnings: [], errors: [] };
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.verdictStatus).toBe("attention");
    expect(res.rows.map((r) => r.device)).toEqual(
      expect.arrayContaining([
        "eos-spine-01",
        "junos-edge-01",
        "pa-fw-01",
        "fgt-edge-01",
        "bigip-01",
        "asa-fw-01",
        "ftd-fw-01",
        "leaf-01",
        "pod-1/node-201",
      ]),
    );
    expect(res.timelineEvents).toHaveLength(mvRows.length + 2);
    expect(res.matrixRows).toEqual(
      expect.arrayContaining(["eos-spine-01", "junos-edge-01", "pa-fw-01"]),
    );
    expect(res.matrixCols).toEqual(
      expect.arrayContaining([
        "Link",
        "BGP/OSPF/BFD",
        "HSRP/VRRP",
        "ACI Faults",
      ]),
    );
    expect(
      res.matrixCells.some(
        (c) => c.row === "eos-spine-01" && c.col === "BGP/OSPF/BFD",
      ),
    ).toBe(true);
    expect(
      res.matrixCells.some(
        (c) => c.row === "pa-fw-01" && c.col === "HSRP/VRRP",
      ),
    ).toBe(true);
    expect(
      res.matrixCells.some((c) => c.row === "fgt-edge-01" && c.col === "Link"),
    ).toBe(true);
  });

  it("reports unknown (never none_observed) when a vendor source is blocked or unavailable", async () => {
    const blockedRes = await investigateStateEvents(
      { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "pan_system" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedRes.verdictStatus).toBe("unknown");
    expect(blockedRes.coverageStatus).toBe("unknown");
    expect(blockedRes.bannerState).toBe("blocked");

    const unavailRes = await investigateStateEvents(
      { search: vi.fn().mockRejectedValue(new Error("Splunk timeout")) },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "arista_eos" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(unavailRes.verdictStatus).toBe("unknown");
    expect(unavailRes.coverageStatus).toBe("unknown");
    expect(unavailRes.bannerState).toBe("unavailable");
  });
});

describe("redacted config-change marker overlay (Task 1C.3)", () => {
  it("validate.ts stays free of adapter and React imports", () => {
    const validateSrc = readFileSync(
      new URL("./validate.ts", import.meta.url),
      "utf8",
    );
    expect(validateSrc).not.toMatch(/^\s*import\s/m);
  });

  it("pan:config SPL never selects cmd, user, xpath, or _raw and uses only allowlisted fields", () => {
    const panSpl = buildPanConfigChangeSearch({
      index: "netops",
      filter: { device: "pa-fw-01.dc1.local" },
      maxRows: 256,
    });
    expect(panSpl).toContain("index=netops");
    expect(panSpl).toContain('sourcetype="pan:config"');
    expect(panSpl).toContain('host="pa-fw-01.dc1.local"');
    expect(panSpl).toContain("| head 257");
    expect(panSpl).toContain("| table ");
    expect(panSpl.indexOf("| head 257")).toBeLessThan(
      panSpl.indexOf("| table "),
    );
    expect(
      panSpl.slice(panSpl.indexOf("| head 257")).toLowerCase(),
    ).not.toContain("| where");
    expect(panSpl).not.toMatch(
      /\b(cmd|command|user|username|admin|login|xpath|diff|_raw|before_change_detail|after_change_detail)\b/i,
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("state_events", panSpl),
    ).not.toThrow();

    const corrSpl = buildChangeCorrelationOverlaySearch({
      index: "netops",
      includeAci: true,
      maxRows: 256,
    });
    expect(corrSpl).toContain('sourcetype="cisco:dnac:audit:logs"');
    expect(corrSpl).toContain('sourcetype="cisco:sdwan:audit:logs"');
    expect(corrSpl).toContain('component="aaaModLR"');
    expect(corrSpl).not.toMatch(
      /\b(user|userId|loguser|descr|changeSet|details|additionalDetails|auditdetails|logmessage|_raw)\b/i,
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("state_events", corrSpl),
    ).not.toThrow();
  });

  it("snow change window SPL and normalizer use number + window only and omit short_description", () => {
    const snowSpl = buildSnowChangeWindowSearch({
      index: "servicenow",
      earliest: EARLIEST,
      latest: NOW,
      maxRows: 256,
    });
    expect(snowSpl).toContain("index=servicenow");
    expect(snowSpl).toContain('sourcetype="snow:change_request"');
    expect(snowSpl).toContain(`_chg_start <= ${NOW}`);
    expect(snowSpl).toContain(`_chg_end >= ${EARLIEST}`);
    expect(snowSpl).toContain("| head 257");
    expect(snowSpl.indexOf("| head 257")).toBeLessThan(
      snowSpl.indexOf("| table "),
    );
    expect(snowSpl).not.toMatch(
      /\b(short_description|description|assigned_to|requested_by|user|username|_raw)\b/i,
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("state_events", snowSpl),
    ).not.toThrow();

    const overlapping = normalizeChangeMarkerRow(
      {
        _time: EARLIEST + 300,
        host: "snow-ta-01.dc1.local",
        sourcetype: "snow:change_request",
        number: "CHG0030001",
        dv_state: "Closed",
        work_start: "2025-11-27 12:35:00",
        work_end: "2025-11-27 12:55:00",
        short_description:
          "SECRET_HOST_AND_USER alice@example.com bgp password",
        assigned_to: "alice",
      },
      0,
      { earliest: EARLIEST, latest: NOW },
    );
    expect(overlapping).toMatchObject({
      changeSource: "snow",
      changeId: "CHG0030001",
      stateLabel: "Closed",
      kind: "neutral",
    });
    expect(overlapping?.changeWindow).toContain("2025-11-27");
    const serialized = JSON.stringify(overlapping);
    expect(serialized).not.toContain("SECRET_HOST_AND_USER");
    expect(serialized).not.toContain("alice");
    expect(serialized).not.toContain("bgp password");

    const nonOverlapping = normalizeChangeMarkerRow(
      {
        sourcetype: "snow:change_request",
        number: "CHG0030099",
        dv_state: "Scheduled",
        start_date: "2025-11-27 14:00:00",
        end_date: "2025-11-27 15:00:00",
      },
      1,
      { earliest: EARLIEST, latest: NOW },
    );
    expect(nonOverlapping).toBeUndefined();
  });

  it("overlays redacted markers onto SwimlaneTimeline without leaking command, diff, xpath, or user", async () => {
    const overlayRows = readFileSync(
      "fixtures/protocols/state_events/change_overlay.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const search = vi.fn().mockImplementation(async ({ search: spl }) => {
      const s = String(spl);
      if (s.includes('sourcetype="pan:system"')) {
        return {
          rows: [
            {
              _time: EARLIEST + 600,
              host: "pa-fw-01.dc1.local",
              sourcetype: "pan:system",
              subtype: "ha",
              severity_id: "3",
              eventid: "ha-state-change",
              syslog_msg: "HA Group 1: state changed from active to passive",
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="pan:config"')) {
        const panRow = overlayRows.find((r) => r.sourcetype === "pan:config")!;
        return {
          rows: [
            {
              ...panRow,
              change_source: "pan_config",
              change_id: panRow.seqno,
              cmd: "set network interface ethernet1/1 secret-cmd",
              diff: "SECRET_DIFF_VALUE",
              xpath: "/config/devices/entry/secret-xpath",
              user: "superadmin-alice",
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="snow:change_request"')) {
        const snowOverlapping = overlayRows.find(
          (r) => r.number === "CHG0030001",
        )!;
        const wStart = Math.floor(Date.UTC(2025, 10, 27, 12, 35, 0) / 1000);
        const wEnd = Math.floor(Date.UTC(2025, 10, 27, 12, 55, 0) / 1000);
        return {
          rows: [
            {
              _time: wStart,
              host: snowOverlapping.host,
              sourcetype: "snow:change_request",
              change_source: "snow",
              change_id: "CHG0030001",
              change_window: `${wStart}..${wEnd}`,
              lifecycle: "Closed",
              short_description: "LEAKED_SHORT_DESC user bob",
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      if (s.includes('sourcetype="cisco:dnac:audit:logs"')) {
        return {
          rows: [
            {
              _time: EARLIEST + 660,
              host: "cat-center-01.dc1.local",
              sourcetype: "cisco:dnac:audit:logs",
              change_source: "catalyst_audit",
              change_id: "dnac-inst-90012",
              userId: "secret-dnac-user",
              details: { secret: "token123" },
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      return { rows: [], warnings: [], errors: [] };
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([makeProfile({ index: "netops" })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(res.includeChangeMarkers).toBe(true);
    expect(res.changeOverlayCoverage).toBe("covered");
    expect(res.changeMarkers).toHaveLength(3);
    expect(res.rows.map((r) => r.device)).toEqual(["pa-fw-01"]);

    const markerEvents = res.timelineEvents.filter(
      (e) => e.kind === "info" || e.kind === "neutral",
    );
    expect(markerEvents.map((e) => e.label)).toEqual(
      expect.arrayContaining([
        "Config commit (redacted)",
        "Change window · CHG0030001 (Closed)",
        "Config audit (redacted)",
      ]),
    );
    expect(markerEvents.some((e) => e.lane === "pa-fw-01")).toBe(true);
    expect(markerEvents.some((e) => e.lane === "Change window")).toBe(true);

    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain("secret-cmd");
    expect(serialized).not.toContain("SECRET_DIFF_VALUE");
    expect(serialized).not.toContain("secret-xpath");
    expect(serialized).not.toContain("superadmin-alice");
    expect(serialized).not.toContain("LEAKED_SHORT_DESC");
    expect(serialized).not.toContain("secret-dnac-user");
    expect(serialized).not.toContain("token123");
  });

  it("skips command-only events without an opaque ID and marks overlay not_covered", () => {
    const commandOnly = normalizeChangeMarkerRow(
      {
        _time: EARLIEST + 100,
        host: "pa-fw-01.dc1.local",
        sourcetype: "pan:config",
        cmd: "set deviceconfig system hostname bad",
        user: "admin",
      },
      0,
    );
    expect(commandOnly).toBeUndefined();

    const analysis = buildStateEventsAnalysis({
      events: [],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_state_events", state: "complete" }],
      capped: false,
      changeMarkers: [],
      includeChangeMarkers: true,
      changeOverlayNotCovered: true,
    });
    expect(analysis.changeOverlayCoverage).toBe("not_covered");
    expect(analysis.timelineEvents).toEqual([]);
  });

  it("dispatches zero overlay searches when includeChangeMarkers is false", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
      truncated: false,
    });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "auto", includeChangeMarkers: false },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(search).toHaveBeenCalledTimes(2 + MULTI_VENDOR_SOURCE_KINDS.length);
    const spls = search.mock.calls.map((c) => String(c[0].search));
    for (const spl of spls) {
      expect(spl).not.toContain('sourcetype="pan:config"');
      expect(spl).not.toContain('sourcetype="snow:change_request"');
      expect(spl).not.toContain('sourcetype="cisco:dnac:audit:logs"');
    }
    expect(res.includeChangeMarkers).toBe(false);
    expect(res.changeOverlayCoverage).toBe("disabled");
    expect(res.changeMarkers).toEqual([]);
  });

  it("fails closed as not_covered for unqualified k8s_events without invented searches", async () => {
    const search = vi.fn();
    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "k8s_events",
          extra: { sourceKind: "k8s_events" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(res.verdictStatus).toBe("not_covered");
  });

  it("uses upper(category) for extra privacy exclusions and flags unknown Junos severity as unknown rather than ok", () => {
    const syslogSpl = buildStateSyslogSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    expect(syslogSpl).toContain('upper(category)!="AUDIT"');
    expect(syslogSpl).toContain('upper(category)!="SESSION"');
    expect(syslogSpl).toContain('upper(category)!="LOGIN"');

    const junosEv = normalizeStateMultiVendorRow(
      {
        _time: EARLIEST + 60,
        host: "junos-edge-01",
        sourcetype: "juniper:junos:structured",
        category: "rpd",
        mnemonics: "RPD_BGP_NEIGHBOR_STATE_CHANGED",
        syslog_msg: "BGP neighbor state changed",
      },
      0,
    )!;
    expect(junosEv.severityKnown).toBe(false);
    expect(junosEv.severityLabel).toBe("Unknown");
    expect(junosEv.codeOrMnemonic).toBe("RPD-RPD_BGP_NEIGHBOR_STATE_CHANGED");

    const analysis = buildStateEventsAnalysis({
      events: [{ event: junosEv, indexName: "netops" }],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        { source: "protocol_state_events", profile: "p1", state: "complete" },
      ],
      capped: false,
    });
    expect(analysis.rows[0].status).toBe("unknown");
    expect(analysis.verdictStatus).toBe("unknown");
    expect(analysis.kpis.find((k) => k.id === "critical-events")?.status).toBe(
      "unknown",
    );
  });

  it(
    "dispatches auto jobs serially (max in-flight 1), avoids 60s queue timeouts across 50s jobs, and stops on abort",
    { timeout: 30_000 },
    async () => {
      // Part 1: max in-flight = 1
      let inFlight = 0;
      let maxInFlight = 0;
      let resolveCurrent: (() => void) | undefined;
      const serialClient: SearchClient = {
        search: vi.fn((req) => {
          inFlight += 1;
          maxInFlight = Math.max(maxInFlight, inFlight);
          return new Promise<RunResult>((resolve, reject) => {
            const onAbort = () => {
              inFlight -= 1;
              reject(new Error("aborted"));
            };
            req.signal.addEventListener("abort", onAbort, { once: true });
            resolveCurrent = () => {
              req.signal.removeEventListener("abort", onAbort);
              inFlight -= 1;
              resolve({ rows: [], warnings: [], errors: [] });
            };
          });
        }),
      };
      const totalAutoJobs = 2 + MULTI_VENDOR_SOURCE_KINDS.length + 3;
      const inv = investigateStateEvents(
        serialClient,
        makeRequest(),
        makeConfig([
          makeProfile({ index: "netops", extra: { sourceKind: "auto" } }),
        ]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      for (let i = 0; i < totalAutoJobs; i += 1) {
        await vi.waitFor(() => expect(resolveCurrent).toBeDefined(), {
          interval: 1,
        });
        expect(inFlight).toBe(1);
        const r = resolveCurrent!;
        resolveCurrent = undefined;
        r();
      }
      const serialRes = await inv;
      expect(maxInFlight).toBe(1);
      expect(serialClient.search).toHaveBeenCalledTimes(totalAutoJobs);
      expect(serialRes.outcomes.length).toBeGreaterThanOrEqual(
        2 + MULTI_VENDOR_SOURCE_KINDS.length,
      );

      // Part 2: fake timers — N × 50s jobs never hit SEARCH_QUEUE_TIMEOUT_DETAIL
      vi.useFakeTimers({
        toFake: [
          "setTimeout",
          "clearTimeout",
          "setInterval",
          "clearInterval",
          "Date",
        ],
      });
      const slowController = new AbortController();
      try {
        const slowClient: SearchClient = {
          search: vi.fn((req) => {
            req.onLifecycle?.({ state: "creating" });
            return new Promise<RunResult>((resolve, reject) => {
              const onAbort = () => {
                clearTimeout(timer);
                req.onLifecycle?.({ state: "released" });
                reject(new Error("aborted"));
              };
              const timer = setTimeout(() => {
                req.signal.removeEventListener("abort", onAbort);
                resolve({ rows: [], warnings: [], errors: [] });
              }, 50_000);
              req.signal.addEventListener("abort", onAbort, { once: true });
            });
          }),
        };
        let settled = false;
        const pending = investigateStateEvents(
          slowClient,
          makeRequest(),
          makeConfig([
            makeProfile({ index: "netops", extra: { sourceKind: "auto" } }),
          ]),
          slowController.signal,
          { skipConfigRecheck: true },
        ).finally(() => {
          settled = true;
        });
        let timerSteps = 0;
        while (!settled) {
          if (vi.getTimerCount() > 0) {
            if (timerSteps >= 80) break;
            timerSteps += 1;
            await vi.advanceTimersByTimeAsync(10_000);
          } else {
            await new Promise<void>((resolve) => setImmediate(resolve));
          }
        }
        const slowRes = await pending;
        expect(
          slowRes.outcomes.some(
            (o) => o.detail === SEARCH_QUEUE_TIMEOUT_DETAIL,
          ),
        ).toBe(false);
        expect(slowRes.outcomes.every((o) => o.state === "complete")).toBe(
          true,
        );
      } finally {
        slowController.abort();
        vi.useRealTimers();
      }

      // Part 3: AbortSignal aborts in-flight job and prevents later jobs from starting
      const abortCtrl = new AbortController();
      const abortSearch = vi.fn(() => {
        abortCtrl.abort();
        return Promise.reject(new Error("aborted"));
      });
      await expect(
        investigateStateEvents(
          { search: abortSearch },
          makeRequest(),
          makeConfig([
            makeProfile({ index: "netops", extra: { sourceKind: "auto" } }),
          ]),
          abortCtrl.signal,
          { skipConfigRecheck: true },
        ),
      ).rejects.toThrow();
      expect(abortSearch).toHaveBeenCalledTimes(1);
    },
  );

  it("prefixes count KPIs with >= and lower-bound hint when capped, and marks non-attention KPIs/rows/matrixCells unknown when capped or partial", () => {
    const infoEv = normalizeStateSyslogRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-healthy-01.dc1.local",
        sourcetype: "cisco:ios",
        category: "ETHPORT",
        severity_id: 5,
        mnemonics: "IF_UP",
        syslog_msg: "Interface Ethernet1/1 is up",
      },
      0,
    )!;

    const cappedAnalysis = buildStateEventsAnalysis({
      events: [{ event: infoEv, indexName: "cisco_dc" }],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          profile: "state-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });

    expect(cappedAnalysis.rows[0]?.status).toBe("unknown");
    expect(cappedAnalysis.matrixCells[0]?.status).toBe("unknown");
    for (const kpi of cappedAnalysis.kpis) {
      expect(kpi.value).toMatch(/^≥ /);
      expect(kpi.hint).toContain("(lower bound; sample capped)");
      expect(kpi.status).toBe("unknown");
    }

    const partialUncapped = buildStateEventsAnalysis({
      events: [{ event: infoEv, indexName: "cisco_dc" }],
      thresholds: resolveStateEventsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          profile: "state-dc1",
          state: "complete",
        },
        {
          source: "protocol_state_events",
          profile: "state-dc2",
          state: "blocked",
          detail: "Denied",
        },
      ],
      capped: false,
    });
    expect(partialUncapped.rows[0]?.status).toBe("unknown");
    expect(partialUncapped.matrixCells[0]?.status).toBe("unknown");
    for (const kpi of partialUncapped.kpis) {
      expect(kpi.status).toBe("unknown");
      expect(kpi.value).not.toMatch(/^≥ /);
    }
  });

  it("reports changeOverlayCoverage unknown (never none_observed) when a capped change-overlay returns zero markers", async () => {
    const search = vi
      .fn()
      .mockImplementation(async (req: { search: string }) => {
        if (req.search.includes('sourcetype="pan:config"')) {
          return {
            rows: [],
            truncated: true,
            warnings: [],
            errors: [],
          };
        }
        return {
          rows: [],
          truncated: false,
          warnings: [],
          errors: [],
        };
      });

    const res = await investigateStateEvents(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "netops",
          extra: { sourceKind: "syslog", includeChangeMarkers: true },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(res.changeMarkers).toEqual([]);
    expect(res.changeOverlayCoverage).toBe("unknown");
  });
});
