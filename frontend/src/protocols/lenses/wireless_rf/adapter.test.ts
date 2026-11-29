import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  assertNoForbiddenFieldsInSpl,
  LENS_FIELD_ALLOWLISTS,
  projectRowToLensAllowlist,
} from "../../shared/fields";
import {
  buildWirelessRfAnalysis,
  buildWirelessRfArubaSearch,
  buildWirelessRfDnacSearch,
  buildWirelessRfMerakiSearch,
  buildWirelessRfRawEventsUrl,
  buildWirelessRfWlcSyslogSearch,
  investigateWirelessRf,
  makeWirelessRfRowId,
  normalizeWirelessRfRow,
  resolveSourcesForProfile,
  resolveWirelessRfThresholds,
  summarizeWirelessRf,
  validateWirelessRfExtra,
  WIRELESS_RF_PROJECTED_FIELDS,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "wrf-campus-1",
    source: "protocol_wireless_rf",
    lens: "wireless_rf",
    scope: "prod:campus",
    index: "wireless_idx",
    observer: "wlc-01",
    validFrom: EARLIEST - 3600,
    validUntil: LATEST + 3600,
    ...overrides,
  };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "wireless_rf",
    scope: "prod:campus",
    earliest: EARLIEST,
    latest: LATEST,
    ...overrides,
  };
}

function loadRawNdjson(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("validateWirelessRfExtra", () => {
  it("accepts valid config including aruba_rf and integer thresholds, and rejects unknown keys or invalid values", () => {
    expect(validateWirelessRfExtra(undefined)).toBeUndefined();
    expect(
      validateWirelessRfExtra({
        sourceKind: "aruba_rf",
        sourcetype: "aruba:syslog",
        rssiWarnDbm: -72,
        lossWarnPct: 8,
        retryWarnPct: 25,
      }),
    ).toEqual({
      sourceKind: "aruba_rf",
      sourcetype: "aruba:syslog",
      rssiWarnDbm: -72,
      lossWarnPct: 8,
      retryWarnPct: 25,
    });

    expect(() => validateWirelessRfExtra(null as never)).toThrow(
      /must be a plain object/,
    );
    expect(() => validateWirelessRfExtra({ unknownFlag: true })).toThrow(
      /Unsupported wireless_rf profile extra configuration key/,
    );
    expect(() =>
      validateWirelessRfExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/wireless_rf extra\.sourceKind/);
    expect(() =>
      validateWirelessRfExtra({ sourcetype: "bad sourcetype!" }),
    ).toThrow(/wireless_rf extra\.sourcetype/);
    expect(() => validateWirelessRfExtra({ rssiWarnDbm: -75.5 })).toThrow(
      /wireless_rf extra\.rssiWarnDbm/,
    );
    expect(() => validateWirelessRfExtra({ rssiWarnDbm: 5 })).toThrow(
      /wireless_rf extra\.rssiWarnDbm/,
    );
    expect(() => validateWirelessRfExtra({ lossWarnPct: 0 })).toThrow(
      /wireless_rf extra\.lossWarnPct/,
    );
    expect(() => validateWirelessRfExtra({ retryWarnPct: 101 })).toThrow(
      /wireless_rf extra\.retryWarnPct/,
    );

    // M7: custom sourcetype matching no auto prefix rule requires explicit concrete sourceKind
    expect(() => validateWirelessRfExtra({ sourcetype: "cisco:wlc" })).toThrow(
      /requires an explicit concrete extra\.sourceKind/,
    );
    expect(() =>
      validateWirelessRfExtra({ sourceKind: "auto", sourcetype: "cisco:wlc" }),
    ).toThrow(/requires an explicit concrete extra\.sourceKind/);
    expect(() =>
      validateWirelessRfExtra({
        sourceKind: "auto",
        sourcetype: "aruba:syslog",
      }),
    ).toThrow(/requires an explicit concrete extra\.sourceKind/);
    expect(
      validateWirelessRfExtra({
        sourceKind: "wlc_syslog",
        sourcetype: "cisco:wlc",
      }),
    ).toEqual({
      sourceKind: "wlc_syslog",
      sourcetype: "cisco:wlc",
    });
    expect(
      validateWirelessRfExtra({ sourcetype: "meraki:airmarshal" }),
    ).toEqual({
      sourcetype: "meraki:airmarshal",
    });
    expect(() =>
      resolveSourcesForProfile({
        sourceKind: "auto",
        sourcetype: "cisco:wlc",
        rssiWarnDbm: -75,
        lossWarnPct: 5,
        retryWarnPct: 20,
      }),
    ).toThrow(/requires an explicit concrete extra\.sourceKind/);
  });
});

describe("strict builder isolation and SPL allowlist safety", () => {
  it("keeps Meraki, DNAC, 9800 WLC syslog, and Aruba RF searches isolated with head before table and allowlisted fields", () => {
    const builders = [
      {
        name: "meraki_wireless",
        spl: buildWirelessRfMerakiSearch({
          index: "cisco_meraki",
          maxRows: 256,
        }),
        mustContain: `sourcetype="meraki:wirelessdevicespacketlossbydevice"`,
        mustExclude: ["cisco:dnac:", "cisco:ios", "aruba:syslog"],
      },
      {
        name: "dnac_client",
        spl: buildWirelessRfDnacSearch({
          index: "cisco_catalyst",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dnac:clienthealth"`,
        mustExclude: ["meraki:", "cisco:ios", "aruba:syslog"],
      },
      {
        name: "wlc_syslog",
        spl: buildWirelessRfWlcSyslogSearch({
          index: "netops",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:ios"`,
        mustExclude: ["meraki:", "cisco:dnac:", "aruba:syslog"],
      },
      {
        name: "aruba_rf",
        spl: buildWirelessRfArubaSearch({
          index: "aruba_idx",
          maxRows: 256,
        }),
        mustContain: `sourcetype="aruba:syslog"`,
        mustExclude: ["meraki:", "cisco:dnac:", "cisco:ios"],
      },
    ];

    for (const b of builders) {
      expect(b.spl).toContain(b.mustContain);
      expect(b.spl).toContain("| head 257");
      const headIdx = b.spl.indexOf("| head 257");
      const tableIdx = b.spl.indexOf("| table ");
      expect(headIdx).toBeGreaterThan(-1);
      expect(tableIdx).toBeGreaterThan(headIdx);
      expect(b.spl).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
      for (const excluded of b.mustExclude) {
        expect(b.spl).not.toContain(excluded);
      }
      assertNoForbiddenFieldsInSpl("wireless_rf", b.spl);
    }

    // 9800 WLC syslog restricts to operational wireless categories and excludes AAA/auth
    const wlcSpl = builders[2].spl;
    expect(wlcSpl).toContain('"CAPWAP"');
    expect(wlcSpl).toContain('"DOT11"');
    expect(wlcSpl).toContain('"DFS"');
    expect(wlcSpl).toContain(
      'NOT in(upper(category), "AUTH", "AUTHPRIV", "AAA"',
    );

    // H1: custom-sourcetype WLC syslog preserves `| head 257 | table` pipe
    const customWlcSpl = buildWirelessRfWlcSyslogSearch({
      index: "netops",
      sourcetype: "cisco:wlc",
      maxRows: 256,
    });
    expect(customWlcSpl).toContain('sourcetype="cisco:wlc"');
    expect(customWlcSpl).toContain("| head 257 | table");
    assertNoForbiddenFieldsInSpl("wireless_rf", customWlcSpl);

    // Aruba RF excludes WAN tunnel SLA terms and never projects tunnel/latency/jitter
    const arubaSpl = builders[3].spl;
    expect(arubaSpl).toContain("NOT match(lower(coalesce(");
    expect(arubaSpl).toContain("latency_ms");
    expect(arubaSpl).not.toContain("tunnel_name");

    const allow = LENS_FIELD_ALLOWLISTS.wireless_rf;
    for (const f of WIRELESS_RF_PROJECTED_FIELDS) {
      expect(allow.includes(f)).toBe(true);
    }
    const projected = projectRowToLensAllowlist("wireless_rf", {
      _time: EARLIEST,
      ap_name: "ap-hq-01",
      mac: "aa:bb:cc:dd:ee:01",
      rssi: -68,
      _raw: "secret",
      cookie: "bad",
      login: "admin",
      user: "alice",
      src_user: "alice",
    });
    expect(projected).toEqual({
      _time: EARLIEST,
      ap_name: "ap-hq-01",
      mac: "aa:bb:cc:dd:ee:01",
      rssi: -68,
    });
  });

  it("auto mode dispatches Meraki, DNAC, and 9800 WLC syslog in isolation and excludes opt-in aruba_rf", async () => {
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const config: ProtocolConfiguration = {
      profiles: [makeProfile()],
      fingerprint: "fp-wrf-auto",
    };

    await investigateWirelessRf(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(seenSpls).toHaveLength(3);
    expect(
      seenSpls.some((s) =>
        s.includes("meraki:wirelessdevicespacketlossbydevice"),
      ),
    ).toBe(true);
    expect(seenSpls.some((s) => s.includes("cisco:dnac:clienthealth"))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes('sourcetype="cisco:ios"'))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes("aruba:syslog"))).toBe(false);
    for (const s of seenSpls) {
      expect(s).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
    }
  });

  it("quotes raw-events deep links with literal() and rejects injection characters", () => {
    const url = buildWirelessRfRawEventsUrl({
      index: "cisco_meraki",
      sourceKind: "meraki_wireless",
      sourcetypes: ["meraki:wirelessdevicespacketlossbydevice"],
      apName: "ap-hq-fl3-01",
      serial: "Q2MD-1001-0001",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q).toContain(
      `sourcetype="meraki:wirelessdevicespacketlossbydevice"`,
    );
    expect(q).toContain(`serial="Q2MD-1001-0001"`);
    expect(q).not.toContain("cisco:dnac:");

    expect(() =>
      buildWirelessRfRawEventsUrl({
        index: "cisco_meraki",
        sourceKind: "meraki_wireless",
        sourcetypes: ["meraki:airmarshal"],
        apName: 'ap-01" OR "x"="x',
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toThrow(/Invalid literal evidence selector/);
  });
});

describe("Meraki JSON mapping, DNAC grounding, Aruba UNQUALIFIED, Not covered, and ITEM_ID", () => {
  it("maps Meraki nested JSON, excludes DNAC WIRED, excludes WLC AAA login, and preserves Not covered for missing RSSI/SNR", () => {
    const merakiRaw = loadRawNdjson(
      "fixtures/protocols/wireless_rf/meraki_wireless.ndjson",
    );
    const dnacRaw = loadRawNdjson(
      "fixtures/protocols/wireless_rf/dnac_wireless.ndjson",
    );
    const wlcRaw = loadRawNdjson(
      "fixtures/protocols/wireless_rf/wlc_syslog.ndjson",
    );

    const thresholds = resolveWirelessRfThresholds(makeProfile());
    const merakiEvents = merakiRaw
      .map((r) => normalizeWirelessRfRow(r, "meraki_wireless", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    const dnacEvents = dnacRaw
      .map((r) => normalizeWirelessRfRow(r, "dnac_client", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    const wlcEvents = wlcRaw
      .map((r) => normalizeWirelessRfRow(r, "wlc_syslog", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    // Meraki packet loss mapped from nested downstream/upstream
    const lossEv = merakiEvents.find(
      (e) =>
        e.sourcetype === "meraki:wirelessdevicespacketlossbydevice" &&
        e.apName === "ap-hq-fl3-01",
    );
    expect(lossEv?.packetLossPct).toBe(10.3);
    expect(lossEv?.flagged).toBe(true);
    expect(lossEv?.rssiDbm).toBeUndefined();
    expect(lossEv?.snrDb).toBeUndefined();

    // Meraki Air Marshal without wiredMacs stays advisory / not_covered and never maps detector RSSI into rssiDbm
    const rogueEv = merakiEvents.find(
      (e) => e.sourcetype === "meraki:airmarshal",
    );
    expect(rogueEv?.ssid).toBe("FreeAirportWiFi");
    expect(rogueEv?.channel).toBe("6");
    expect(rogueEv?.mac).toBe("de:ad:be:ef:00:11");
    expect(rogueEv?.serial).toBe("Q2MD-1001-0001");
    expect(rogueEv?.rssiDbm).toBeUndefined();
    expect(rogueEv?.rogueDetected).toBe(false);
    expect(rogueEv?.rogueObserved).toBe(false);
    expect(rogueEv?.flagged).toBe(false);
    expect(rogueEv?.hasRfTelemetry).toBe(false);

    // DNAC excludes WIRED clienthealth and grounds wireless POOR & ap:position
    expect(dnacEvents).toHaveLength(3);
    expect(dnacEvents.some((e) => e.radio === "WIRED")).toBe(false);
    const poorClient = dnacEvents.find((e) => e.apName === "site-hq-fl2");
    expect(poorClient?.flagged).toBe(true);
    expect(poorClient?.clientCount).toBe(14);
    expect(poorClient?.rssiDbm).toBeUndefined();
    expect(poorClient?.snrDb).toBeUndefined();

    const apPos = dnacEvents.find((e) => e.apName === "ap-dnac-fl2-04");
    expect(apPos?.mac).toBe("aa:bb:cc:dd:ee:04");
    expect(apPos?.band).toBe("5GHz");
    expect(apPos?.channel).toBe("36");
    expect(apPos?.hasRfTelemetry).toBe(false);

    // 9800 WLC syslog excludes AAA AUTH_SUCCESS and surfaces operational AP_DISJOIN, DFS, 802.11r roam, co-channel
    expect(wlcEvents).toHaveLength(4);
    expect(wlcEvents.some((e) => e.issueLabel.includes("AUTH"))).toBe(false);
    expect(wlcEvents.some((e) => e.apIsDown)).toBe(true);
    expect(wlcEvents.some((e) => e.dfsRadar)).toBe(true);
    expect(wlcEvents.some((e) => e.roamingFailure)).toBe(true);
    expect(wlcEvents.some((e) => e.interferenceFlag)).toBe(true);

    const combined = [...merakiEvents, ...dnacEvents, ...wlcEvents].map(
      (event) => ({ event, indexName: "wireless_idx" }),
    );
    const res = buildWirelessRfAnalysis({
      events: combined,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-campus-1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(res.kpis).toHaveLength(4);
    // SNR is never reported by Meraki/DNAC/syslog fixtures -> Poor SNR stays Not covered, never 0
    const snrKpi = res.kpis.find((k) => k.id === "poor-snr");
    expect(snrKpi?.value).toBe("Not covered");
    expect(snrKpi?.status).toBe("not_covered");

    // APs down (wlc-meraki-01 offline + ap-bldg2-fl1-09 disjoin) = 2
    expect(res.kpis.find((k) => k.id === "aps-down")?.value).toBe("2");
    expect(res.kpis.find((k) => k.id === "high-loss")?.value).toBe("1");
    // Fixture Air Marshal event lacks wiredMacs -> advisory / Not covered rather than confirmed rogue
    expect(res.kpis.find((k) => k.id === "rogues")?.value).toBe("Not covered");
    expect(res.kpis.find((k) => k.id === "rogues")?.status).toBe("not_covered");
    expect(res.kpis.find((k) => k.id === "high-loss")?.sparkline?.length).toBe(
      12,
    );
    expect(res.timelineEvents.every((e) => !e.lane.includes(" · "))).toBe(true);
    expect(res.timelineEvents.map((e) => e.lane)).toEqual(
      expect.arrayContaining(["ap-hq-fl3-01"]),
    );
    expect(res.verdict).toMatch(/need(s)? attention/);

    // Overview sorts worst RF first (AP disconnects at top)
    expect(res.rows[0].apIsDown).toBe(true);

    // Every row ID satisfies ITEM_ID regex and uses __ (never ->)
    for (const row of res.rows) {
      expect(ITEM_ID_RE.test(row.id)).toBe(true);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
  });

  it("keeps Aruba 4668 opt-in UNQUALIFIED and strictly rejects WAN tunnel SLA rows", () => {
    const arubaRaw = loadRawNdjson(
      "fixtures/protocols/wireless_rf/aruba_rf_unverified.ndjson",
    );
    const thresholds = resolveWirelessRfThresholds(
      makeProfile({ extra: { sourceKind: "aruba_rf" } }),
    );
    const arubaEvents = arubaRaw
      .map((r) => normalizeWirelessRfRow(r, "aruba_rf", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    // WAN tunnel SLA row excluded
    expect(arubaEvents).toHaveLength(2);
    expect(arubaEvents.every((e) => e.unqualified)).toBe(true);
    expect(
      arubaEvents.every((e) => e.sourceLabel.includes("Unqualified")),
    ).toBe(true);

    const sticky = arubaEvents.find((e) => e.apName === "ap-campus-07");
    expect(sticky?.rssiDbm).toBe(-81);
    expect(sticky?.snrDb).toBe(14);
    expect(sticky?.retryPct).toBe(28);
    expect(sticky?.flagged).toBe(true);

    const interf = arubaEvents.find((e) => e.apName === "ap-campus-08");
    expect(interf?.rssiDbm).toBeUndefined();
    expect(interf?.snrDb).toBeUndefined();
    expect(interf?.interferenceFlag).toBe(true);

    const res = buildWirelessRfAnalysis({
      events: arubaEvents.map((event) => ({ event, indexName: "aruba_idx" })),
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-campus-1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(res.kpis.find((k) => k.id === "poor-snr")?.value).toBe("1");
    expect(res.kpis.find((k) => k.id === "high-loss")?.value).toBe(
      "Not covered",
    );
    expect(res.kpis.find((k) => k.id === "aps-down")?.value).toBe(
      "Not covered",
    );
    expect(res.kpis.find((k) => k.id === "rogues")?.value).toBe("Not covered");
  });

  it("marks missing RF metrics Not covered when only DNAC AP position snapshot exists", () => {
    const thresholds = resolveWirelessRfThresholds(makeProfile());
    const ev = normalizeWirelessRfRow(
      {
        _time: EARLIEST,
        sourcetype: "cisco:dnac:ap:position",
        host: "dnac-core-01",
        ap_name: "ap-pos-only-01",
        ap_mac_address: "aa:bb:cc:dd:ee:99",
        position_type: "deployed",
      },
      "dnac_client",
      thresholds,
    );
    expect(ev).toBeDefined();
    const res = buildWirelessRfAnalysis({
      events: [{ event: ev!, indexName: "cisco_catalyst" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-campus-1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    for (const kpi of res.kpis) {
      expect(kpi.status).toBe("not_covered");
      expect(kpi.value).toBe("Not covered");
    }
  });

  it("keeps oversized row IDs valid under ITEM_ID and 128 chars", () => {
    const longId = makeWirelessRfRowId(
      "meraki_wireless",
      "controller-long-host-name-01234567890123456789",
      "ap->name/with spaces@and#symbols!01234567890123456789",
      "DFS / RRM radar switch category very long string 01234567890123456789",
    );
    expect(longId.length).toBeLessThanOrEqual(128);
    expect(ITEM_ID_RE.test(longId)).toBe(true);
    expect(longId).not.toContain("->");
  });
});

describe("blocked, unavailable, capped, abort, and stale config safety", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("never returns none_observed when blocked, unavailable, or capped", async () => {
    const deniedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new SearchAccessDeniedError();
      }),
    };
    const profile = makeProfile({ extra: { sourceKind: "meraki_wireless" } });
    const config: ProtocolConfiguration = {
      profiles: [profile],
      fingerprint: "fp-wrf-denied",
    };

    const deniedRes = await investigateWirelessRf(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedRes.verdictStatus).toBe("unknown");
    expect(deniedRes.coverageStatus).toBe("unknown");
    expect(deniedRes.bannerState).toBe("blocked");
    expect(deniedRes.verdictStatus).not.toBe("none_observed");

    const deniedSummary = await summarizeWirelessRf(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedSummary.status).toBe("unknown");

    const failedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new Error("Splunk search timeout");
      }),
    };
    const failedRes = await investigateWirelessRf(
      failedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(failedRes.verdictStatus).toBe("unknown");
    expect(failedRes.bannerState).toBe("unavailable");

    const cappedEmpty = buildWirelessRfAnalysis({
      events: [],
      thresholds: resolveWirelessRfThresholds(profile),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-campus-1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    expect(cappedEmpty.verdictStatus).toBe("unknown");
    expect(cappedEmpty.verdictStatus).not.toBe("none_observed");
  });

  it("downgrades ok verdict to non-OK (attention) when rows exist and another source is blocked or unavailable", async () => {
    const okRow = {
      _time: EARLIEST + 15,
      host: "meraki-org-01",
      sourcetype: "meraki:wirelessdevicespacketlossbydevice",
      ap_name: "ap-hq-healthy-01",
      packet_loss: 1.0,
    };
    const multiConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          id: "wrf-meraki",
          index: "cisco_meraki",
          extra: { sourceKind: "meraki_wireless" },
        }),
        makeProfile({
          id: "wrf-wlc",
          index: "netops",
          extra: { sourceKind: "wlc_syslog" },
        }),
      ],
      fingerprint: "fp-wrf-partial-degraded",
    };

    const makeBlockedOtherClient = (): SearchClient => ({
      search: vi
        .fn()
        .mockResolvedValueOnce({ rows: [okRow], warnings: [], errors: [] })
        .mockRejectedValueOnce(new SearchAccessDeniedError()),
    });
    const blockedRes = await investigateWirelessRf(
      makeBlockedOtherClient(),
      makeRequest(),
      multiConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedRes.rows.length).toBeGreaterThan(0);
    expect(blockedRes.verdictStatus).not.toBe("ok");
    expect(blockedRes.verdictStatus).toBe("attention");
    expect(blockedRes.bannerState).toBe("partial");

    const blockedSummary = await summarizeWirelessRf(
      makeBlockedOtherClient(),
      makeRequest(),
      multiConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedSummary.status).not.toBe("ok");
    expect(blockedSummary.status).toBe("attention");

    const unavailOtherClient: SearchClient = {
      search: vi
        .fn()
        .mockResolvedValueOnce({ rows: [okRow], warnings: [], errors: [] })
        .mockRejectedValueOnce(new Error("Splunk indexer timeout")),
    };
    const unavailRes = await investigateWirelessRf(
      unavailOtherClient,
      makeRequest(),
      multiConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(unavailRes.rows.length).toBeGreaterThan(0);
    expect(unavailRes.verdictStatus).not.toBe("ok");
    expect(unavailRes.verdictStatus).toBe("attention");
    expect(unavailRes.bannerState).toBe("partial");
  });

  it("discards results when adm_protocol_profiles fingerprint changes during investigation", async () => {
    vi.spyOn(
      protocolConfigClient,
      "readProtocolProfileDocument",
    ).mockResolvedValue({
      version: 1,
      profiles: [
        makeProfile({
          id: "wrf-campus-updated",
          index: "changed_index",
          extra: { sourceKind: "meraki_wireless", lossWarnPct: 10 },
        }),
      ],
    });

    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "meraki-org-01",
            sourcetype: "meraki:wirelessdevicespacketlossbydevice",
            ap_name: "ap-hq-01",
            packet_loss: 12,
          },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "meraki_wireless" } })],
      fingerprint: "fp-original-001",
    };

    const res = await investigateWirelessRf(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
    );
    expect(res.bannerState).toBe("stale_config");
    expect(res.coverageLabel).toBe("Stale config");
    expect(res.verdictStatus).toBe("attention");
    expect(res.rows).toHaveLength(0);
  });

  it("aborts in-flight investigation when AbortSignal fires", async () => {
    const controller = new AbortController();
    const client: SearchClient = {
      search: vi.fn(
        (req) =>
          new Promise<never>((_resolve, reject) => {
            if (req.signal.aborted) {
              reject(new DOMException("Aborted", "AbortError"));
              return;
            }
            req.signal.addEventListener(
              "abort",
              () => reject(new DOMException("Aborted", "AbortError")),
              { once: true },
            );
          }),
      ),
    };
    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "meraki_wireless" } })],
      fingerprint: "fp-abort-test",
    };
    const pending = investigateWirelessRf(
      client,
      makeRequest(),
      config,
      controller.signal,
      { skipConfigRecheck: true },
    );
    controller.abort();
    await expect(pending).rejects.toThrow();
  });
});

describe("FIELDS.md provenance and Aruba 4668 unqualified marker", () => {
  it("documents grounded sourcetypes, unverified nested JSON keys, and Aruba 4668 unqualified status", () => {
    const fieldsDoc = readFileSync(
      "fixtures/protocols/wireless_rf/FIELDS.md",
      "utf8",
    );
    expect(fieldsDoc).toContain("cisco-meraki-add-on-for-splunk_350");
    expect(fieldsDoc).toContain("meraki:wirelessdevicespacketlossbydevice");
    expect(fieldsDoc).toContain("meraki:airmarshal");
    expect(fieldsDoc).toContain(
      "cisco-enterprise-networking-add-on-for-splunk_4060",
    );
    expect(fieldsDoc).toContain("cisco:dnac:clienthealth");
    expect(fieldsDoc).toContain("cisco:dnac:ap:position");
    expect(fieldsDoc.toLowerCase()).toContain("unqualified");
    expect(fieldsDoc).toContain("4668");

    const operatorDoc = readFileSync(
      "docs/operators/protocol-wireless-rf.md",
      "utf8",
    );
    expect(operatorDoc.toLowerCase()).toContain("unqualified");
    expect(operatorDoc).toContain("4668");
  });
});

describe("reviewer fixes: Air Marshal wiredMacs/RSSI, pooled packet loss, WLC latest state & mnemonics, capped KPIs", () => {
  it("treats Meraki Air Marshal as confirmed rogue only when wiredMacs is non-empty and never maps detector RSSI", () => {
    const merakiSpl = buildWirelessRfMerakiSearch({
      index: "cisco_meraki",
      maxRows: 256,
    });
    expect(merakiSpl).not.toContain(
      "rssi=coalesce(rssi, mvindex('bssids{}.detectedBy{}.rssi'",
    );

    const thresholds = resolveWirelessRfThresholds();
    const neighborOnly = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 30,
        sourcetype: "meraki:airmarshal",
        host: "meraki-org-01",
        ssid: "NeighborGuest",
        channels: [11],
        bssids: [
          {
            bssid: "de:ad:be:ef:00:99",
            contained: false,
            wiredMacs: [],
            detectedBy: [{ device: "Q2MD-1001-0001", rssi: -62 }],
          },
        ],
      },
      "meraki_wireless",
      thresholds,
    )!;
    expect(neighborOnly.rssiDbm).toBeUndefined();
    expect(neighborOnly.rogueDetected).toBe(false);
    expect(neighborOnly.flagged).toBe(false);

    const advisoryAnalysis = buildWirelessRfAnalysis({
      events: [{ event: neighborOnly, indexName: "cisco_meraki" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wireless_rf", profile: "wrf-1", state: "complete" },
      ],
      capped: false,
    });
    expect(advisoryAnalysis.rows[0].status).toBe("not_covered");
    expect(advisoryAnalysis.rows[0].attention).toBe(false);
    expect(advisoryAnalysis.verdictStatus).toBe("not_covered");
    expect(advisoryAnalysis.kpis.find((k) => k.id === "rogues")?.status).toBe(
      "not_covered",
    );

    const wiredRogue = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 40,
        sourcetype: "meraki:airmarshal",
        host: "meraki-org-01",
        ssid: "CorpEvilTwin",
        channels: [36],
        bssids: [
          {
            bssid: "de:ad:be:ef:00:aa",
            contained: false,
            wiredMacs: ["00:11:22:33:44:55"],
            detectedBy: [{ device: "Q2MD-1001-0001", rssi: -45 }],
          },
        ],
      },
      "meraki_wireless",
      thresholds,
    )!;
    expect(wiredRogue.rssiDbm).toBeUndefined();
    expect(wiredRogue.rogueDetected).toBe(true);
    expect(wiredRogue.flagged).toBe(true);

    const wiredAnalysis = buildWirelessRfAnalysis({
      events: [{ event: wiredRogue, indexName: "cisco_meraki" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wireless_rf", profile: "wrf-1", state: "complete" },
      ],
      capped: false,
    });
    expect(wiredAnalysis.rows[0].status).toBe("attention");
    expect(wiredAnalysis.kpis.find((k) => k.id === "rogues")?.value).toBe("1");
    expect(wiredAnalysis.kpis.find((k) => k.id === "rogues")?.status).toBe(
      "attention",
    );
  });

  it("pools packet counts rather than averaging percentages, or takes worse direction when totals are absent", () => {
    const merakiSpl = buildWirelessRfMerakiSearch({
      index: "cisco_meraki",
      maxRows: 256,
    });
    expect(merakiSpl).not.toContain(
      "('downstream.lossPercentage'+'upstream.lossPercentage')/2",
    );
    expect(merakiSpl).toContain(
      "max('downstream.lossPercentage', 'upstream.lossPercentage')",
    );

    const thresholds = resolveWirelessRfThresholds();
    // Asymmetric totals: 10/10000 (0.1%) down + 5/10 (50%) up -> pooled = 15/10010 = 0.15% (NOT 25.05%)
    const pooled = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "meraki:wirelessdevicespacketlossbydevice",
        host: "meraki-org-01",
        serial: "Q2MD-POOL-01",
        name: "ap-pool-01",
        "downstream.total": 10000,
        "downstream.lost": 10,
        "downstream.lossPercentage": 0.1,
        "upstream.total": 10,
        "upstream.lost": 5,
        "upstream.lossPercentage": 50.0,
      },
      "meraki_wireless",
      thresholds,
    )!;
    expect(pooled.packetLossPct).toBe(0.15);

    // Totals absent -> worse direction max(0.2, 8.4) = 8.4 (NOT 4.3)
    const noTotals = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 20,
        sourcetype: "meraki:wirelessdevicespacketlossbydevice",
        host: "meraki-org-01",
        serial: "Q2MD-MAX-01",
        name: "ap-max-01",
        "downstream.lossPercentage": 0.2,
        "upstream.lossPercentage": 8.4,
      },
      "meraki_wireless",
      thresholds,
    )!;
    expect(noTotals.packetLossPct).toBe(8.4);
  });

  it("counts WLC AP down only when latest join/disjoin state is down and tightens mnemonic matching", () => {
    const thresholds = resolveWirelessRfThresholds();

    // 1) Client disconnect, RRM CHANNEL_CHANGE, and successful 4-way handshake must NOT be misclassified
    const clientDisc = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "cisco:ios",
        host: "c9800-wlc-01",
        category: "DOT11",
        severity_id: 6,
        mnemonics: "CLIENT_DISCONNECT",
        dn: "ap-01",
        syslog_msg: "%DOT11-6-CLIENT_DISCONNECT: Client disconnected from WLAN",
      },
      "wlc_syslog",
      thresholds,
    )!;
    expect(clientDisc.apIsDown).toBe(false);
    expect(clientDisc.apDownObserved).toBe(false);

    const rrmChan = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 20,
        sourcetype: "cisco:ios",
        host: "c9800-wlc-01",
        category: "RRM",
        severity_id: 6,
        mnemonics: "CHANNEL_CHANGE",
        dn: "ap-01",
        syslog_msg: "%RRM-6-CHANNEL_CHANGE: Channel changed from 36 to 40",
      },
      "wlc_syslog",
      thresholds,
    )!;
    expect(rrmChan.dfsRadar).toBe(false);
    expect(rrmChan.issueLabel).toBe("RRM channel change");
    expect(rrmChan.flagged).toBe(false);

    const okHandshake = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 30,
        sourcetype: "cisco:ios",
        host: "c9800-wlc-01",
        category: "DOT11",
        severity_id: 6,
        mnemonics: "FT_HANDSHAKE_COMPLETE",
        dn: "ap-01",
        syslog_msg:
          "%DOT11-6-FT_HANDSHAKE_COMPLETE: 802.11r 4-way handshake completed",
      },
      "wlc_syslog",
      thresholds,
    )!;
    expect(okHandshake.roamingFailure).toBe(false);
    expect(okHandshake.flagged).toBe(false);

    // 2) AP_DISJOIN at t=100 followed by AP_JOIN at t=160 -> latest state is UP (aps-down = 0, row.apIsDown = false)
    const disjoinEv = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 100,
        sourcetype: "cisco:ios",
        host: "c9800-wlc-01",
        category: "CAPWAPAC_SMGR_TRACE_MESSAGE",
        severity_id: 3,
        mnemonics: "AP_DISJOIN",
        dn: "ap-flapped-01",
        syslog_msg:
          "%CAPWAPAC_SMGR_TRACE_MESSAGE-3-AP_DISJOIN: AP ap-flapped-01 disjoined",
      },
      "wlc_syslog",
      thresholds,
    )!;
    const rejoinEv = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 160,
        sourcetype: "cisco:ios",
        host: "c9800-wlc-01",
        category: "CAPWAPAC_SMGR_TRACE_MESSAGE",
        severity_id: 5,
        mnemonics: "AP_JOIN",
        dn: "ap-flapped-01",
        syslog_msg:
          "%CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN: AP ap-flapped-01 joined",
      },
      "wlc_syslog",
      thresholds,
    )!;

    // Pass newest-first (Splunk order) to confirm chronological ordering
    const analysis = buildWirelessRfAnalysis({
      events: [rejoinEv, disjoinEv].map((event) => ({
        event,
        indexName: "wlc_idx",
      })),
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-wlc",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.kpis.find((k) => k.id === "aps-down")?.value).toBe("0");
    expect(analysis.rows[0].apIsDown).toBe(false);
    expect(analysis.rows[0].status).toBe("ok");
  });

  it("labels capped KPI counts as lower bounds and never marks zero-count capped KPIs ok", () => {
    const thresholds = resolveWirelessRfThresholds();
    const healthyAp = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "meraki:wirelessdevicespacketlossbydevice",
        host: "meraki-org-01",
        serial: "Q2MD-OK-01",
        name: "ap-healthy-01",
        "downstream.total": 1000,
        "downstream.lost": 1,
        "upstream.total": 1000,
        "upstream.lost": 1,
      },
      "meraki_wireless",
      thresholds,
    )!;

    const cappedAnalysis = buildWirelessRfAnalysis({
      events: [{ event: healthyAp, indexName: "cisco_meraki" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-meraki",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    const highLossKpi = cappedAnalysis.kpis.find((k) => k.id === "high-loss")!;
    expect(highLossKpi.value).toBe("≥ 0");
    expect(highLossKpi.status).toBe("unknown");
    expect(highLossKpi.hint).toContain("lower bound");
    expect(cappedAnalysis.verdictStatus).not.toBe("ok");

    for (const kpi of cappedAnalysis.kpis) {
      expect(kpi.status).not.toBe("ok");
    }
    expect(cappedAnalysis.rows[0].status).toBe("unknown");
    expect(cappedAnalysis.matrixCells[0].status).toBe("unknown");
  });

  it("never marks unqualified-only Aruba RF rows, KPIs, matrix cells, or coverage ok", () => {
    const thresholds = resolveWirelessRfThresholds();
    const arubaHealthy = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "aruba:syslog",
        host: "aruba-wlc-01",
        ap_name: "ap-aruba-01",
        rssi: -58,
        snr: 32,
        retry_pct: 2,
      },
      "aruba_rf",
      thresholds,
    )!;

    const analysis = buildWirelessRfAnalysis({
      events: [{ event: arubaHealthy, indexName: "aruba_idx" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wireless_rf",
          profile: "wrf-aruba",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.verdictStatus).toBe("unknown");
    expect(analysis.coverageStatus).toBe("unknown");
    expect(analysis.rows[0].status).toBe("unknown");
    expect(analysis.matrixCells[0].status).toBe("unknown");
    for (const kpi of analysis.kpis) {
      expect(kpi.status).not.toBe("ok");
    }
  });

  it("includes indexName in wireless RF row IDs so different indexes do not merge", () => {
    const thresholds = resolveWirelessRfThresholds();
    const ev = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "meraki:wirelessdevicespacketlossbydevice",
        host: "meraki-org-01",
        serial: "Q2MD-OK-01",
        name: "ap-healthy-01",
        "downstream.total": 1000,
        "downstream.lost": 1,
      },
      "meraki_wireless",
      thresholds,
    )!;
    const analysis = buildWirelessRfAnalysis({
      events: [
        { event: ev, indexName: "meraki_east" },
        { event: ev, indexName: "meraki_west" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wireless_rf", profile: "p1", state: "complete" },
        { source: "protocol_wireless_rf", profile: "p2", state: "complete" },
      ],
      capped: false,
    });
    expect(analysis.rows).toHaveLength(2);
    expect(analysis.rows[0].id).not.toBe(analysis.rows[1].id);
    expect(analysis.rows.map((r) => r.indexName).sort()).toEqual([
      "meraki_east",
      "meraki_west",
    ]);
  });

  it("does not let meraki:wirelessdeviceswirelesscontrollersbydevice overwrite earlier offline availability history", () => {
    const thresholds = resolveWirelessRfThresholds();
    const offlineEv = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 100,
        sourcetype: "meraki:wirelesscontrolleravailabilitieschangehistory",
        host: "meraki-org-01",
        networkId: "L_12345",
        controllerSerial: "Q2HP-CTRL-01",
        status: "offline",
      },
      "meraki_wireless",
      thresholds,
    )!;
    const controllerMapEv = normalizeWirelessRfRow(
      {
        _time: EARLIEST + 200,
        sourcetype: "meraki:wirelessdeviceswirelesscontrollersbydevice",
        host: "meraki-org-01",
        networkId: "L_12345",
        controllerSerial: "Q2HP-CTRL-01",
        serial: "Q2MD-AP-01",
        name: "Q2HP-CTRL-01",
        status: "online",
      },
      "meraki_wireless",
      thresholds,
    )!;
    expect(offlineEv.apDownObserved).toBe(true);
    expect(offlineEv.apIsDown).toBe(true);
    expect(controllerMapEv.apDownObserved).toBe(false);
    expect(controllerMapEv.apIsDown).toBe(false);

    const analysis = buildWirelessRfAnalysis({
      events: [
        { event: controllerMapEv, indexName: "meraki_idx" },
        { event: offlineEv, indexName: "meraki_idx" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wireless_rf", profile: "wrf-m", state: "complete" },
      ],
      capped: false,
    });
    expect(analysis.kpis.find((k) => k.id === "aps-down")?.value).toBe("1");
    expect(analysis.rows.some((r) => r.apIsDown)).toBe(true);
  });
});
