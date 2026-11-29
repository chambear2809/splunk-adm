import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
import { parseProtocolProfiles } from "../../inputs";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  FORBIDDEN_SENSITIVE_FIELDS,
  assertNoForbiddenFieldsInSpl,
  isFieldAllowedForLens,
  projectRowToLensAllowlist,
} from "../../shared/fields";
import {
  MAX_TREND_BUCKETS,
  MAX_TREND_ENTITIES,
  METRIC_NAME_RE,
} from "../../shared/metricsRunner";
import {
  OPENCONFIG_EVPN_BGP_METRICS,
  OPENCONFIG_EVPN_NVE_METRICS,
  YANG_GRPC_IOSXE_BGP_METRICS,
  YANG_GRPC_IOSXE_NVE_METRICS,
  YANG_GRPC_NXOS_BGP_METRICS,
  YANG_GRPC_NXOS_NVE_METRICS,
  assertEvpnMetricsPreDispatch,
  buildEvpnBgpSummarySpl,
  buildEvpnNveSummarySpl,
  buildEvpnOverlayAnalysis,
  buildEvpnOverlayRawEventsUrl,
  buildEvpnTrendSpl,
  interpretBgpState,
  investigateEvpnOverlay,
  makeEvpnOverlayRowId,
  normalizeEvpnOverlayRow,
  resolveBgpStateModel,
  resolveEvpnOverlayThresholds,
  summarizeEvpnOverlay,
  validateEvpnOverlayExtra,
  type NormalizedEvpnOverlayEvent,
} from "./adapter";

const EARLIEST = 1732752000;
const LATEST = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "evpn-dc1",
    source: "protocol_evpn_overlay",
    lens: "evpn_overlay",
    scope: "prod:dc1",
    index: "netmetrics",
    observer: "otel-yang-grpc-01",
    validFrom: EARLIEST - 3600,
    validUntil: LATEST + 3600,
    ...overrides,
  };
}

function makeConfig(
  profiles: BaseProtocolProfile[],
  fingerprint = "fp-evpn-initial",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "evpn_overlay",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: LATEST,
    windowMode: "metrics",
    ...overrides,
  };
}

function readFixtureRows(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("validateEvpnOverlayExtra (fail-closed profile validation)", () => {
  it("accepts valid sourceKind and integer thresholds and integrates with parseProtocolProfiles", () => {
    expect(validateEvpnOverlayExtra(undefined)).toBeUndefined();
    expect(
      validateEvpnOverlayExtra({
        sourceKind: "yang_grpc",
        routeScaleWarnCount: 15000,
        holdTimeMinSec: 20,
        holdTimeMaxSec: 180,
      }),
    ).toEqual({
      sourceKind: "yang_grpc",
      routeScaleWarnCount: 15000,
      holdTimeMinSec: 20,
      holdTimeMaxSec: 180,
    });

    const parsed = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "evpn-dc1",
            source: "protocol_evpn_overlay",
            lens: "evpn_overlay",
            scope: "prod:dc1",
            index: "netmetrics",
            observer: "otel-yang-grpc-01",
            validFrom: EARLIEST - 3600,
            validUntil: NOW_PLUS(),
            extra: {
              sourceKind: "openconfig_evpn",
              routeScaleWarnCount: 8000,
            },
          },
        ],
      },
      { evpn_overlay: validateEvpnOverlayExtra },
    );
    expect(resolveEvpnOverlayThresholds(parsed[0])).toEqual({
      sourceKind: "openconfig_evpn",
      routeScaleWarnCount: 8000,
      holdTimeMinSec: 30,
      holdTimeMaxSec: 300,
    });
  });

  it("rejects unknown keys, invalid sourceKind, non-integers, and inconsistent holdTime bounds", () => {
    expect(() => validateEvpnOverlayExtra({ unknownFlag: 1 })).toThrow(
      /Unsupported evpn_overlay/,
    );
    expect(() => validateEvpnOverlayExtra({ sourceKind: "syslog" })).toThrow(
      /sourceKind/,
    );
    expect(() =>
      validateEvpnOverlayExtra({ routeScaleWarnCount: 10.5 }),
    ).toThrow(/routeScaleWarnCount/);
    expect(() => validateEvpnOverlayExtra({ routeScaleWarnCount: 0 })).toThrow(
      /routeScaleWarnCount/,
    );
    expect(() => validateEvpnOverlayExtra({ holdTimeMinSec: 0 })).toThrow(
      /holdTimeMinSec/,
    );
    expect(() => validateEvpnOverlayExtra({ holdTimeMaxSec: 3601 })).toThrow(
      /holdTimeMaxSec/,
    );
    expect(() =>
      validateEvpnOverlayExtra({ holdTimeMinSec: 200, holdTimeMaxSec: 200 }),
    ).toThrow(/strictly less/);
    expect(() =>
      validateEvpnOverlayExtra("bad" as unknown as Record<string, unknown>),
    ).toThrow(/object/);
  });
});

function NOW_PLUS(): number {
  return LATEST + 3600;
}

describe("evpn_overlay | mstats dual-shape SPL builders & pre-dispatch security", () => {
  it("validates all metric specs against METRIC_NAME_RE and allowlist, quotes hyphenated names, and omits span= on summary", () => {
    const allSpecs = [
      ...YANG_GRPC_IOSXE_NVE_METRICS,
      ...YANG_GRPC_IOSXE_BGP_METRICS,
      ...YANG_GRPC_NXOS_NVE_METRICS,
      ...YANG_GRPC_NXOS_BGP_METRICS,
      ...OPENCONFIG_EVPN_NVE_METRICS,
      ...OPENCONFIG_EVPN_BGP_METRICS,
    ];
    for (const s of allSpecs) {
      expect(METRIC_NAME_RE.test(s.metric)).toBe(true);
      expect(s.metric).not.toContain("*");
      expect(isFieldAllowedForLens("evpn_overlay", s.alias)).toBe(true);
    }

    const nveSpl = buildEvpnNveSummarySpl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      vendor: "iosxe",
      earliest: EARLIEST,
      latest: LATEST,
      filter: { device: "leaf-101.dc1.example", vni: "10100" },
      maxRows: 256,
    });
    expect(nveSpl).toContain("| mstats ");
    expect(nveSpl).not.toContain("span=");
    expect(nveSpl).toContain(
      '"Cisco-IOS-XE-nve-oper.nve-oper-data.nve-peer.peer-state"',
    );
    expect(nveSpl).toContain(
      '"Cisco-IOS-XE-evpn-oper.evpn-oper-data.evpn-instance.vni-state"',
    );
    expect(nveSpl).not.toContain("*");
    expect(nveSpl).toContain("| sort 0 + status | head 257");
    expect(() =>
      assertNoForbiddenFieldsInSpl("evpn_overlay", nveSpl),
    ).not.toThrow();

    const bgpSpl = buildEvpnBgpSummarySpl({
      index: "netmetrics",
      sourceKind: "openconfig_evpn",
      earliest: EARLIEST,
      latest: LATEST,
      maxRows: 256,
    });
    expect(bgpSpl).toContain(
      '"openconfig.network-instance.bgp.neighbor.evpn-prefixes-received"',
    );
    expect(bgpSpl).toContain("| sort 0 - route_count | head 257");
    expect(() =>
      assertNoForbiddenFieldsInSpl("evpn_overlay", bgpSpl),
    ).not.toThrow();

    for (const spl of [nveSpl, bgpSpl]) {
      const byMatch = spl.match(/\bBY\s+([^|]+)$|\bBY\s+([^|]+)\s*\|/);
      const dims = (byMatch?.[1] || byMatch?.[2] || "")
        .trim()
        .split(/\s+/)
        .filter(Boolean);
      expect(dims.length).toBeGreaterThan(0);
      for (const dim of dims) {
        expect(isFieldAllowedForLens("evpn_overlay", dim)).toBe(true);
      }
      for (const aliasMatch of spl.matchAll(/\bAS\s+([A-Za-z0-9_]+)/g)) {
        expect(isFieldAllowedForLens("evpn_overlay", aliasMatch[1])).toBe(true);
      }
      for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
        expect(spl.toLowerCase()).not.toMatch(new RegExp(`\\b${forbidden}\\b`));
      }
    }
  });

  it("rejects wildcards and non-allowlisted aliases/dimensions pre-dispatch and strips forbidden fields on projection", () => {
    expect(() =>
      assertEvpnMetricsPreDispatch(
        [
          {
            metric: "Cisco-IOS-XE-nve-oper.*",
            agg: "latest",
            alias: "status",
          },
        ],
        ["host"],
      ),
    ).toThrow(/METRIC_NAME_RE/);

    expect(() =>
      assertEvpnMetricsPreDispatch(
        [
          {
            metric: "Cisco-IOS-XE-nve-oper.nve-peer",
            agg: "latest",
            alias: "src_user",
          },
        ],
        ["host"],
      ),
    ).toThrow(/not allowlisted/);

    expect(() =>
      assertEvpnMetricsPreDispatch(
        [
          {
            metric: "Cisco-IOS-XE-nve-oper.nve-peer",
            agg: "latest",
            alias: "status",
          },
        ],
        ["host", "_raw"],
      ),
    ).toThrow(/not allowlisted/);

    const projected = projectRowToLensAllowlist("evpn_overlay", {
      _time: EARLIEST,
      host: "leaf-101.dc1.example",
      nve_peer: "10.255.1.102",
      vni: "10100",
      _raw: "secret",
      src_user: "admin",
      cookie: "session=abc",
      password: "secret",
    });
    expect(projected).toEqual({
      _time: EARLIEST,
      host: "leaf-101.dc1.example",
      nve_peer: "10.255.1.102",
      vni: "10100",
    });
  });

  it("bounds trend queries to <= 8 entities and <= 32 buckets across 7d metrics window", () => {
    const manyHosts = Array.from({ length: 12 }, (_, i) => `leaf-${i}.dc1`);
    const trendSpl = buildEvpnTrendSpl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      entityValues: manyHosts,
      earliest: EARLIEST,
      latest: EARLIEST + 7 * 86400,
      maxRows: 256,
    });
    expect(trendSpl).toMatch(/span=\d+s/);
    expect(trendSpl).toContain("| sort 0 - _time | head 257");
    const hostFilters = trendSpl.match(/host="leaf-\d+\.dc1"/g) ?? [];
    expect(hostFilters.length).toBeLessThanOrEqual(MAX_TREND_ENTITIES);

    const spanMatch = trendSpl.match(/span=(\d+)s/);
    const spanSec = Number(spanMatch?.[1] ?? 0);
    expect(spanSec).toBeGreaterThan(0);
    expect(Math.ceil((7 * 86400) / spanSec)).toBeLessThanOrEqual(
      MAX_TREND_BUCKETS,
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("evpn_overlay", trendSpl),
    ).not.toThrow();
  });
});

describe("NVE peer down, EVPN route scale surge, VNI-to-VRF mismatch, and missing scale", () => {
  it("detects NVE peer down, EVPN route scale surge, hold-time anomaly, VNI-to-VRF mismatch, and keeps missing scale as undefined (never 0)", () => {
    const rawRows = readFixtureRows(
      "fixtures/protocols/evpn_overlay/yang_grpc_evpn.ndjson",
    );
    const thresholds = resolveEvpnOverlayThresholds(makeProfile());
    const events = rawRows
      .map((r) => normalizeEvpnOverlayRow(r, "yang_grpc", thresholds))
      .filter((e): e is NormalizedEvpnOverlayEvent => Boolean(e))
      .map((event) => ({ event, indexName: "netmetrics" }));

    const result = buildEvpnOverlayAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(result.verdictStatus).toBe("attention");
    expect(result.kpis).toHaveLength(4);
    expect(result.kpis.find((k) => k.id === "nve-peers-down")?.value).toBe("1");
    expect(result.kpis.find((k) => k.id === "vni-vrf-mismatches")?.value).toBe(
      "1",
    );
    expect(result.kpis.find((k) => k.id === "evpn-route-scale")?.value).toBe(
      "14.5k",
    );
    expect(result.kpis.find((k) => k.id === "hold-time-anomalies")?.value).toBe(
      "1",
    );

    const nveDown = result.rows.find(
      (r) => r.nvePeer === "10.255.1.103" && r.recordKind === "nve_peer",
    );
    expect(nveDown?.status).toBe("attention");
    expect(nveDown?.nveState).toBe("down");

    const mismatchRows = result.rows.filter((r) => r.vni === "50001");
    expect(mismatchRows).toHaveLength(2);
    expect(mismatchRows.every((r) => r.vniVrfMismatch)).toBe(true);
    expect(mismatchRows.every((r) => r.status === "attention")).toBe(true);

    const surgeRow = result.rows.find(
      (r) => r.device === "spine-01.dc1.example" && r.recordKind === "bgp_evpn",
    );
    expect(surgeRow?.routeScaleSurge).toBe(true);
    expect(surgeRow?.routeCount).toBe(14500);
    expect(surgeRow?.status).toBe("attention");

    const holdRow = result.rows.find(
      (r) => r.device === "leaf-102.dc1.example" && r.recordKind === "bgp_evpn",
    );
    expect(holdRow?.holdTimeAnomaly).toBe(true);
    expect(holdRow?.holdTimeSec).toBe(5);
    expect(holdRow?.status).toBe("attention");

    const missingScaleRow = result.rows.find(
      (r) => r.device === "leaf-104.dc1.example" && r.recordKind === "bgp_evpn",
    );
    expect(missingScaleRow).toBeDefined();
    expect(missingScaleRow?.routeCount).toBeUndefined();

    // AdjacencyOverlay & HeatMatrix
    expect(result.matrixRows.length).toBeGreaterThan(0);
    expect(result.matrixCols.length).toBeGreaterThan(0);
    expect(result.adjacencyNodes.length).toBeGreaterThan(0);
    expect(result.adjacencyEdges.length).toBeGreaterThan(0);

    // Every row ID satisfies ITEM_ID regex and uses __ (never ->)
    for (const row of result.rows) {
      expect(ITEM_ID_RE.test(row.id)).toBe(true);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
  });

  it("detects EVPN route scale surge from trend buckets even below static warn threshold and never fabricates 0 when scale is absent", () => {
    const thresholds = resolveEvpnOverlayThresholds(
      makeProfile({ extra: { routeScaleWarnCount: 50000 } }),
    );
    const summaryEv = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 100,
        host: "leaf-201.dc1.example",
        bgp_peer: "10.255.0.10",
        vrf: "default",
        route_count: 3000,
        hold_time: 90,
        status: 6,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const trend1 = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-201.dc1.example",
        bgp_peer: "10.255.0.10",
        route_count: 1000,
      },
      "yang_grpc",
      thresholds,
    )!;
    const trend2 = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 300,
        host: "leaf-201.dc1.example",
        bgp_peer: "10.255.0.10",
        route_count: 3000,
      },
      "yang_grpc",
      thresholds,
    )!;

    const surgeResult = buildEvpnOverlayAnalysis({
      events: [{ event: summaryEv, indexName: "netmetrics" }],
      trendEvents: [trend1, trend2],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(surgeResult.rows[0].routeScaleSurge).toBe(true);
    expect(surgeResult.rows[0].status).toBe("attention");

    // Missing scale across all rows -> KPI shows "Not covered", never "0"
    const nveOnly = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-202.dc1.example",
        nve: "nve1",
        nve_peer: "10.255.1.1",
        vni: "10100",
        vrf: "VRF-A",
        status: 1,
      },
      "yang_grpc",
      thresholds,
    )!;
    const noScaleResult = buildEvpnOverlayAnalysis({
      events: [{ event: nveOnly, indexName: "netmetrics" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    const scaleKpi = noScaleResult.kpis.find(
      (k) => k.id === "evpn-route-scale",
    );
    expect(scaleKpi?.value).toBe("Not covered");
    expect(scaleKpi?.status).toBe("not_covered");
    expect(scaleKpi?.value).not.toBe("0");
  });

  it("handles oversized row IDs safely under 128 chars with ITEM_ID compliance", () => {
    const longId = makeEvpnOverlayRowId(
      "openconfig_evpn",
      "very-long-vtep-hostname-dc1-row04-rack12.example.internal.net",
      "nve__nve1__10.255.100.200__vni-16777215->unexpected-arrow-and-spaces!",
    );
    expect(longId.length).toBeLessThanOrEqual(128);
    expect(ITEM_ID_RE.test(longId)).toBe(true);
    expect(longId).not.toContain("->");
  });

  it("supports 7-day MAX_METRICS_WINDOW_SECONDS dual-shape investigateEvpnOverlay, openconfig_evpn fixtures, and hold-time 0s/max anomalies", async () => {
    const ocRows = readFixtureRows(
      "fixtures/protocols/evpn_overlay/openconfig_evpn_unverified.ndjson",
    );
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        if (opts.search.includes("span=")) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "oc-leaf-02.dc1.example",
                bgp_peer: "10.255.2.1",
                route_count: 1500,
              },
              {
                _time: EARLIEST + 6 * 86400,
                host: "oc-leaf-02.dc1.example",
                bgp_peer: "10.255.2.1",
                route_count: 11200,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        if (opts.search.includes("evpn-prefixes-received")) {
          return { rows: ocRows.slice(1), warnings: [], errors: [] };
        }
        if (opts.search.includes("nve-peer.peer-state")) {
          return { rows: ocRows.slice(0, 1), warnings: [], errors: [] };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };

    const sevenDayLatest = EARLIEST + 7 * 86400;
    const profile = makeProfile({
      validUntil: sevenDayLatest + 3600,
      extra: { sourceKind: "openconfig_evpn" },
    });
    const res = await investigateEvpnOverlay(
      client,
      makeRequest({
        earliest: EARLIEST,
        latest: sevenDayLatest,
        windowMode: "metrics",
      }),
      makeConfig([profile]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(seenSpls.some((s) => !s.includes("span="))).toBe(true);
    expect(seenSpls.some((s) => /span=\d+s/.test(s))).toBe(true);
    expect(res.rows).toHaveLength(3);
    expect(res.verdictStatus).toBe("attention");

    const thresholds = resolveEvpnOverlayThresholds(profile);
    const holdZero = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 10,
        host: "leaf-hold0",
        bgp_peer: "10.255.0.9",
        hold_time: 0,
        status: 6,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    );
    expect(holdZero?.flagged).toBe(true);

    const holdHigh = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 10,
        host: "leaf-holdmax",
        bgp_peer: "10.255.0.10",
        hold_time: 400,
        status: 6,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    );
    expect(holdHigh?.flagged).toBe(true);
  });
});

describe("Not covered when metrics absent, SearchAccessDeniedError, and skipConfigRecheck", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("reports Not covered (never none_observed) when yang_grpc / openconfig_evpn metrics are absent", async () => {
    const emptyClient: SearchClient = {
      search: vi.fn().mockResolvedValue({ rows: [], warnings: [], errors: [] }),
    };

    const res = await investigateEvpnOverlay(
      emptyClient,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "yang_grpc" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    expect(res.coverageLabel).toBe("Not covered");
    expect(res.verdictStatus).not.toBe("none_observed");
    expect(res.bannerState).toBe("unavailable");

    const summary = await summarizeEvpnOverlay(
      emptyClient,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "yang_grpc" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary.status).toBe("not_covered");
  });

  it("never produces none_observed when blocked, unavailable, or capped (SearchAccessDeniedError)", async () => {
    const deniedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new SearchAccessDeniedError();
      }),
    };
    const profile = makeProfile({ extra: { sourceKind: "yang_grpc" } });
    const config = makeConfig([profile], "fp-evpn-denied");

    const deniedRes = await investigateEvpnOverlay(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedRes.verdictStatus).toBe("unknown");
    expect(deniedRes.coverageStatus).toBe("unknown");
    expect(deniedRes.bannerState).toBe("blocked");

    const deniedSummary = await summarizeEvpnOverlay(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedSummary.status).toBe("unknown");

    const failedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new Error("Splunk mstats timeout");
      }),
    };
    const failedRes = await investigateEvpnOverlay(
      failedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(failedRes.verdictStatus).toBe("unknown");
    expect(failedRes.bannerState).toBe("unavailable");

    const cappedEmpty = buildEvpnOverlayAnalysis({
      events: [],
      thresholds: resolveEvpnOverlayThresholds(profile),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    expect(cappedEmpty.verdictStatus).toBe("unknown");
    expect(cappedEmpty.verdictStatus).not.toBe("none_observed");
  });

  it("enforces fingerprint recheck unless skipConfigRecheck is true", async () => {
    const readSpy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [
          makeProfile({
            id: "evpn-dc1-updated",
            index: "changed_metrics",
          }),
        ],
      });

    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({ rows: [], warnings: [], errors: [] }),
    };

    // With skipConfigRecheck: true -> does NOT call readProtocolProfileDocument
    await investigateEvpnOverlay(
      client,
      makeRequest(),
      makeConfig([makeProfile()], "fp-original"),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(readSpy).not.toHaveBeenCalled();

    // Without skipConfigRecheck -> detects stale fingerprint
    const staleRes = await investigateEvpnOverlay(
      client,
      makeRequest(),
      makeConfig([makeProfile()], "fp-original"),
      new AbortController().signal,
    );
    expect(readSpy).toHaveBeenCalledTimes(1);
    expect(staleRes.bannerState).toBe("stale_config");
    expect(staleRes.coverageStatus).toBe("unknown");
    expect(staleRes.rows).toHaveLength(0);
  });

  it("builds literal | mstats drilldown URL and rejects injection characters", () => {
    const url = buildEvpnOverlayRawEventsUrl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      recordKind: "nve_peer",
      device: "leaf-101.dc1.example",
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(url).toMatch(/^\/app\/splunk_adm\/search\?/);
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q).toContain("| mstats ");
    expect(q).toContain('host="leaf-101.dc1.example"');
    expect(q).not.toContain("*");

    expect(() =>
      buildEvpnOverlayRawEventsUrl({
        index: "netmetrics",
        sourceKind: "yang_grpc",
        recordKind: "bgp_evpn",
        device: 'bad"host',
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("FIELDS.md and operator guide provenance", () => {
  it("documents unverified yang_grpc/OpenConfig metrics and hardened collector config", () => {
    const fieldsDoc = readFileSync(
      "fixtures/protocols/evpn_overlay/FIELDS.md",
      "utf8",
    );
    expect(fieldsDoc.toLowerCase()).toContain("unqualified");
    expect(fieldsDoc.toLowerCase()).toContain("unverified");
    expect(fieldsDoc).toContain("Cisco-IOS-XE-nve-oper");
    expect(fieldsDoc).toContain("Cisco-NX-OS-device");
    expect(fieldsDoc).toContain("openconfig.network-instance");

    const operatorDoc = readFileSync(
      "docs/operators/protocol-evpn-overlay.md",
      "utf8",
    );
    expect(operatorDoc.toLowerCase()).toContain("unqualified");
    expect(operatorDoc).toContain("yang_grpc");
    expect(operatorDoc).toContain("allowed_clients");
    expect(operatorDoc).toContain("rate_limiting");
    expect(operatorDoc).toContain("tls:");
    expect(operatorDoc).toContain("splunk_hec/metrics");
  });
});

describe("M4/M5/M6 & degraded-source non-OK invariants", () => {
  it("maps numeric BGP states strictly per vendor/metric enum and fails closed to unknown (M4)", () => {
    expect(
      resolveBgpStateModel(
        "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.session-state",
      ),
    ).toBe("iosxe");
    expect(
      resolveBgpStateModel(
        "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.operSt",
      ),
    ).toBe("nxos");
    expect(resolveBgpStateModel("sc4snmp.BGP4-MIB.bgpPeerState")).toBe(
      "bgp4_mib",
    );
    expect(
      resolveBgpStateModel(
        "openconfig.network-instance.bgp.neighbor.session-state",
      ),
    ).toBe("openconfig");

    // IOS-XE 0-based bgp-fsm-state: 0..5 down, 6 fsm-established, 7+ unknown
    expect(interpretBgpState(0, "iosxe")).toBe("down");
    expect(interpretBgpState(1, "iosxe")).toBe("down");
    expect(interpretBgpState(5, "iosxe")).toBe("down");
    expect(interpretBgpState(6, "iosxe")).toBe("established");
    expect(interpretBgpState(7, "iosxe")).toBe("unknown");
    expect(interpretBgpState(99, "iosxe")).toBe("unknown");

    // NX-OS 0-based operSt: 0..4 down, 5 established, 6 closing (down), 7+ unknown
    expect(interpretBgpState(0, "nxos")).toBe("down");
    expect(interpretBgpState(1, "nxos")).toBe("down");
    expect(interpretBgpState(5, "nxos")).toBe("established");
    expect(interpretBgpState(6, "nxos")).toBe("down");
    expect(interpretBgpState(7, "nxos")).toBe("unknown");

    // BGP4-MIB bgpPeerState: 1..5 down, 6 established, 0 or 7+ unknown
    expect(interpretBgpState(0, "bgp4_mib")).toBe("unknown");
    expect(interpretBgpState(1, "bgp4_mib")).toBe("down");
    expect(interpretBgpState(6, "bgp4_mib")).toBe("established");
    expect(interpretBgpState(7, "bgp4_mib")).toBe("unknown");

    // OpenConfig 0-based session-state: 0..4 down, 5 ESTABLISHED, string enums
    expect(interpretBgpState(1, "openconfig")).toBe("down");
    expect(interpretBgpState(5, "openconfig")).toBe("established");
    expect(interpretBgpState(6, "openconfig")).toBe("unknown");
    expect(interpretBgpState("ESTABLISHED", "openconfig")).toBe("established");
    expect(interpretBgpState("OPENSENT", "openconfig")).toBe("down");

    // Unknown model: numeric codes fail closed to unknown (never 1 -> established)
    expect(interpretBgpState(1, undefined)).toBe("unknown");
    expect(interpretBgpState(6, undefined)).toBe("unknown");

    // Unknown code row produces status="unknown", never "ok"
    const unknownEv = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 10,
        host: "leaf-unk",
        bgp_peer: "10.255.0.50",
        status: 99,
        metric_name:
          "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.session-state",
      },
      "yang_grpc",
    )!;
    expect(unknownEv.bgpState).toBe("unknown");
    const unknownAnalysis = buildEvpnOverlayAnalysis({
      events: [{ event: unknownEv, indexName: "netmetrics" }],
      thresholds: resolveEvpnOverlayThresholds(makeProfile()),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(unknownAnalysis.rows[0].status).toBe("unknown");
    expect(unknownAnalysis.verdictStatus).toBe("unknown");
  });

  it("threads NX-OS vendor metrics into trend queries and raw-events drilldown URLs (M5)", async () => {
    const nxTrendSpl = buildEvpnTrendSpl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      vendor: "nxos",
      entityValues: ["nx-leaf-01"],
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(nxTrendSpl).toContain(
      "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.pfxRcvd",
    );
    expect(nxTrendSpl).toContain(
      "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.holdTime",
    );
    expect(nxTrendSpl).not.toContain("Cisco-IOS-XE-");

    const nxNveUrl = buildEvpnOverlayRawEventsUrl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      recordKind: "nve_peer",
      vendor: "nxos",
      device: "nx-leaf-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const nxQ = new URL(nxNveUrl, "https://splunk.local").searchParams.get(
      "q",
    )!;
    expect(nxQ).toContain(
      "Cisco-NX-OS-device.System.eps-items.nve-items.peer-items.peerState",
    );
    expect(nxQ).not.toContain("Cisco-IOS-XE-");

    const nxBgpFromMetricUrl = buildEvpnOverlayRawEventsUrl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      recordKind: "bgp_evpn",
      metricName:
        "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.pfxRcvd",
      device: "nx-leaf-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const nxBgpQ = new URL(
      nxBgpFromMetricUrl,
      "https://splunk.local",
    ).searchParams.get("q")!;
    expect(nxBgpQ).toContain(
      "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.operSt",
    );

    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        if (
          !opts.search.includes("span=") &&
          opts.search.includes("Cisco-NX-OS-device.System.bgp-items")
        ) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "nx-leaf-01",
                bgp_peer: "10.255.0.1",
                vrf: "default",
                route_count: 250,
                hold_time: 90,
                status: 5,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };

    const res = await investigateEvpnOverlay(
      client,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "yang_grpc" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].vendor).toBe("nxos");
    expect(res.rows[0].status).toBe("ok");
    const trendSpls = seenSpls.filter((s) => s.includes("span="));
    expect(trendSpls).toHaveLength(1);
    expect(trendSpls[0]).toContain(
      "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.pfxRcvd",
    );
    expect(trendSpls[0]).not.toContain("Cisco-IOS-XE-");
  });

  it("skips BGP queries when vni or iface filter is set and reports non-OK not_covered note (M6)", async () => {
    for (const filter of [{ vni: "10100" }, { iface: "nve1" }]) {
      const seenSpls: string[] = [];
      const client: SearchClient = {
        search: vi.fn(async (opts: { search: string }) => {
          seenSpls.push(opts.search);
          if (opts.search.includes("Cisco-IOS-XE-nve-oper")) {
            return {
              rows: [
                {
                  _time: EARLIEST + 60,
                  host: "leaf-101.dc1.example",
                  nve: "nve1",
                  nve_peer: "10.255.1.102",
                  vni: "10100",
                  vrf: "VRF-PROD",
                  status: 1,
                  metric_value: 1,
                },
              ],
              warnings: [],
              errors: [],
            };
          }
          // Even if BGP had an attention-driving route surge, it must never be queried
          if (opts.search.includes("bgp")) {
            return {
              rows: [
                {
                  _time: EARLIEST + 60,
                  host: "leaf-101.dc1.example",
                  bgp_peer: "10.255.0.1",
                  route_count: 99999,
                  status: 0,
                },
              ],
              warnings: [],
              errors: [],
            };
          }
          return { rows: [], warnings: [], errors: [] };
        }),
      };

      const res = await investigateEvpnOverlay(
        client,
        makeRequest({ filter }),
        makeConfig([makeProfile({ extra: { sourceKind: "yang_grpc" } })]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );

      expect(seenSpls.some((s) => s.includes("bgp"))).toBe(false);
      expect(res.rows.every((r) => r.recordKind === "nve_peer")).toBe(true);
      expect(res.verdictStatus).not.toBe("ok");
      expect(res.verdictStatus).toBe("not_covered");
      expect(res.verdict).toContain("BGP EVPN");
    }
  });

  it("never reports OK when healthy rows exist alongside a blocked or unavailable source", async () => {
    for (const mode of ["blocked", "unavailable"] as const) {
      const client: SearchClient = {
        search: vi.fn(async (opts: { search: string }) => {
          if (
            !opts.search.includes("span=") &&
            opts.search.includes("Cisco-IOS-XE-nve-oper")
          ) {
            return {
              rows: [
                {
                  _time: EARLIEST + 60,
                  host: "leaf-101.dc1.example",
                  nve: "nve1",
                  nve_peer: "10.255.1.102",
                  vni: "10100",
                  vrf: "VRF-PROD",
                  status: 1,
                  metric_value: 1,
                },
              ],
              warnings: [],
              errors: [],
            };
          }
          if (opts.search.includes("openconfig.")) {
            if (mode === "blocked") throw new SearchAccessDeniedError();
            throw new Error("OpenConfig mstats timeout");
          }
          return { rows: [], warnings: [], errors: [] };
        }),
      };

      const cfg = makeConfig([
        makeProfile({
          id: "evpn-yang",
          index: "netmetrics",
          extra: { sourceKind: "yang_grpc" },
        }),
        makeProfile({
          id: "evpn-oc",
          index: "netmetrics_oc",
          extra: { sourceKind: "openconfig_evpn" },
        }),
      ]);

      const res = await investigateEvpnOverlay(
        client,
        makeRequest(),
        cfg,
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(res.rows.length).toBeGreaterThan(0);
      expect(res.rows.every((r) => r.status === "ok")).toBe(true);
      expect(res.verdictStatus).not.toBe("ok");
      expect(res.verdictStatus).toBe("attention");
      expect(res.bannerState).toBe("partial");

      const summary = await summarizeEvpnOverlay(
        client,
        makeRequest(),
        cfg,
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(summary.status).not.toBe("ok");
    }
  });
});

describe("reviewer regression fixes (trend cap, drill-in predicates, lower-bound, matrix unknown, trend filter)", () => {
  it("does not mark summary capped or block OK verdict when only EVPN trend exceeds 256 rows (H1)", async () => {
    const trendRows = Array.from({ length: 257 }, (_, i) => ({
      _time: EARLIEST + (i % 30) * 20,
      host: "leaf-201.dc1.example",
      bgp_peer: `10.255.0.${(i % 10) + 1}`,
      route_count: 1000,
    }));
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        if (opts.search.includes("span=")) {
          return { rows: trendRows, warnings: [], errors: [] };
        }
        if (opts.search.includes("Cisco-IOS-XE-bgp-oper")) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "leaf-201.dc1.example",
                bgp_peer: "10.255.0.10",
                vrf: "default",
                route_count: 1000,
                hold_time: 90,
                status: 6,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const cfg = makeConfig([
      makeProfile({ id: "evpn-yang", extra: { sourceKind: "yang_grpc" } }),
    ]);

    const res = await investigateEvpnOverlay(
      client,
      makeRequest(),
      cfg,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.capped).toBe(false);
    expect(res.trendCapped).toBe(true);
    expect(res.verdictStatus).toBe("ok");
    expect(res.bannerState).toBeUndefined();
    const scaleKpi = res.kpis.find((k) => k.id === "evpn-route-scale");
    expect(scaleKpi?.hint).toContain("sparkline trend truncated");
  });

  it("includes NVE/VNI/VRF/BGP peer predicates in raw drill-in URLs (M12)", () => {
    const nveUrl = buildEvpnOverlayRawEventsUrl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      recordKind: "nve_peer",
      vendor: "nxos",
      device: "leaf-101.dc1.example",
      nve: "nve1",
      nvePeer: "10.255.1.102",
      vni: "10100",
      vrf: "VRF-PROD",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const nveQ =
      new URL(nveUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(nveQ).toContain('host="leaf-101.dc1.example"');
    expect(nveQ).toContain('nve="nve1"');
    expect(nveQ).toContain('nve_peer="10.255.1.102"');
    expect(nveQ).toContain('vni="10100"');
    expect(nveQ).toContain('vrf="VRF-PROD"');

    const bgpUrl = buildEvpnOverlayRawEventsUrl({
      index: "netmetrics",
      sourceKind: "openconfig_evpn",
      recordKind: "bgp_evpn",
      device: "leaf-101.dc1.example",
      bgpPeer: "10.255.0.10",
      vrf: "default",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const bgpQ =
      new URL(bgpUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(bgpQ).toContain('host="leaf-101.dc1.example"');
    expect(bgpQ).toContain('bgp_peer="10.255.0.10"');
    expect(bgpQ).toContain('vrf="default"');
  });

  it("prefixes capped KPI counts with >= lower-bound indicator (M18)", () => {
    const thresholds = resolveEvpnOverlayThresholds(makeProfile());
    const ev = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-101.dc1.example",
        nve: "nve1",
        nve_peer: "10.255.1.102",
        vni: "10100",
        vrf: "VRF-PROD",
        status: 2,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const analysis = buildEvpnOverlayAnalysis({
      events: [{ event: ev, indexName: "netmetrics" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    const nveKpi = analysis.kpis.find((k) => k.id === "nve-peers-down");
    expect(nveKpi?.value).toBe("≥ 1");
    expect(nveKpi?.hint).toContain("lower bound; sample capped");
  });

  it("preserves unknown status in HeatMatrix cells and propagates request filters to trend SPL (L22)", async () => {
    const thresholds = resolveEvpnOverlayThresholds(makeProfile());
    const unknownBgp = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-301.dc1.example",
        bgp_peer: "10.255.0.99",
        vrf: "default",
        status: 99,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const analysis = buildEvpnOverlayAnalysis({
      events: [{ event: unknownBgp, indexName: "netmetrics" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.rows[0].status).toBe("unknown");
    expect(analysis.matrixCells[0].status).toBe("unknown");
    expect(analysis.matrixCells[0].value).toBe("Unknown");

    const trendSpl = buildEvpnTrendSpl({
      index: "netmetrics",
      sourceKind: "yang_grpc",
      vendor: "iosxe",
      entityValues: ["leaf-301.dc1.example"],
      filter: { device: "leaf-301.dc1.example", dst: "10.255.0.99" },
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(trendSpl).toContain('host="leaf-301.dc1.example"');
    expect(trendSpl).toContain('bgp_peer="10.255.0.99"');

    const seenTrendSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        if (opts.search.includes("span=")) {
          seenTrendSpls.push(opts.search);
          return { rows: [], warnings: [], errors: [] };
        }
        if (opts.search.includes("Cisco-IOS-XE-bgp-oper")) {
          return {
            rows: [
              {
                _time: EARLIEST + 60,
                host: "leaf-301.dc1.example",
                bgp_peer: "10.255.0.99",
                vrf: "default",
                route_count: 100,
                hold_time: 90,
                status: 6,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    await investigateEvpnOverlay(
      client,
      makeRequest({ filter: { dst: "10.255.0.99" } }),
      makeConfig([
        makeProfile({ id: "evpn-yang", extra: { sourceKind: "yang_grpc" } }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(
      seenTrendSpls.some((s) => s.includes('bgp_peer="10.255.0.99"')),
    ).toBe(true);
  });

  it("derives timeline labels from parsed state and ranks unknown above ok in node status merge", () => {
    const thresholds = resolveEvpnOverlayThresholds(makeProfile());
    const okBgp = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 30,
        host: "leaf-301.dc1.example",
        bgp_peer: "10.255.0.1",
        vrf: "default",
        status: 6,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const unknownNve = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 60,
        host: "leaf-301.dc1.example",
        nve: "nve1",
        nve_peer: "10.255.1.102",
        vni: "10100",
        status: 99,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const unknownBgp = normalizeEvpnOverlayRow(
      {
        _time: EARLIEST + 90,
        host: "leaf-301.dc1.example",
        bgp_peer: "10.255.0.2",
        vrf: "default",
        status: 99,
      },
      "yang_grpc",
      thresholds,
      "iosxe",
    )!;
    const analysis = buildEvpnOverlayAnalysis({
      events: [
        { event: okBgp, indexName: "netmetrics" },
        { event: unknownNve, indexName: "netmetrics" },
        { event: unknownBgp, indexName: "netmetrics" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    const nveTimeline = analysis.timelineEvents.find((e) =>
      e.lane.includes("10.255.1.102"),
    );
    const bgpTimeline = analysis.timelineEvents.find((e) =>
      e.lane.includes("10.255.0.2"),
    );
    expect(nveTimeline?.kind).toBe("neutral");
    expect(nveTimeline?.label).not.toContain("NVE up");
    expect(nveTimeline?.label).toContain("state unknown");
    expect(bgpTimeline?.kind).toBe("neutral");
    expect(bgpTimeline?.label).not.toContain("BGP EVPN established");
    expect(bgpTimeline?.label).toContain("state unknown");

    const deviceCell = analysis.matrixCells.find(
      (c) => c.row === "leaf-301.dc1.example",
    );
    expect(deviceCell?.status).toBe("unknown");
  });
});
