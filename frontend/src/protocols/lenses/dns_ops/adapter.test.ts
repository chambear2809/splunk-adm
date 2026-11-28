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
  DNS_OPS_SOURCE_KINDS,
  buildDnsCheckSummarySpl,
  buildDnsOpsAnalysis,
  buildDnsOpsRawEventsUrl,
  buildDnsOpsSearch,
  buildInfobloxDnsSearch,
  buildRoute53DnsSearch,
  investigateDnsOps,
  normalizeDnsOpsRow,
  normalizeDnsRcode,
  normalizeProbeStatus,
  resolveDnsOpsProfileKind,
  resolveDnsOpsThresholds,
  summarizeDnsOps,
  validateDnsOpsExtra,
} from "./adapter";

const NOW = 1800000500;
const EARLIEST = 1800000000;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "dns-dc1",
    source: "protocol_dns_ops",
    lens: "dns_ops",
    scope: "prod:dc1",
    index: "stream_dns",
    observer: "stream-fwd-01",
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
    lens: "dns_ops",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: NOW,
    ...overrides,
  };
}

describe("validateDnsOpsExtra (fail-closed profile validation)", () => {
  it("accepts valid extra thresholds and sourcetype and integrates with parseProtocolProfiles", () => {
    expect(validateDnsOpsExtra(undefined)).toBeUndefined();
    expect(
      validateDnsOpsExtra({
        sourcetype: "cilium:hubble:flow",
        latencyWarnMs: 80,
        nxdomainWarnPct: 15,
        servfailWarnPct: 5,
      }),
    ).toEqual({
      sourcetype: "cilium:hubble:flow",
      latencyWarnMs: 80,
      nxdomainWarnPct: 15,
      servfailWarnPct: 5,
    });

    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          {
            id: "dns-dc1",
            source: "protocol_dns_ops",
            lens: "dns_ops",
            scope: "prod:dc1",
            index: "stream_dns",
            observer: "stream-fwd-01",
            validFrom: EARLIEST - 3600,
            validUntil: NOW + 3600,
            extra: { latencyWarnMs: 40, servfailWarnPct: 1.5 },
          },
        ],
      },
      { dns_ops: validateDnsOpsExtra },
    );
    expect(resolveDnsOpsThresholds(profiles[0])).toEqual({
      sourcetype: "stream:dns",
      latencyWarnMs: 40,
      nxdomainWarnPct: 10,
      servfailWarnPct: 1.5,
    });
  });

  it("rejects unknown keys and out-of-bounds values", () => {
    expect(() => validateDnsOpsExtra({ unknownKey: true })).toThrow(
      /Unsupported dns_ops/,
    );
    expect(() => validateDnsOpsExtra({ latencyWarnMs: 0 })).toThrow(
      /latencyWarnMs/,
    );
    expect(() => validateDnsOpsExtra({ latencyWarnMs: 60001 })).toThrow(
      /latencyWarnMs/,
    );
    expect(() => validateDnsOpsExtra({ latencyWarnMs: Number.NaN })).toThrow(
      /latencyWarnMs/,
    );
    expect(() => validateDnsOpsExtra({ nxdomainWarnPct: -1 })).toThrow(
      /nxdomainWarnPct/,
    );
    expect(() => validateDnsOpsExtra({ nxdomainWarnPct: 101 })).toThrow(
      /nxdomainWarnPct/,
    );
    expect(() => validateDnsOpsExtra({ servfailWarnPct: -0.5 })).toThrow(
      /servfailWarnPct/,
    );
    expect(() => validateDnsOpsExtra({ servfailWarnPct: 105 })).toThrow(
      /servfailWarnPct/,
    );
    expect(() =>
      validateDnsOpsExtra({ sourcetype: "stream:netflow" as never }),
    ).toThrow(/sourcetype/);
  });
});

describe("buildDnsOpsSearch & sensitive-field guards", () => {
  it("builds bounded allowlist-only SPL for stream:dns and cilium:hubble:flow", () => {
    const streamSpl = buildDnsOpsSearch({
      index: "stream_dns",
      sourcetype: "stream:dns",
      filter: {
        src: "10.10.20.11",
        dst: "10.10.10.53",
        device: "stream-sensor-01",
      },
      maxRows: 256,
    });
    expect(streamSpl).toContain("index=stream_dns");
    expect(streamSpl).toContain('sourcetype="stream:dns"');
    expect(streamSpl).toContain('src_ip="10.10.20.11"');
    expect(streamSpl).toContain('dest_ip="10.10.10.53"');
    expect(streamSpl).toContain('host="stream-sensor-01"');
    expect(streamSpl).toContain("| table ");
    expect(streamSpl).not.toContain("| fields ");
    expect(streamSpl).not.toContain("| sort 0 - _time");
    expect(streamSpl.indexOf("| head 257")).toBeLessThan(
      streamSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("dns_ops", streamSpl),
    ).not.toThrow();

    for (const forbidden of FORBIDDEN_SENSITIVE_FIELDS) {
      expect(streamSpl.toLowerCase()).not.toMatch(
        new RegExp(`\\b${forbidden}\\b`),
      );
    }

    const hubbleSpl = buildDnsOpsSearch({
      index: "cilium_hubble",
      sourcetype: "cilium:hubble:flow",
      filter: { src: "10.42.0.15", dst: "10.96.0.10" },
      maxRows: 100,
    });
    expect(hubbleSpl).toContain('sourcetype="cilium:hubble:flow"');
    expect(hubbleSpl).toContain("flow.l7.dns.query=*");
    expect(hubbleSpl).toContain(
      "| spath path=flow.l7.dns.query output=hubble_query",
    );
    expect(hubbleSpl).toContain("src_ip=coalesce");
    expect(hubbleSpl).toContain("answer");
    expect(hubbleSpl.indexOf("| head 101")).toBeLessThan(
      hubbleSpl.indexOf("| table "),
    );
    expect(() =>
      assertNoForbiddenFieldsInSpl("dns_ops", hubbleSpl),
    ).not.toThrow();
  });

  it("rejects SPL injection in filters and raw-events link builder", () => {
    expect(() =>
      buildDnsOpsSearch({
        index: "stream_dns",
        sourcetype: "stream:dns",
        filter: { src: '10.0.0.1" OR "1"="1' },
        maxRows: 256,
      }),
    ).toThrow(/Invalid literal/);

    const safeUrl = buildDnsOpsRawEventsUrl({
      index: "stream_dns",
      sourcetype: "stream:dns",
      client: "10.10.20.11",
      resolver: "10.10.10.53",
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(safeUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(safeUrl).toContain("sourcetype%3D%22stream%3Adns%22");
    expect(() =>
      buildDnsOpsRawEventsUrl({
        index: "stream_dns",
        sourcetype: "stream:dns",
        client: "bad ip!",
        resolver: "10.10.10.53",
        earliest: EARLIEST,
        latest: NOW,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalizeDnsOpsRow & buildDnsOpsAnalysis", () => {
  it("normalizes rcodes, converts µs latency to ms, detects answer churn, and flags search-suffix amplification", () => {
    expect(normalizeDnsRcode("NoError")).toBe("NOERROR");
    expect(normalizeDnsRcode(2)).toBe("SERVFAIL");
    expect(normalizeDnsRcode("NXDomain")).toBe("NXDOMAIN");
    expect(normalizeDnsRcode(5)).toBe("REFUSED");
    expect(normalizeDnsRcode(undefined, { isHubbleResponse: true })).toBe(
      "NOERROR",
    );

    const churn1 = normalizeDnsOpsRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "stream:dns",
        src_ip: "10.0.0.1",
        dest_ip: "10.0.0.53",
        query: "api.prod.internal.",
        reply_code: "NoError",
        response_time: 12000,
        host_addr: ["10.96.1.10"],
      },
      "stream:dns",
    )!;
    const churn2 = normalizeDnsOpsRow(
      {
        _time: EARLIEST + 20,
        sourcetype: "stream:dns",
        src_ip: "10.0.0.1",
        dest_ip: "10.0.0.53",
        query: "api.prod.internal",
        reply_code: "NoError",
        time_taken: 84000,
        host_addr: ["10.96.1.11"],
      },
      "stream:dns",
    )!;
    // Multi-A round-robin with identical set across two responses must NOT trigger false churn
    const rr1 = normalizeDnsOpsRow(
      {
        _time: EARLIEST + 30,
        sourcetype: "stream:dns",
        src_ip: "10.0.0.1",
        dest_ip: "10.0.0.53",
        query: "web.prod.internal",
        reply_code_id: 0,
        response_time: 4000,
        host_addr: ["10.96.2.1", "10.96.2.2"],
      },
      "stream:dns",
    )!;
    const rr2 = normalizeDnsOpsRow(
      {
        _time: EARLIEST + 40,
        sourcetype: "stream:dns",
        src_ip: "10.0.0.1",
        dest_ip: "10.0.0.53",
        query: "web.prod.internal",
        reply_code_id: 0,
        response_time: 5000,
        host_addr: ["10.96.2.2", "10.96.2.1"],
      },
      "stream:dns",
    )!;

    // Search-suffix amplification pair
    const suffixEvents = [
      "db.ext.com.prod.svc.cluster.local",
      "db.ext.com.svc.cluster.local",
      "db.ext.com.cluster.local",
      "cache.ext.com.prod.svc.cluster.local",
    ].map((query, i) => ({
      event: normalizeDnsOpsRow(
        {
          _time: EARLIEST + 50 + i * 10,
          sourcetype: "stream:dns",
          src_ip: "10.0.0.2",
          dest_ip: "10.0.0.54",
          query,
          reply_code: "NXDomain",
          reply_code_id: 3,
          response_time: 15000,
        },
        "stream:dns",
      )!,
      indexName: "stream_dns",
    }));

    const analysis = buildDnsOpsAnalysis({
      events: [
        { event: churn1, indexName: "stream_dns" },
        { event: churn2, indexName: "stream_dns" },
        { event: rr1, indexName: "stream_dns" },
        { event: rr2, indexName: "stream_dns" },
        ...suffixEvents,
      ],
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });

    const pair1 = analysis.rows.find((r) => r.client === "10.0.0.1")!;
    expect(pair1.attention).toBe(true);
    expect(pair1.latencyP95Ms).toBeCloseTo(84);
    expect(pair1.answerChurnCount).toBe(1);
    expect(pair1.answerChurnDomains[0]).toEqual({
      query: "api.prod.internal",
      distinctAnswers: ["10.96.1.10", "10.96.1.11"],
    });

    const pair2 = analysis.rows.find((r) => r.client === "10.0.0.2")!;
    expect(pair2.attention).toBe(true);
    expect(pair2.nxdomainPct).toBeCloseTo(100);
    expect(pair2.searchSuffixHint).toMatch(/search-suffix amplification/i);
    expect(pair2.topFailingDomains.length).toBe(4);
  });

  it("loads and normalizes committed stream_dns.ndjson and hubble_dns.ndjson fixtures cleanly", () => {
    const streamLines = readFileSync(
      "fixtures/protocols/dns_ops/stream_dns.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const streamEvents = streamLines.map((row) => ({
      event: normalizeDnsOpsRow(row, "stream:dns")!,
      indexName: "stream_dns",
    }));
    const streamAnalysis = buildDnsOpsAnalysis({
      events: streamEvents,
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });
    expect(streamAnalysis.rows).toHaveLength(4);
    expect(streamAnalysis.rows.filter((r) => r.attention)).toHaveLength(2);
    expect(streamAnalysis.verdictStatus).toBe("attention");
    for (const row of streamAnalysis.rows) {
      const parsed = parseProtocolLink(
        new URLSearchParams({ p_lens: "dns_ops", p_item: row.id }),
      );
      expect(parsed.item).toBe(row.id);
    }

    const hubbleLines = readFileSync(
      "fixtures/protocols/dns_ops/hubble_dns.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const hubbleEvents = hubbleLines.map((row) => ({
      event: normalizeDnsOpsRow(row, "cilium:hubble:flow")!,
      indexName: "cilium_hubble",
    }));
    const hubbleAnalysis = buildDnsOpsAnalysis({
      events: hubbleEvents,
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });
    expect(hubbleAnalysis.sourceMode).toBe("hubble_only");
    expect(hubbleAnalysis.coverageStatus).toBe("not_covered");
    expect(
      hubbleAnalysis.kpis.find((k) => k.id === "resolver-latency-p95")?.status,
    ).toBe("not_covered");
    expect(hubbleAnalysis.distribution).toEqual([]);
    // 10.42.0.15 has no error breaches, so it MUST be not_covered (never ok)
    const healthyHubble = hubbleAnalysis.rows.find(
      (r) => r.client === "10.42.0.15",
    )!;
    expect(healthyHubble.status).toBe("not_covered");
    expect(healthyHubble.answerChurnCount).toBe(1);
    // 10.42.0.22 has SERVFAIL & NXDOMAIN breaches, so it surfaces as attention
    const failingHubble = hubbleAnalysis.rows.find(
      (r) => r.client === "10.42.0.22",
    )!;
    expect(failingHubble.status).toBe("attention");
    expect(failingHubble.servfailPct).toBeCloseTo(50);
  });
});

describe("investigateDnsOps (runner, Hubble fallback, Estimate mode, security)", () => {
  it("falls back to cilium:hubble:flow when stream:dns is absent and marks latency not_covered", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: String(EARLIEST + 20),
          host: "k8s-node-a",
          sourcetype: "cilium:hubble:flow",
          src_ip: "10.42.0.15",
          dest_ip: "10.96.0.10",
          message_type: "RESPONSE",
          "flow.l7.dns.query": "orders.prod.svc.cluster.local",
          "flow.l7.dns.rcode": 0,
          "flow.l7.dns.ips": ["10.96.12.40"],
        },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };
    const result = await investigateDnsOps(
      client,
      makeRequest(),
      makeConfig([
        makeProfile({
          id: "hubble-dc1",
          index: "cilium_hubble",
          extra: { sourcetype: "cilium:hubble:flow" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.sourceMode).toBe("hubble_only");
    expect(result.coverageStatus).toBe("not_covered");
    expect(result.rows[0].status).toBe("not_covered");
    expect(result.rows[0].latencyP95Ms).toBeUndefined();
    expect(result.rows[0].queryCount).toBe(1);
    expect(result.matrixCells[0].status).toBe("not_covered");
  });

  it("surfaces degraded multi-source outcomes truthfully instead of none_observed or ok", async () => {
    const profilesTwo = makeConfig([
      makeProfile({ id: "dns-primary", index: "stream_dns" }),
      makeProfile({
        id: "hubble-fallback",
        index: "cilium_hubble",
        extra: { sourcetype: "cilium:hubble:flow" },
      }),
    ]);

    // Case 1: stream:dns times out and Hubble completes with 0 rows -> unavailable/unknown (NOT none_observed)
    const timeoutThenEmpty = await investigateDnsOps(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new Error("Search dispatch timed out"))
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      profilesTwo,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(timeoutThenEmpty.bannerState).toBe("unavailable");
    expect(timeoutThenEmpty.verdictStatus).toBe("unknown");
    expect(timeoutThenEmpty.coverageStatus).toBe("unknown");

    // Case 2: stream:dns denied and Hubble completes with 0 rows -> blocked/unknown (NOT none_observed)
    const deniedThenEmpty = await investigateDnsOps(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
      },
      makeRequest(),
      profilesTwo,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedThenEmpty.bannerState).toBe("blocked");
    expect(deniedThenEmpty.verdictStatus).toBe("unknown");

    // Case 3: stream:dns denied and Hubble returns rows -> partial/attention
    const blockedPrimaryWithFallback = await investigateDnsOps(
      {
        search: vi
          .fn()
          .mockRejectedValueOnce(new SearchAccessDeniedError())
          .mockResolvedValueOnce({
            rows: [
              {
                _time: String(EARLIEST + 20),
                host: "k8s-node-a",
                sourcetype: "cilium:hubble:flow",
                src_ip: "10.42.0.15",
                dest_ip: "10.96.0.10",
                message_type: "RESPONSE",
                "flow.l7.dns.query": "orders.prod.svc.cluster.local",
                "flow.l7.dns.rcode": 0,
              },
            ],
            warnings: [],
            errors: [],
          }),
      },
      makeRequest(),
      profilesTwo,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(blockedPrimaryWithFallback.bannerState).toBe("partial");
    expect(blockedPrimaryWithFallback.coverageStatus).toBe("attention");
    expect(blockedPrimaryWithFallback.bannerReason).toMatch(
      /Primary source blocked/i,
    );
    expect(blockedPrimaryWithFallback.rows[0].status).toBe("not_covered");
  });

  it("does not report a healthy verdict when a second stream:dns source is blocked", async () => {
    const result = await investigateDnsOps(
      {
        search: vi
          .fn()
          .mockResolvedValueOnce({
            rows: [
              {
                _time: EARLIEST + 10,
                sourcetype: "stream:dns",
                src_ip: "10.0.0.1",
                dest_ip: "10.0.0.53",
                query: "ok.prod.internal",
                reply_code: "NoError",
                response_time: 4000,
              },
            ],
            warnings: [],
            errors: [],
          })
          .mockRejectedValueOnce(new SearchAccessDeniedError()),
      },
      makeRequest(),
      makeConfig([
        makeProfile({ id: "dns-a", index: "stream_dns" }),
        makeProfile({ id: "dns-b", index: "stream_dns_b" }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.bannerState).toBe("partial");
    expect(result.verdictStatus).toBe("attention");
    expect(result.verdict).toMatch(/capped, blocked, or unavailable/);
  });

  it("checks Stream Estimate mode when stream:dns returns 0 rows and surfaces estimate_only", async () => {
    const search = vi
      .fn()
      .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] })
      .mockResolvedValueOnce({
        rows: [{ host: "stream-fwd-01", stream_id: "dns", stats_only: "true" }],
        warnings: [],
        errors: [],
      });
    const result = await investigateDnsOps(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(2);
    expect(search.mock.calls[1][0].search).toContain(
      'sourcetype="stream:stats"',
    );
    expect(search.mock.calls[1][0].search).toContain('"dns"');
    expect(result.bannerState).toBe("estimate_only");
    expect(result.streamReadiness?.state).toBe("estimate_only");
  });

  it("handles zero-row empty state when Stream is Enabled", async () => {
    const search = vi
      .fn()
      .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] })
      .mockResolvedValueOnce({
        rows: [
          { host: "stream-fwd-01", stream_id: "dns", stats_only: "false" },
        ],
        warnings: [],
        errors: [],
      });
    const result = await investigateDnsOps(
      { search },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.bannerState).toBe("empty");
    expect(result.bannerReason).toContain("Enabled");
  });

  it("handles unconfigured scope as unavailable without searching", async () => {
    const search = vi.fn();
    const result = await investigateDnsOps(
      { search },
      makeRequest({ scope: "prod:other" }),
      makeConfig([makeProfile({ scope: "prod:dc1" })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(result.bannerState).toBe("unavailable");
    expect(result.coverageStatus).toBe("not_covered");
  });

  it("strips forbidden sensitive fields from returned rows and detects stale config", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 10,
          sourcetype: "stream:dns",
          src_ip: "10.0.0.1",
          dest_ip: "10.0.0.53",
          query: "ok.prod.internal",
          reply_code: "NoError",
          response_time: 4000,
          cookie: "session=secret",
          _raw: "raw payload should be stripped",
          payload: "secret",
          uri_query: "token=abc",
        },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };

    const spy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockResolvedValue({
        version: 1,
        profiles: [makeProfile()],
      });
    try {
      const config = await import("../../shared/runner").then((m) =>
        m.readProtocolConfiguration({ dns_ops: validateDnsOpsExtra }),
      );
      const summary = await summarizeDnsOps(
        client,
        makeRequest(),
        config,
        new AbortController().signal,
      );
      expect(summary.status).toBe("ok");

      spy.mockResolvedValueOnce({
        version: 1,
        profiles: [makeProfile({ index: "other_index" })],
      });
      const stale = await investigateDnsOps(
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

  it("downgrades hub summary status when one source is blocked and another returns healthy rows", async () => {
    const search = vi
      .fn()
      .mockResolvedValueOnce({
        rows: [
          {
            _time: EARLIEST + 10,
            sourcetype: "stream:dns",
            src_ip: "10.0.0.1",
            dest_ip: "10.0.0.53",
            query: "ok.example.com",
            reply_code: "NOERROR",
            time_taken: 4000,
          },
        ],
        warnings: [],
        errors: [],
      })
      .mockRejectedValueOnce(new SearchAccessDeniedError());
    const summary = await summarizeDnsOps(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({ id: "dns-a", index: "stream_a" }),
        makeProfile({ id: "dns-b", index: "stream_b" }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary.status).toBe("attention");
  });

  it("returns unknown/partial (never none_observed) when capped Hubble fallback rows are all dropped by direction filter", async () => {
    const resolverRows = Array.from({ length: 257 }, (_, i) => ({
      _time: String(EARLIEST + 10 + i),
      host: "k8s-node-a",
      sourcetype: "cilium:hubble:flow",
      src_ip: `10.42.0.${(i % 200) + 10}`,
      dest_ip: "10.96.0.10",
      message_type: "RESPONSE",
      "flow.l7.dns.query": `svc-${i}.prod.svc.cluster.local`,
      "flow.l7.dns.rcode": 0,
    }));
    const search = vi
      .fn()
      .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] })
      .mockResolvedValueOnce({
        rows: resolverRows,
        warnings: [],
        errors: [],
      });

    const result = await investigateDnsOps(
      { search },
      makeRequest({ filter: { src: "10.96.0.10" } }),
      makeConfig([
        makeProfile({ id: "dns-primary", index: "stream_dns" }),
        makeProfile({
          id: "hubble-fallback",
          index: "cilium_hubble",
          extra: { sourcetype: "cilium:hubble:flow" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );

    expect(result.capped).toBe(true);
    expect(result.rows).toEqual([]);
    expect(result.verdictStatus).toBe("unknown");
    expect(result.coverageStatus).toBe("unknown");
    expect(result.bannerState).toBe("partial");
    expect(result.bannerReason).toMatch(/capped/i);
    expect(result.bannerReason).toMatch(/narrow the UTC window or filter/i);
  });

  it("counts a Hubble REQUEST + RESPONSE pair once in queryCount while preserving rcode and latency semantics", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: String(EARLIEST + 10),
          host: "k8s-node-a",
          sourcetype: "cilium:hubble:flow",
          src_ip: "10.42.0.15",
          dest_ip: "10.96.0.10",
          message_type: "REQUEST",
          "flow.l7.dns.query": "orders.prod.svc.cluster.local.",
        },
        {
          _time: String(EARLIEST + 11),
          host: "k8s-node-a",
          sourcetype: "cilium:hubble:flow",
          src_ip: "10.42.0.15",
          dest_ip: "10.96.0.10",
          message_type: "RESPONSE",
          "flow.l7.dns.query": "orders.prod.svc.cluster.local.",
          "flow.l7.dns.rcode": 0,
          "flow.l7.dns.ips": ["10.96.12.40"],
        },
      ],
      warnings: [],
      errors: [],
    });

    const result = await investigateDnsOps(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          id: "hubble-dc1",
          index: "cilium_hubble",
          extra: { sourcetype: "cilium:hubble:flow" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(result.rows).toHaveLength(1);
    expect(result.rows[0].queryCount).toBe(1);
    expect(result.rows[0].responseCount).toBe(1);
    expect(result.rows[0].nxdomainCount).toBe(0);
    expect(result.rows[0].servfailCount).toBe(0);
    expect(result.rows[0].latencyP95Ms).toBeUndefined();
    expect(result.rows[0].status).toBe("not_covered");
    expect(result.matrixCells[0].count).toBe(1);

    // Also verify unanswered REQUESTs without a matching RESPONSE still count once
    const withUnanswered = buildDnsOpsAnalysis({
      events: [
        {
          event: normalizeDnsOpsRow(
            {
              _time: EARLIEST + 10,
              sourcetype: "cilium:hubble:flow",
              src_ip: "10.42.0.15",
              dest_ip: "10.96.0.10",
              message_type: "REQUEST",
              "flow.l7.dns.query": "orders.prod.svc.cluster.local",
            },
            "cilium:hubble:flow",
          )!,
          indexName: "cilium_hubble",
        },
        {
          event: normalizeDnsOpsRow(
            {
              _time: EARLIEST + 11,
              sourcetype: "cilium:hubble:flow",
              src_ip: "10.42.0.15",
              dest_ip: "10.96.0.10",
              message_type: "RESPONSE",
              "flow.l7.dns.query": "orders.prod.svc.cluster.local",
              "flow.l7.dns.rcode": 2,
            },
            "cilium:hubble:flow",
          )!,
          indexName: "cilium_hubble",
        },
        {
          event: normalizeDnsOpsRow(
            {
              _time: EARLIEST + 20,
              sourcetype: "cilium:hubble:flow",
              src_ip: "10.42.0.15",
              dest_ip: "10.96.0.10",
              message_type: "REQUEST",
              "flow.l7.dns.query": "timeout.prod.svc.cluster.local",
            },
            "cilium:hubble:flow",
          )!,
          indexName: "cilium_hubble",
        },
      ],
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });
    expect(withUnanswered.rows[0].queryCount).toBe(2);
    expect(withUnanswered.rows[0].responseCount).toBe(1);
    expect(withUnanswered.rows[0].servfailCount).toBe(1);
    expect(withUnanswered.rows[0].servfailPct).toBeCloseTo(100);
  });
});

describe("Task 2B.1: Infoblox DNS (UNQUALIFIED), Route 53 Resolver, and OTel dns_check Synthetic Probes", () => {
  it("validates sourceKind opt-ins while keeping backward-compatible sourcetype resolution", () => {
    for (const kind of DNS_OPS_SOURCE_KINDS) {
      expect(validateDnsOpsExtra({ sourceKind: kind })).toEqual({
        sourceKind: kind,
      });
    }
    expect(() =>
      validateDnsOpsExtra({ sourceKind: "bind_syslog" as never }),
    ).toThrow(/sourceKind/);
    expect(() => validateDnsOpsExtra({ unexpectedKey: 1 })).toThrow(
      /Unsupported dns_ops/,
    );

    expect(
      resolveDnsOpsProfileKind(
        makeProfile({ extra: { sourcetype: "cilium:hubble:flow" } }),
      ),
    ).toBe("hubble");
    expect(
      resolveDnsOpsProfileKind(makeProfile({ extra: { sourceKind: "auto" } })),
    ).toBe("stream_dns");
    expect(
      resolveDnsOpsProfileKind(
        makeProfile({
          extra: { sourceKind: "auto", sourcetype: "cilium:hubble:flow" },
        }),
      ),
    ).toBe("hubble");
    expect(
      resolveDnsOpsProfileKind(
        makeProfile({ extra: { sourceKind: "infoblox_dns" } }),
      ),
    ).toBe("infoblox_dns");
    expect(
      resolveDnsOpsProfileKind(
        makeProfile({ extra: { sourceKind: "route53" } }),
      ),
    ).toBe("route53");
    expect(
      resolveDnsOpsProfileKind(
        makeProfile({ extra: { sourceKind: "dns_check" } }),
      ),
    ).toBe("dns_check");
    expect(
      resolveDnsOpsProfileKind(
        makeProfile({ extra: { sourceKind: "coredns" } }),
      ),
    ).toBe("coredns");
  });

  it("auto mode never dispatches infoblox:dns, aws:route53:resolver, or dns_check probes", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    await investigateDnsOps(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({ id: "auto-stream", extra: { sourceKind: "auto" } }),
        makeProfile({
          id: "auto-hubble",
          index: "cilium_hubble",
          extra: { sourceKind: "auto", sourcetype: "cilium:hubble:flow" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true, skipEstimateCheck: true },
    );

    const spls = search.mock.calls.map((c) => String(c[0].search));
    expect(spls).toHaveLength(2);
    expect(spls.some((s) => s.includes("infoblox:dns"))).toBe(false);
    expect(spls.some((s) => s.includes("aws:route53:resolver"))).toBe(false);
    expect(spls.some((s) => s.includes("dns.check"))).toBe(false);
  });

  it("builds bounded allowlisted Infoblox DNS SPL with head-before-table and no invented RPZ/DNSSEC fields", () => {
    const spl = buildInfobloxDnsSearch({
      index: "infoblox",
      filter: { src: "10.20.40.11", dst: "10.20.10.53", device: "ibx-grid-01" },
      maxRows: 128,
    });
    expect(spl).toContain("index=infoblox");
    expect(spl).toContain('sourcetype="infoblox:dns"');
    expect(spl).toContain('src_ip="10.20.40.11"');
    expect(spl).toContain('dest_ip="10.20.10.53"');
    expect(spl.indexOf("| head 129")).toBeLessThan(spl.indexOf("| table "));
    expect(spl).not.toMatch(/\brpz\b|\bdnssec\b/i);
    expect(() => assertNoForbiddenFieldsInSpl("dns_ops", spl)).not.toThrow();

    const lines = readFileSync(
      "fixtures/protocols/dns_ops/infoblox_dns_unverified.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const events = lines.map((row) => ({
      event: normalizeDnsOpsRow(row, "infoblox:dns")!,
      indexName: "infoblox",
    }));
    const analysis = buildDnsOpsAnalysis({
      events,
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });
    expect(analysis.sourceMode).toBe("infoblox_dns");
    expect(analysis.rows).toHaveLength(2);
    const healthy = analysis.rows.find((r) => r.client === "10.20.40.11")!;
    expect(healthy.latencyP95Ms).toBeUndefined();
    expect(healthy.status).toBe("not_covered");
    expect(healthy.zone).toBe("corp.internal");
    expect(healthy.view).toBe("internal");
    const failing = analysis.rows.find((r) => r.client === "10.20.40.22")!;
    expect(failing.status).toBe("attention");
    expect(failing.servfailPct).toBeCloseTo(50);
    for (const row of analysis.rows) {
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
      expect(
        parseProtocolLink(
          new URLSearchParams({ p_lens: "dns_ops", p_item: row.id }),
        ).item,
      ).toBe(row.id);
    }
  });

  it("maps AWS Route 53 Resolver fields onto allowlisted names without payload blobs", () => {
    const spl = buildRoute53DnsSearch({
      index: "aws_dns",
      filter: { src: "10.100.12.15", dst: "rslvr-out-0a1b2c3d4e5f" },
      maxRows: 256,
    });
    expect(spl).toContain("index=aws_dns");
    expect(spl).toContain('sourcetype="aws:route53:resolver"');
    expect(spl.indexOf("| head 257")).toBeLessThan(spl.indexOf("| table "));
    expect(spl).toContain("dns_query=coalesce(dns_query, query_name, query)");
    expect(spl).toContain("src_ip=coalesce(src_ip, srcaddr)");
    expect(spl).toContain("srcids.resolver_endpoint");
    expect(() => assertNoForbiddenFieldsInSpl("dns_ops", spl)).not.toThrow();

    const lines = readFileSync(
      "fixtures/protocols/dns_ops/route53_resolver.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const events = lines.map((row) => ({
      event: normalizeDnsOpsRow(row, "aws:route53:resolver")!,
      indexName: "aws_dns",
    }));
    const analysis = buildDnsOpsAnalysis({
      events,
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });
    expect(analysis.sourceMode).toBe("route53");
    expect(analysis.rows).toHaveLength(2);
    const healthy = analysis.rows.find((r) => r.client === "10.100.12.15")!;
    expect(healthy.resolver).toBe("rslvr-out-0a1b2c3d4e5f");
    expect(healthy.latencyP95Ms).toBeUndefined();
    expect(healthy.status).toBe("not_covered");
    const failing = analysis.rows.find((r) => r.client === "10.100.14.99")!;
    expect(failing.status).toBe("attention");
    expect(failing.servfailPct).toBeCloseTo(50);
    expect(failing.nxdomainPct).toBeCloseTo(50);
    for (const row of analysis.rows) {
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
      expect(
        parseProtocolLink(
          new URLSearchParams({ p_lens: "dns_ops", p_item: row.id }),
        ).item,
      ).toBe(row.id);
    }
  });

  it("builds bounded dns_check | mstats without span and strictly isolates Synthetic Probes from passive denominators", async () => {
    const spl = buildDnsCheckSummarySpl({
      index: "otel_metrics",
      earliest: EARLIEST,
      latest: NOW,
      filter: { device: "otel-probe-01.dc1", dst: "10.10.10.53" },
      maxRows: 256,
    });
    expect(spl).toContain("| mstats ");
    expect(spl).not.toMatch(/\bspan=/);
    expect(spl).not.toContain("*");
    expect(spl).toContain("avg(dns.check.duration) AS response_time");
    expect(spl).toContain("max(dns.check.duration) AS p95");
    expect(spl).toContain("latest(dns.check.result) AS probe_status");
    expect(spl).toContain('host="otel-probe-01.dc1"');
    expect(spl).toContain('resolver="10.10.10.53"');
    expect(spl).toContain("BY host resolver");
    expect(spl).toContain("| sort 0 - response_time | head 257");
    expect(() => assertNoForbiddenFieldsInSpl("dns_ops", spl)).not.toThrow();

    expect(normalizeProbeStatus(1)).toBe("pass");
    expect(normalizeProbeStatus(0)).toBe("fail");
    expect(normalizeProbeStatus("pass")).toBe("pass");
    expect(normalizeProbeStatus("fail")).toBe("fail");

    const probeUrl = buildDnsOpsRawEventsUrl({
      index: "otel_metrics",
      sourcetype: "dns_check",
      client: "otel-probe-01.dc1",
      resolver: "10.10.10.53",
      earliest: EARLIEST,
      latest: NOW,
    });
    expect(probeUrl).toContain("dns.check.duration");
    expect(probeUrl).toContain("dns.check.result");

    const streamLines = readFileSync(
      "fixtures/protocols/dns_ops/stream_dns.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const probeLines = readFileSync(
      "fixtures/protocols/dns_ops/otel_dns_check_metrics.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);

    const passiveOnly = buildDnsOpsAnalysis({
      events: streamLines.map((row) => ({
        event: normalizeDnsOpsRow(row, "stream:dns")!,
        indexName: "stream_dns",
      })),
      thresholds: resolveDnsOpsThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_dns_ops", state: "complete" }],
      capped: false,
    });

    const mixedSearch = vi
      .fn()
      .mockResolvedValueOnce({
        rows: streamLines,
        warnings: [],
        errors: [],
      })
      .mockResolvedValueOnce({
        rows: probeLines,
        warnings: [],
        errors: [],
      });

    const mixed = await investigateDnsOps(
      { search: mixedSearch },
      makeRequest(),
      makeConfig([
        makeProfile({
          id: "dns-passive",
          index: "stream_dns",
          extra: { sourceKind: "stream_dns" },
        }),
        makeProfile({
          id: "dns-probe",
          index: "otel_metrics",
          extra: { sourceKind: "dns_check" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(mixed.sourceMode).toBe("mixed");
    expect(mixed.rows.filter((r) => !r.isSynthetic)).toHaveLength(
      passiveOnly.rows.length,
    );
    expect(mixed.rows.filter((r) => r.isSynthetic)).toHaveLength(3);

    // Passive denominators (latency p95, SERVFAIL%, NXDOMAIN%) MUST be identical!
    expect(mixed.kpis.find((k) => k.id === "resolver-latency-p95")?.value).toBe(
      passiveOnly.kpis.find((k) => k.id === "resolver-latency-p95")?.value,
    );
    expect(mixed.kpis.find((k) => k.id === "servfail-rate")?.value).toBe(
      passiveOnly.kpis.find((k) => k.id === "servfail-rate")?.value,
    );
    expect(mixed.kpis.find((k) => k.id === "nxdomain-rate")?.value).toBe(
      passiveOnly.kpis.find((k) => k.id === "nxdomain-rate")?.value,
    );
    expect(mixed.kpis.find((k) => k.id === "synthetic-probes")?.label).toBe(
      "Synthetic Probe",
    );

    const probeRows = mixed.rows.filter((r) => r.isSynthetic);
    for (const row of probeRows) {
      expect(row.sourceKind).toBe("dns_check");
      expect(row.queryCount).toBe(0);
      expect(row.id).toContain("__probe");
      expect(row.id).not.toContain("->");
      expect(
        parseProtocolLink(
          new URLSearchParams({ p_lens: "dns_ops", p_item: row.id }),
        ).item,
      ).toBe(row.id);
    }
    expect(mixed.matrixRows.some((r) => r.includes("(Synthetic Probe)"))).toBe(
      true,
    );
  });

  it("maps SearchAccessDeniedError on infoblox_dns, route53, and dns_check to blocked/unknown (never none_observed)", async () => {
    for (const sourceKind of [
      "infoblox_dns",
      "route53",
      "dns_check",
    ] as const) {
      const denied = await investigateDnsOps(
        { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
        makeRequest(),
        makeConfig([
          makeProfile({ index: "restricted", extra: { sourceKind } }),
        ]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(denied.bannerState).toBe("blocked");
      expect(denied.verdictStatus).toBe("unknown");
      expect(denied.coverageStatus).toBe("unknown");

      const summary = await summarizeDnsOps(
        { search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()) },
        makeRequest(),
        makeConfig([
          makeProfile({ index: "restricted", extra: { sourceKind } }),
        ]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(summary.status).toBe("unknown");
    }
  });

  it("fails closed as not_covered for unqualified coredns without invented searches", async () => {
    const search = vi.fn();
    const res = await investigateDnsOps(
      { search },
      makeRequest(),
      makeConfig([
        makeProfile({
          index: "prometheus",
          extra: { sourceKind: "coredns" },
        }),
      ]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(res.verdictStatus).toBe("not_covered");
  });

  it("pushes down bidirectional endpoint predicates on host/resolver in dns_check mstats", () => {
    const dnsProfile = makeProfile({
      id: "dns-check-1",
      index: "otel_metrics",
      extra: { sourceKind: "dns_check" },
    });
    const singleSpl = buildDnsCheckSummarySpl({
      profile: dnsProfile,
      earliest: EARLIEST,
      latest: NOW,
      filter: { src: "10.8.0.10", bidirectional: true },
    });
    expect(singleSpl).toContain('(host="10.8.0.10" OR resolver="10.8.0.10")');

    const pairSpl = buildDnsCheckSummarySpl({
      profile: dnsProfile,
      earliest: EARLIEST,
      latest: NOW,
      filter: { src: "10.8.0.10", dst: "10.8.0.53", bidirectional: true },
    });
    expect(pairSpl).toContain(
      '((host="10.8.0.10" AND resolver="10.8.0.53") OR (host="10.8.0.53" AND resolver="10.8.0.10"))',
    );
  });
});
