import { describe, expect, it, vi } from "vitest";
import {
  SearchAccessDeniedError,
  type RunResult,
  type SearchClient,
} from "../../data/searchClient";
import type { BaseProtocolProfile } from "./contract";
import {
  autoMetricsSpanSeconds,
  buildBoundedMstatsSummarySpl,
  buildBoundedMstatsTrendSpl,
  buildMetricFlowEndpointFilters,
  clampNonNegativeRate,
  resetMetricsIndexVisibilityCache,
  runBoundedMetricsSummary,
  runBoundedMetricsTrend,
} from "./metricsRunner";

const NOW = 1764246600;
const PROFILE: BaseProtocolProfile = {
  id: "sc4snmp-dc1",
  source: "protocol_interface_health",
  lens: "interface_health",
  scope: "dc1",
  index: "netmetrics",
  observer: "sc4snmp-01",
  validFrom: NOW - 86400 * 30,
  validUntil: NOW + 86400 * 30,
};

describe("metricsRunner bounded | mstats contract", () => {
  it("withholds both metrics summaries and trends when rotation settings conflict", async () => {
    const search = vi.fn();
    const options = {
      lens: "interface_health" as const,
      profile: { ...PROFILE, rotationPolicyConflict: true as const },
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate" as const,
          alias: "in_errors",
        },
      ],
      dimensions: ["host"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    };
    for (const result of [
      await runBoundedMetricsSummary({ search }, options),
      await runBoundedMetricsTrend(
        { search },
        { ...options, entityField: "host", entityValues: ["leaf-01"] },
      ),
    ]) {
      expect(result.outcome.state).toBe("unavailable");
      expect(result.outcome.detail).toMatch(/settings changed/);
      expect(result.rows).toEqual([]);
    }
    expect(search).not.toHaveBeenCalled();
  });

  it("withholds warning-only metric results", async () => {
    const result = await runBoundedMetricsSummary(
      {
        search: async () => ({
          rows: [{ host: "leaf-01" }],
          errors: [],
          warnings: ["incomplete"],
        }),
      },
      {
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host"],
        earliest: NOW - 60,
        latest: NOW,
        signal: new AbortController().signal,
      },
    );
    expect(result.outcome.state).toBe("unavailable");
    expect(result.rows).toEqual([]);
  });
  it("quotes hyphenated metric names, omits span in summary SPL, and ranks before head", () => {
    const spl = buildBoundedMstatsSummarySpl({
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifHCInOctets",
          agg: "rate",
          alias: "in_octets",
        },
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host", "interface_name"],
      filters: [{ field: "host", op: "=", values: ["leaf-01"] }],
      rankBy: "in_errors",
      earliest: NOW - 86400 * 7,
      latest: NOW,
      maxRows: 100,
    });
    expect(spl).toContain('rate("sc4snmp.IF-MIB.ifHCInOctets") AS in_octets');
    expect(spl).toContain('rate("sc4snmp.IF-MIB.ifInErrors") AS in_errors');
    expect(spl).toContain('WHERE index=netmetrics AND host="leaf-01"');
    expect(spl).not.toContain("span=");
    expect(spl).toContain('fillnull_value="-"');
    expect(spl).toContain("| sort 0 - in_errors | head 101");
  });

  it("ranks ascending when asked so the lowest values survive the cap", () => {
    const spl = buildBoundedMstatsSummarySpl({
      lens: "evpn_overlay",
      profile: { ...PROFILE, lens: "evpn_overlay" },
      metrics: [{ metric: "nve.peer.status", agg: "latest", alias: "status" }],
      dimensions: ["host"],
      rankBy: "status",
      rankOrder: "asc",
      earliest: NOW - 3600,
      latest: NOW,
      maxRows: 10,
    });
    expect(spl).toContain("| sort 0 + status | head 11");
  });

  it("merges picked extra metric series only for the matching metricGroup and never cross-contaminates sources", () => {
    const spl = buildBoundedMstatsSummarySpl({
      lens: "ai_fabric",
      profile: {
        ...PROFILE,
        source: "protocol_ai_fabric",
        lens: "ai_fabric",
        index: "netmetrics",
      },
      metrics: [
        {
          metric: "rdma_out_of_sequence_total",
          agg: "max",
          alias: "out_of_sequence",
        },
      ],
      dimensions: ["host"],
      metricGroup: "gpu_nic_rdma",
      pickedMetricIds: ["packet_seq_err", "symbol_errors", "out_of_sequence"],
      earliest: NOW - 3600,
      latest: NOW,
    });
    expect(spl).toContain("AS out_of_sequence");
    expect(spl).toContain("AS packet_seq_err");
    expect(spl).toContain("rdma_packet_seq_err_total");
    expect(spl).not.toContain("SymbolErrorCounterExtended");
    expect(spl).not.toContain("AS symbol_errors");
    expect(spl).not.toContain("*");
  });

  it("rejects alias-vs-dimension collisions and duplicate aliases, and degrades summary builder errors cleanly", async () => {
    expect(() =>
      buildBoundedMstatsSummarySpl({
        lens: "l2_control",
        profile: {
          ...PROFILE,
          source: "protocol_l2_control",
          lens: "l2_control",
        },
        metrics: [
          {
            metric: "sc4snmp.BRIDGE-MIB.dot1dBasePortIfIndex",
            agg: "latest",
            alias: "dot1dBasePortIfIndex",
          },
        ],
        dimensions: ["host", "dot1dBasePortIfIndex"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/collides with BY dimension/i);

    expect(() =>
      buildBoundedMstatsSummarySpl({
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
          {
            metric: "sc4snmp.IF-MIB.ifOutErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/Duplicate metric alias/i);

    const unusedClient: SearchClient = {
      search: vi.fn(),
    };
    const res = await runBoundedMetricsSummary(unusedClient, {
      lens: "l2_control",
      profile: {
        ...PROFILE,
        source: "protocol_l2_control",
        lens: "l2_control",
      },
      metrics: [
        {
          metric: "sc4snmp.BRIDGE-MIB.dot1dBasePortIfIndex",
          agg: "latest",
          alias: "dot1dBasePortIfIndex",
        },
      ],
      dimensions: ["host", "dot1dBasePortIfIndex"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    });
    expect(res.outcome.state).toBe("unavailable");
    expect(res.outcome.detail).toMatch(/collides with BY dimension/i);
    expect(unusedClient.search).not.toHaveBeenCalled();
  });

  it("rejects wildcard metrics and unallowlisted aliases or dimensions before dispatch", () => {
    expect(() =>
      buildBoundedMstatsSummarySpl({
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "openconfig.qos.interfaces.*.queues.dropped",
            agg: "rate",
            alias: "in_discards",
          },
        ],
        dimensions: ["host"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/Invalid metric name/);

    expect(() =>
      buildBoundedMstatsSummarySpl({
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "not_in_allowlist",
          },
        ],
        dimensions: ["host"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/not allowlisted/);

    expect(() =>
      buildBoundedMstatsSummarySpl({
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host", "community"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/not allowlisted/);
  });

  it("enforces top-8 entity limit and auto-scales span for trend queries", () => {
    const span7d = autoMetricsSpanSeconds(NOW - 86400 * 7, NOW, 32);
    expect(Math.ceil((86400 * 7) / span7d)).toBeLessThanOrEqual(32);

    const trendSpl = buildBoundedMstatsTrendSpl({
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifHCInOctets",
          agg: "rate",
          alias: "in_octets",
        },
      ],
      dimensions: ["host"],
      entityField: "host",
      entityValues: ["leaf-01", "leaf-02"],
      earliest: NOW - 86400 * 7,
      latest: NOW,
    });
    expect(trendSpl).toContain(`span=${span7d}s`);
    expect(trendSpl).toContain('host IN ("leaf-01", "leaf-02")');

    expect(() =>
      buildBoundedMstatsTrendSpl({
        lens: "interface_health",
        profile: PROFILE,
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifHCInOctets",
            agg: "rate",
            alias: "in_octets",
          },
        ],
        dimensions: ["host"],
        entityField: "host",
        entityValues: ["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9"],
        earliest: NOW - 3600,
        latest: NOW,
      }),
    ).toThrow(/1\.\.8 entityValues/);
  });

  it("clamps negative counter-reset rates to undefined instead of synthetic zero", () => {
    expect(clampNonNegativeRate(-42.5)).toBeUndefined();
    expect(clampNonNegativeRate(NaN)).toBeUndefined();
    expect(clampNonNegativeRate(0)).toBe(0);
    expect(clampNonNegativeRate("125.4")).toBe(125.4);
  });

  it("maps blocked and capped outcomes truthfully via runBoundedMetricsSummary/Trend", async () => {
    const deniedClient: SearchClient = {
      search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()),
    };
    const blocked = await runBoundedMetricsSummary(deniedClient, {
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    });
    expect(blocked.outcome.state).toBe("blocked");
    expect(blocked.rows).toEqual([]);

    const cappedClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          { _time: NOW - 120, host: "leaf-01", in_errors: 2, _raw: "secret" },
          { _time: NOW - 60, host: "leaf-01", in_errors: 3 },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const trend = await runBoundedMetricsTrend(cappedClient, {
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host"],
      entityField: "host",
      entityValues: ["leaf-01"],
      earliest: NOW - 3600,
      latest: NOW,
      maxRows: 1,
      signal: new AbortController().signal,
    });
    expect(trend.capped).toBe(true);
    expect(trend.outcome.state).toBe("partial");
    expect(trend.rows).toHaveLength(1);
    expect(trend.rows[0]).not.toHaveProperty("_raw");

    // Verify negative rate counter-reset is stripped in dispatchMetricsSpl
    const resetClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [{ _time: NOW - 60, host: "leaf-01", in_errors: -5.2 }],
        warnings: [],
        errors: [],
      }),
    };
    const resetRes = await runBoundedMetricsSummary(resetClient, {
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    });
    expect(resetRes.rows[0]).not.toHaveProperty("in_errors");
  });

  it("strips fillnull '-' dimension sentinels and turns invalid trend literals into unavailable outcomes", async () => {
    const sentinelClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: NOW - 60,
            host: "leaf-01",
            ifName: "-",
            ifIndex: "1001",
            in_errors: 2,
          },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const res = await runBoundedMetricsSummary(sentinelClient, {
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host", "ifName", "ifIndex"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    });
    expect(res.rows[0].host).toBe("leaf-01");
    expect(res.rows[0]).not.toHaveProperty("ifName");
    expect(res.rows[0].ifIndex).toBe("1001");

    const badTrend = await runBoundedMetricsTrend(sentinelClient, {
      lens: "interface_health",
      profile: PROFILE,
      metrics: [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate",
          alias: "in_errors",
        },
      ],
      dimensions: ["host", "ifName"],
      entityField: "ifName",
      entityValues: ["-"],
      earliest: NOW - 3600,
      latest: NOW,
      signal: new AbortController().signal,
    });
    expect(badTrend.rows).toEqual([]);
    expect(badTrend.outcome.state).toBe("unavailable");
  });

  it("compiles literal-quoted OR/AND endpoint conditions for bidirectional | mstats WHERE clauses", () => {
    const pairSpl = buildBoundedMstatsSummarySpl({
      lens: "tcp_tls",
      profile: {
        ...PROFILE,
        source: "protocol_tcp_tls",
        lens: "tcp_tls",
      },
      metrics: [
        { metric: "tcpcheck.duration", agg: "avg", alias: "client_rtt" },
      ],
      dimensions: ["host", "dest_ip", "dest_port"],
      filters: buildMetricFlowEndpointFilters({
        filter: {
          src: "10.1.0.1",
          dst: "10.1.0.2",
          port: "443",
          bidirectional: true,
        },
        srcField: "host",
        dstField: "dest_ip",
        portField: "dest_port",
      }),
      earliest: NOW - 3600,
      latest: NOW,
    });
    expect(pairSpl).toContain(
      'WHERE index=netmetrics AND ((host="10.1.0.1" AND dest_ip="10.1.0.2") OR (host="10.1.0.2" AND dest_ip="10.1.0.1")) AND dest_port="443"',
    );

    const singleSpl = buildBoundedMstatsSummarySpl({
      lens: "qos_icmp",
      profile: {
        ...PROFILE,
        source: "protocol_qos_icmp",
        lens: "qos_icmp",
      },
      metrics: [
        { metric: "icmp.check.rtt", agg: "avg", alias: "probe_rtt_ms" },
      ],
      dimensions: ["host", "dest_ip"],
      filters: buildMetricFlowEndpointFilters({
        filter: { src: "10.1.0.5", bidirectional: true },
        srcField: "host",
        dstField: "dest_ip",
      }),
      earliest: NOW - 3600,
      latest: NOW,
    });
    expect(singleSpl).toContain(
      'WHERE index=netmetrics AND (host="10.1.0.5" OR dest_ip="10.1.0.5")',
    );
  });

  it("marks empty mstats results as unavailable (never blocked) when the metrics index visibility probe returns 0 rows", async () => {
    resetMetricsIndexVisibilityCache();
    try {
      const queries: string[] = [];
      const invisibleClient: SearchClient = {
        verifiesIndexVisibility: true,
        search: vi.fn((req) => {
          queries.push(req.search);
          req.onLifecycle?.({ state: "creating" });
          return Promise.resolve({ rows: [], warnings: [], errors: [] });
        }),
      };
      const unavailable = await runBoundedMetricsSummary(invisibleClient, {
        lens: "interface_health",
        profile: { ...PROFILE, index: "hidden_metrics" },
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host", "ifName"],
        earliest: NOW - 3600,
        latest: NOW,
        signal: new AbortController().signal,
      });
      expect(unavailable.outcome.state).toBe("unavailable");
      expect(unavailable.outcome.state).not.toBe("blocked");
      expect(unavailable.outcome.detail).toContain("hidden_metrics");
      expect(
        queries.some((q) =>
          q.includes("/services/data/indexes datatype=metric"),
        ),
      ).toBe(true);

      resetMetricsIndexVisibilityCache();
      const visibleClient: SearchClient = {
        verifiesIndexVisibility: true,
        search: vi.fn((req) => {
          req.onLifecycle?.({ state: "creating" });
          if (req.search.includes("/services/data/indexes")) {
            return Promise.resolve({
              rows: [{ title: "visible_empty_metrics" }],
              warnings: [],
              errors: [],
            });
          }
          return Promise.resolve({ rows: [], warnings: [], errors: [] });
        }),
      };
      const complete = await runBoundedMetricsSummary(visibleClient, {
        lens: "interface_health",
        profile: { ...PROFILE, index: "visible_empty_metrics" },
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host", "ifName"],
        earliest: NOW - 3600,
        latest: NOW,
        signal: new AbortController().signal,
      });
      expect(complete.outcome.state).toBe("complete");

      resetMetricsIndexVisibilityCache();
      const noRestCapClient: SearchClient = {
        verifiesIndexVisibility: true,
        search: vi.fn((req) => {
          req.onLifecycle?.({ state: "creating" });
          if (req.search.includes("/services/data/indexes")) {
            req.onLifecycle?.({ state: "released" });
            return Promise.reject(new SearchAccessDeniedError());
          }
          return Promise.resolve({ rows: [], warnings: [], errors: [] });
        }),
      };
      const unconfirmed = await runBoundedMetricsSummary(noRestCapClient, {
        lens: "interface_health",
        profile: { ...PROFILE, index: "rest_restricted_metrics" },
        metrics: [
          {
            metric: "sc4snmp.IF-MIB.ifInErrors",
            agg: "rate",
            alias: "in_errors",
          },
        ],
        dimensions: ["host", "ifName"],
        earliest: NOW - 3600,
        latest: NOW,
        signal: new AbortController().signal,
      });
      expect(unconfirmed.outcome.state).toBe("unavailable");
    } finally {
      resetMetricsIndexVisibilityCache();
    }
  });

  it("does not fail open for a live caller when an earlier metrics visibility-probe caller aborts", async () => {
    resetMetricsIndexVisibilityCache();
    let resolveProbe: ((res: RunResult) => void) | undefined;
    let markProbeStarted: (() => void) | undefined;
    const probeStarted = new Promise<void>((resolve) => {
      markProbeStarted = resolve;
    });
    let probeSignal: AbortSignal | undefined;
    const client: SearchClient = {
      verifiesIndexVisibility: true,
      search: vi.fn((req) => {
        req.onLifecycle?.({ state: "creating" });
        if (req.search.includes("/services/data/indexes")) {
          probeSignal = req.signal;
          return new Promise<RunResult>((resolve, reject) => {
            resolveProbe = resolve;
            markProbeStarted?.();
            req.signal.addEventListener("abort", () =>
              reject(new Error("probe aborted")),
            );
          });
        }
        return Promise.resolve({ rows: [], warnings: [], errors: [] });
      }),
    };

    try {
      const firstController = new AbortController();
      const secondController = new AbortController();
      const sharedProfile = { ...PROFILE, index: "hidden_shared_metrics_idx" };
      const metrics = [
        {
          metric: "sc4snmp.IF-MIB.ifInErrors",
          agg: "rate" as const,
          alias: "in_errors",
        },
      ];

      const firstRun = runBoundedMetricsSummary(client, {
        lens: "interface_health",
        profile: sharedProfile,
        metrics,
        dimensions: ["host", "ifName"],
        earliest: NOW - 3600,
        latest: NOW,
        signal: firstController.signal,
      });

      await probeStarted;
      expect(resolveProbe).toBeDefined();

      const secondRun = runBoundedMetricsSummary(client, {
        lens: "tcp_tls",
        profile: {
          ...sharedProfile,
          lens: "tcp_tls",
          source: "protocol_tcp_tls",
        },
        metrics: [
          { metric: "tcpcheck.duration", agg: "avg", alias: "client_rtt" },
        ],
        dimensions: ["host", "dest_ip", "dest_port"],
        earliest: NOW - 3600,
        latest: NOW,
        signal: secondController.signal,
      });
      await new Promise((r) => setTimeout(r, 10));

      firstController.abort();
      await expect(firstRun).rejects.toThrow();
      expect(probeSignal?.aborted).toBe(false);

      resolveProbe!({ rows: [], warnings: [], errors: [] });
      const secondRes = await secondRun;
      expect(secondRes.outcome.state).toBe("unavailable");
    } finally {
      resetMetricsIndexVisibilityCache();
    }
  });
});
