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
import { METRIC_NAME_RE } from "../../shared/metricsRunner";
import {
  AI_FABRIC_GNMI_DIMENSIONS,
  AI_FABRIC_GNMI_SCHEMA_QUALIFIED,
  AI_FABRIC_PROJECTED_FIELDS,
  AI_FABRIC_RDMA_DIMENSIONS,
  AI_FABRIC_RDMA_SCHEMA_QUALIFIED,
  AI_FABRIC_UFM_DIMENSIONS,
  AI_FABRIC_UFM_SCHEMA_QUALIFIED,
  AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED,
  GPU_NIC_RDMA_METRICS,
  NVIDIA_UFM_METRICS,
  OPENCONFIG_AI_METRICS,
  YANG_GRPC_AI_METRICS,
  assertAiFabricMetricsPreDispatch,
  buildAiFabricAnalysis,
  buildAiFabricHyperfabricSearch,
  buildAiFabricMetricsSummarySpl,
  buildAiFabricRawEventsUrl,
  buildAiFabricSyslogSearch,
  investigateAiFabric,
  makeAiFabricRowId,
  normalizeAiFabricRow,
  resolveAiFabricSourcesForProfile,
  resolveAiFabricThresholds,
  summarizeAiFabric,
  validateAiFabricExtra,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "ai-dc1",
    source: "protocol_ai_fabric",
    lens: "ai_fabric",
    scope: "prod:dc1",
    index: "cisco_dc",
    observer: "hf-collector-01",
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
    lens: "ai_fabric",
    scope: "prod:dc1",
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

afterEach(() => {
  vi.restoreAllMocks();
});

describe("validateAiFabricExtra", () => {
  it("accepts valid config and rejects unknown keys or invalid values", () => {
    expect(validateAiFabricExtra(undefined)).toBeUndefined();
    expect(
      validateAiFabricExtra({
        sourceKind: "gpu_nic_rdma",
        sourcetype: "otel:metrics",
        rdmaRetransmitWarnCount: 4,
        pfcWatchdogWarnCount: 2,
        fecUncorrectedWarnCount: 8,
        railSkewWarnPct: 25,
      }),
    ).toEqual({
      sourceKind: "gpu_nic_rdma",
      sourcetype: "otel:metrics",
      rdmaRetransmitWarnCount: 4,
      pfcWatchdogWarnCount: 2,
      fecUncorrectedWarnCount: 8,
      railSkewWarnPct: 25,
    });

    expect(() => validateAiFabricExtra({ unknownFlag: true })).toThrow(
      /Unsupported ai_fabric profile extra configuration key/,
    );
    expect(() =>
      validateAiFabricExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/ai_fabric extra\.sourceKind/);
    expect(() =>
      validateAiFabricExtra({ sourcetype: "bad sourcetype!" }),
    ).toThrow(/ai_fabric extra\.sourcetype/);
    expect(() => validateAiFabricExtra({ rdmaRetransmitWarnCount: 0 })).toThrow(
      /ai_fabric extra\.rdmaRetransmitWarnCount/,
    );
    expect(() => validateAiFabricExtra({ pfcWatchdogWarnCount: 1.5 })).toThrow(
      /ai_fabric extra\.pfcWatchdogWarnCount/,
    );
    expect(() => validateAiFabricExtra({ railSkewWarnPct: 0 })).toThrow(
      /ai_fabric extra\.railSkewWarnPct/,
    );
    expect(() => validateAiFabricExtra({ sourcetype: "custom:ai" })).toThrow(
      /requires an explicit non-"auto" sourceKind/,
    );
    expect(() =>
      validateAiFabricExtra({
        sourceKind: "auto",
        sourcetype: "custom:ai",
      }),
    ).toThrow(/requires an explicit non-"auto" sourceKind/);
  });
});

describe("strict isolation and SPL allowlist safety", () => {
  it("keeps Hyperfabric, syslog, and metrics searches strictly isolated with no cross-joins", () => {
    const builders = [
      {
        name: "hyperfabric",
        spl: buildAiFabricHyperfabricSearch({
          index: "cisco_hf",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dc:hyperfabric:performance"`,
        mustExclude: [
          "cisco:ios",
          "rdma_out_of_sequence_total",
          "PortXmitWaitExtended",
          "openconfig.qos",
        ],
      },
      {
        name: "syslog",
        spl: buildAiFabricSyslogSearch({ index: "cisco_dc", maxRows: 256 }),
        mustContain: `sourcetype="cisco:ios"`,
        mustExclude: [
          "cisco:dc:hyperfabric",
          "rdma_out_of_sequence_total",
          "PortXmitWaitExtended",
        ],
      },
    ];

    for (const b of builders) {
      expect(b.spl).toContain(b.mustContain);
      expect(b.spl).toContain("| head 257");
      expect(b.spl).toMatch(/\|\s*head\s+257\b/);
      expect(b.spl.indexOf("| head 257")).toBeLessThan(
        b.spl.indexOf("| table"),
      );
      expect(b.spl).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
      for (const excluded of b.mustExclude) {
        expect(b.spl).not.toContain(excluded);
      }
      assertNoForbiddenFieldsInSpl("ai_fabric", b.spl);
    }

    const allow = LENS_FIELD_ALLOWLISTS.ai_fabric;
    for (const f of AI_FABRIC_PROJECTED_FIELDS) {
      expect(allow.includes(f)).toBe(true);
    }
    const projected = projectRowToLensAllowlist("ai_fabric", {
      _time: EARLIEST,
      fabric: "hf-ai-pod1",
      device: "hf-leaf-01",
      pfc_watchdog: 3,
      _raw: "secret",
      cookie: "bad",
      login: "admin",
    });
    expect(projected).toEqual({
      _time: EARLIEST,
      fabric: "hf-ai-pod1",
      device: "hf-leaf-01",
      pfc_watchdog: 3,
    });
  });

  it("validates metric names against METRIC_NAME_RE and quotes hyphenated OpenConfig names", () => {
    expect(AI_FABRIC_RDMA_SCHEMA_QUALIFIED).toBe(false);
    expect(AI_FABRIC_UFM_SCHEMA_QUALIFIED).toBe(false);
    expect(AI_FABRIC_GNMI_SCHEMA_QUALIFIED).toBe(false);
    expect(AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED).toBe(false);

    const allSpecs = [
      ...GPU_NIC_RDMA_METRICS,
      ...NVIDIA_UFM_METRICS,
      ...OPENCONFIG_AI_METRICS,
      ...YANG_GRPC_AI_METRICS,
    ];
    for (const spec of allSpecs) {
      expect(METRIC_NAME_RE.test(spec.metric)).toBe(true);
      expect(spec.metric).not.toContain("*");
    }
    assertAiFabricMetricsPreDispatch(
      GPU_NIC_RDMA_METRICS,
      AI_FABRIC_RDMA_DIMENSIONS,
    );
    assertAiFabricMetricsPreDispatch(
      NVIDIA_UFM_METRICS,
      AI_FABRIC_UFM_DIMENSIONS,
    );
    assertAiFabricMetricsPreDispatch(
      OPENCONFIG_AI_METRICS,
      AI_FABRIC_GNMI_DIMENSIONS,
    );

    const gnmiSpl = buildAiFabricMetricsSummarySpl({
      index: "netmetrics",
      sourceKind: "sonic_gnmi",
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(gnmiSpl).toContain("| mstats ");
    expect(gnmiSpl).toContain('"openconfig.qos.interfaces.queue.dropped-pkts"');
    expect(gnmiSpl).not.toContain("span=");
    expect(gnmiSpl).not.toContain("*");
    expect(gnmiSpl).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
    assertNoForbiddenFieldsInSpl("ai_fabric", gnmiSpl);
  });

  it("quotes raw-events deep links with literal() and rejects injection characters", () => {
    const url = buildAiFabricRawEventsUrl({
      index: "cisco_dc",
      sourceKind: "cisco_ai_fabric",
      device: "hf-leaf-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q).toContain(`sourcetype="cisco:dc:hyperfabric:performance"`);
    expect(q).toContain(`host="hf-leaf-01"`);
    expect(q).toContain("| head 257");
    expect(q).not.toContain("rdma_out_of_sequence_total");

    expect(() =>
      buildAiFabricRawEventsUrl({
        index: "cisco_dc",
        sourceKind: "cisco_ai_fabric",
        device: 'leaf" OR "x"="x',
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toThrow(/Invalid literal/);
  });

  it("dispatches isolated Cisco searches in auto and fails closed for unqualified OTel kinds", async () => {
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const config: ProtocolConfiguration = {
      profiles: [makeProfile()],
      fingerprint: "fp-ai-auto",
    };

    const autoResult = await investigateAiFabric(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(seenSpls).toHaveLength(2);
    expect(seenSpls.some((s) => s.includes("cisco:dc:hyperfabric"))).toBe(true);
    expect(seenSpls.some((s) => s.includes("cisco:ios"))).toBe(true);
    expect(seenSpls.some((s) => s.includes("| mstats"))).toBe(false);
    for (const s of seenSpls) {
      expect(s).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
    }
    expect(autoResult.verdictStatus).toBe("none_observed");

    seenSpls.length = 0;
    const optIn = await investigateAiFabric(
      client,
      makeRequest(),
      {
        profiles: [
          makeProfile({
            extra: { sourceKind: "gpu_nic_rdma" },
          }),
        ],
        fingerprint: "fp-ai-rdma",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(seenSpls).toHaveLength(0);
    expect(optIn.verdictStatus).toBe("not_covered");
    expect(optIn.coverageLabel).toBe("Not covered");
    expect(optIn.bannerState).toBeUndefined();
    expect(optIn.kpis).toHaveLength(4);
    expect(optIn.kpis.every((k) => k.status === "not_covered")).toBe(true);
    expect(optIn.outcomes[0]?.detail).toMatch(
      /unqualified until live readback/,
    );
  });

  it("dispatches only the matching Cisco builder when extra.sourcetype is set", async () => {
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        return { rows: [], warnings: [], errors: [] };
      }),
    };

    await investigateAiFabric(
      client,
      makeRequest(),
      {
        profiles: [
          makeProfile({
            extra: {
              sourceKind: "cisco_ai_fabric",
              sourcetype: "cisco:ios",
            },
          }),
        ],
        fingerprint: "fp-ai-syslog-only",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(seenSpls).toHaveLength(1);
    expect(seenSpls[0]).toContain(`sourcetype="cisco:ios"`);
    expect(seenSpls[0]).not.toContain("hyperfabric");
    expect(seenSpls[0]).not.toMatch(
      /\|\s*(?:join|append|union|multisearch)\b/i,
    );

    seenSpls.length = 0;
    await investigateAiFabric(
      client,
      makeRequest(),
      {
        profiles: [
          makeProfile({
            extra: {
              sourceKind: "cisco_ai_fabric",
              sourcetype: "cisco:dc:hyperfabric:performance",
            },
          }),
        ],
        fingerprint: "fp-ai-hf-only",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(seenSpls).toHaveLength(1);
    expect(seenSpls[0]).toContain("cisco:dc:hyperfabric:performance");
    expect(seenSpls[0]).not.toContain("cisco:ios");
  });

  it("maps device/iface metrics filters to host OR device and port vs interface", () => {
    const rdmaSpl = buildAiFabricMetricsSummarySpl({
      index: "netmetrics",
      sourceKind: "gpu_nic_rdma",
      earliest: EARLIEST,
      latest: LATEST,
      filter: { device: "gpu-01", iface: "mlx5_0" },
    });
    expect(rdmaSpl).toContain("| mstats ");
    expect(rdmaSpl).toContain('host="gpu-01"');
    expect(rdmaSpl).toContain('device="gpu-01"');
    expect(rdmaSpl).toContain('port="mlx5_0"');
    expect(rdmaSpl).not.toContain('interface="mlx5_0"');
    assertNoForbiddenFieldsInSpl("ai_fabric", rdmaSpl);

    const gnmiSpl = buildAiFabricMetricsSummarySpl({
      index: "netmetrics",
      sourceKind: "sonic_gnmi",
      earliest: EARLIEST,
      latest: LATEST,
      filter: { device: "sonic-leaf-01", iface: "Ethernet0" },
    });
    expect(gnmiSpl).toContain('host="sonic-leaf-01"');
    expect(gnmiSpl).toContain('device="sonic-leaf-01"');
    expect(gnmiSpl).toContain('interface="Ethernet0"');
    expect(gnmiSpl).toContain('port="Ethernet0"');
    assertNoForbiddenFieldsInSpl("ai_fabric", gnmiSpl);
  });

  it("builds mstats raw-events URLs for GPU NIC / UFM / gNMI kinds", () => {
    const url = buildAiFabricRawEventsUrl({
      index: "netmetrics",
      sourceKind: "gpu_nic_rdma",
      device: "gpu-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q.startsWith("| mstats ")).toBe(true);
    expect(q).toContain("rdma_out_of_sequence_total");
    expect(q).toContain('host="gpu-01"');
    expect(q).toContain("| head 256");
    expect(q).not.toContain("search index=");
    expect(q).not.toContain("cisco:dc:hyperfabric");
    assertNoForbiddenFieldsInSpl("ai_fabric", q);
  });
});

describe("normalization, analysis, and honest coverage", () => {
  it("flags PFC watchdog and FEC from Cisco fixtures and keeps ITEM_ID format", () => {
    const thresholds = resolveAiFabricThresholds(makeProfile());
    expect(resolveAiFabricSourcesForProfile(thresholds)).toEqual([
      "cisco_ai_fabric",
    ]);
    const events = [
      ...loadRawNdjson("fixtures/protocols/ai_fabric/hyperfabric_pfcwd.ndjson"),
      ...loadRawNdjson("fixtures/protocols/ai_fabric/nxos_pfcwd_syslog.ndjson"),
    ]
      .map((row) => normalizeAiFabricRow(row, "cisco_ai_fabric", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));

    const result = buildAiFabricAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "complete",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: true,
        fec: true,
        rail: false,
      },
    });

    expect(result.verdictStatus).toBe("attention");
    expect(result.kpis).toHaveLength(4);
    expect(result.kpis.find((k) => k.id === "rdma")?.status).toBe(
      "not_covered",
    );
    expect(result.kpis.find((k) => k.id === "rdma")?.value).toBe("—");
    expect(result.kpis.find((k) => k.id === "pfcwd")?.unit).toBe("events");
    expect(result.kpis.find((k) => k.id === "pfcwd")?.status).toBe("attention");
    expect(result.kpis.find((k) => k.id === "pfcwd")?.sparkline).toHaveLength(
      12,
    );
    expect(result.kpis.find((k) => k.id === "fec")?.unit).toBe("codewords");
    expect(result.kpis.find((k) => k.id === "fec")?.sparkline).toHaveLength(12);
    expect(result.kpis.find((k) => k.id === "skew")?.unit).toBe("%");
    expect(result.kpis.find((k) => k.id === "skew")?.status).toBe(
      "not_covered",
    );

    const hfFlagged = result.rows.find((r) => r.device === "hf-leaf-01");
    expect(hfFlagged?.status).toBe("attention");
    expect(hfFlagged?.pfcWatchdog).toBe(6);
    expect(hfFlagged?.fecUncorrected).toBe(30);
    expect(hfFlagged?.signalLabel).toBe("PFC watchdog + Uncorrected FEC");
    expect(hfFlagged?.signalUnit).toBe("events");
    expect(
      result.matrixCells.find((c) => c.itemId === hfFlagged?.id)?.detail,
    ).toMatch(/PFC watchdog/);
    expect(
      result.matrixCells.find((c) => c.itemId === hfFlagged?.id)?.detail,
    ).toMatch(/Uncorrected FEC/);

    const inventory = result.rows.find((r) => r.device === "hf-leaf-02");
    expect(inventory?.pfcWatchdog).toBeUndefined();
    expect(inventory?.status).toBe("ok");

    for (const row of result.rows) {
      expect(ITEM_ID_RE.test(row.id)).toBe(true);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
  });

  it("normalizes unqualified RDMA/UFM/gNMI fixtures without inventing covered KPIs", () => {
    const thresholds = resolveAiFabricThresholds(
      makeProfile({ extra: { sourceKind: "gpu_nic_rdma" } }),
    );
    const rdma = normalizeAiFabricRow(
      loadRawNdjson(
        "fixtures/protocols/ai_fabric/gpu_nic_rdma_unverified.ndjson",
      )[0]!,
      "gpu_nic_rdma",
      thresholds,
    );
    expect(rdma?.unqualified).toBe(true);
    expect(rdma?.rdmaRetransmits).toBe(7);
    expect(rdma?.sourceLabel).toContain("Unqualified");

    const ufm = normalizeAiFabricRow(
      loadRawNdjson(
        "fixtures/protocols/ai_fabric/nvidia_ufm_unverified.ndjson",
      )[0]!,
      "nvidia_ufm",
      resolveAiFabricThresholds(
        makeProfile({ extra: { sourceKind: "nvidia_ufm" } }),
      ),
    );
    expect(ufm?.unqualified).toBe(true);
    expect(ufm?.xmitWait).toBe(1800);

    const gnmi = normalizeAiFabricRow(
      loadRawNdjson(
        "fixtures/protocols/ai_fabric/sonic_gnmi_unverified.ndjson",
      )[0]!,
      "sonic_gnmi",
      resolveAiFabricThresholds(
        makeProfile({ extra: { sourceKind: "sonic_gnmi" } }),
      ),
    );
    expect(gnmi?.unqualified).toBe(true);
    expect(gnmi?.fecUncorrected).toBe(3);
    expect(gnmi?.queueDrops).toBe(9);
  });

  it("returns unknown, never none_observed, when the search is blocked or capped at zero", () => {
    const thresholds = resolveAiFabricThresholds(makeProfile());
    const blocked = buildAiFabricAnalysis({
      events: [],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "blocked",
          detail: "Access denied",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: true,
        fec: true,
        rail: false,
      },
    });
    expect(blocked.verdictStatus).toBe("unknown");
    expect(blocked.coverageStatus).toBe("unknown");
    expect(blocked.bannerState).toBe("blocked");

    const capped = buildAiFabricAnalysis({
      events: [],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: true,
        fec: true,
        rail: false,
      },
    });
    expect(capped.verdictStatus).toBe("unknown");
    expect(capped.coverageLabel).toBe("Capped");
    expect(capped.bannerState).toBe("partial");
  });

  it("keeps observed rows visible with a partial banner when another source is blocked", () => {
    const thresholds = resolveAiFabricThresholds(makeProfile());
    const events = loadRawNdjson(
      "fixtures/protocols/ai_fabric/hyperfabric_pfcwd.ndjson",
    )
      .map((row) => normalizeAiFabricRow(row, "cisco_ai_fabric", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));
    const mixed = buildAiFabricAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "complete",
        },
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1-syslog",
          state: "blocked",
          detail: "Access denied",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: true,
        fec: true,
        rail: false,
      },
    });
    expect(mixed.rows.length).toBeGreaterThan(0);
    expect(mixed.bannerState).toBe("partial");
    expect(mixed.kpis.find((k) => k.id === "pfcwd")?.status).toBe("attention");
  });

  it("attributes rail skew only to the (sourceKind, device) pair that exceeded the threshold", () => {
    const thresholds = resolveAiFabricThresholds(
      makeProfile({ extra: { sourceKind: "sonic_gnmi", railSkewWarnPct: 20 } }),
    );
    const skewed = loadRawNdjson(
      "fixtures/protocols/ai_fabric/sonic_gnmi_unverified.ndjson",
    )
      .map((row) => normalizeAiFabricRow(row, "sonic_gnmi", thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "netmetrics" }));
    const balanced = [
      {
        event: normalizeAiFabricRow(
          {
            _time: EARLIEST + 30,
            device: "sonic-leaf-02.lab.example",
            rail: "Ethernet0",
            interface: "Ethernet0",
            transmit_pkts: 50000,
            fec_uncorrected: 0,
          },
          "sonic_gnmi",
          thresholds,
        )!,
        indexName: "netmetrics",
      },
      {
        event: normalizeAiFabricRow(
          {
            _time: EARLIEST + 30,
            device: "sonic-leaf-02.lab.example",
            rail: "Ethernet4",
            interface: "Ethernet4",
            transmit_pkts: 50000,
            fec_uncorrected: 0,
          },
          "sonic_gnmi",
          thresholds,
        )!,
        indexName: "netmetrics",
      },
    ];
    const ciscoOk = [
      {
        event: normalizeAiFabricRow(
          {
            _time: EARLIEST + 10,
            device: "hf-leaf-01",
            fabric: "hf-ai-pod1",
            rail: "rail-a",
            pfc_watchdog: 0,
          },
          "cisco_ai_fabric",
          thresholds,
        )!,
        indexName: "cisco_dc",
      },
    ];
    const result = buildAiFabricAnalysis({
      events: [...skewed, ...balanced, ...ciscoOk],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "complete",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: false,
        fec: true,
        rail: true,
      },
    });
    const skewedRows = result.rows.filter((r) =>
      r.device.startsWith("sonic-leaf-01"),
    );
    expect(skewedRows.length).toBeGreaterThan(0);
    expect(skewedRows.every((r) => r.status === "attention")).toBe(true);
    expect(skewedRows.every((r) => r.railSkewPct === 20)).toBe(true);
    expect(
      skewedRows.every((r) =>
        r.reasons.some((reason) => /Rail skew/.test(reason)),
      ),
    ).toBe(true);
    const balancedRow = result.rows.find((r) =>
      r.device.startsWith("sonic-leaf-02"),
    );
    expect(balancedRow?.status).toBe("ok");
    expect(balancedRow?.railSkewPct).toBeUndefined();
    const ciscoRow = result.rows.find((r) => r.device === "hf-leaf-01");
    expect(ciscoRow?.railSkewPct).toBeUndefined();
    expect(ciscoRow?.reasons.some((r) => /Rail skew/.test(r))).toBe(false);
    expect(result.kpis.find((k) => k.id === "skew")?.status).toBe("attention");
    expect(result.kpis.find((k) => k.id === "skew")?.sparkline).toHaveLength(
      12,
    );
  });

  it("falls back syslog fabric to syslog when Cisco syslog rows omit fabric", () => {
    const thresholds = resolveAiFabricThresholds(makeProfile());
    const event = normalizeAiFabricRow(
      {
        _time: EARLIEST,
        sourcetype: "cisco:ios",
        device: "198.18.131.3",
        mnemonic: "PFC_WATCHDOG_QUEUE_SHUT",
        pfc_watchdog: 1,
      },
      "cisco_ai_fabric",
      thresholds,
    );
    expect(event?.fabric).toBe("syslog");
  });

  it("handles oversized row IDs under 128 chars with ITEM_ID compliance", () => {
    const longId = makeAiFabricRowId(
      "cisco_ai_fabric",
      "fabric-name-with-lots-of-segments-01234567890123456789",
      "rail->name/with spaces@and#symbols!01234567890123456789",
    );
    expect(longId.length).toBeLessThanOrEqual(128);
    expect(ITEM_ID_RE.test(longId)).toBe(true);
    expect(longId).not.toContain("->");
  });
});

describe("investigateAiFabric blocked sources and skipConfigRecheck", () => {
  it("maps SearchAccessDeniedError to unknown coverage, never none_observed", async () => {
    const client: SearchClient = {
      search: vi.fn(async () => {
        throw new SearchAccessDeniedError();
      }),
    };
    const result = await investigateAiFabric(
      client,
      makeRequest(),
      { profiles: [makeProfile()], fingerprint: "fp-ai-denied" },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.verdictStatus).toBe("unknown");
    expect(result.coverageStatus).toBe("unknown");
    expect(result.bannerState).toBe("blocked");
  });

  it("skips fingerprint recheck when skipConfigRecheck is true", async () => {
    const readSpy = vi
      .spyOn(protocolConfigClient, "readProtocolProfileDocument")
      .mockRejectedValue(new Error("should not read"));
    const client: SearchClient = {
      search: vi.fn(async () => ({ rows: [], warnings: [], errors: [] })),
    };
    await investigateAiFabric(
      client,
      makeRequest(),
      { profiles: [makeProfile()], fingerprint: "fp-ai-skip" },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(readSpy).not.toHaveBeenCalled();
  });

  it("summarizes a scoped empty Cisco investigation as none_observed", async () => {
    const client: SearchClient = {
      search: vi.fn(async () => ({ rows: [], warnings: [], errors: [] })),
    };
    const summary = await summarizeAiFabric(
      client,
      makeRequest(),
      { profiles: [makeProfile()], fingerprint: "fp-ai-sum" },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary.lens).toBe("ai_fabric");
    expect(summary.status).toBe("none_observed");
    expect(summary.capped).toBe(false);
  });
});

describe("FIELDS.md and operator guide provenance", () => {
  it("documents unverified OTel metrics and hardened collector config", () => {
    const fieldsDoc = readFileSync(
      "fixtures/protocols/ai_fabric/FIELDS.md",
      "utf8",
    );
    expect(fieldsDoc.toLowerCase()).toContain("unqualified");
    expect(fieldsDoc.toLowerCase()).toContain("unverified");
    expect(fieldsDoc).toContain("rdma_out_of_sequence_total");
    expect(fieldsDoc).toContain("PortXmitWaitExtended");
    expect(fieldsDoc).toContain("openconfig.qos.interfaces.queue.dropped-pkts");
    expect(fieldsDoc).toContain("QOS-2-PFC_WATCHDOG_QUEUE_SHUT");

    const operatorDoc = readFileSync(
      "docs/operators/protocol-ai-fabric.md",
      "utf8",
    );
    expect(operatorDoc.toLowerCase()).toContain("unqualified");
    expect(operatorDoc).toContain("yang_grpc");
    expect(operatorDoc).toContain("allowed_clients");
    expect(operatorDoc).toContain("rate_limiting");
    expect(operatorDoc).toContain("tls:");
    expect(operatorDoc).toContain("splunk_hec/metrics");
    expect(operatorDoc).toContain("insecure_skip_verify: false");
  });
});
