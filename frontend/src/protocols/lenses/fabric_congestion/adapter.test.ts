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
  buildFabricCongestionAnalysis,
  buildFabricCongestionAristaLanzSearch,
  buildFabricCongestionHyperfabricSearch,
  buildFabricCongestionMdsSearch,
  buildFabricCongestionMsoSearch,
  buildFabricCongestionNdAnomaliesSearch,
  buildFabricCongestionNdSearch,
  buildFabricCongestionRawEventsUrl,
  FABRIC_CONGESTION_PROJECTED_FIELDS,
  investigateFabricCongestion,
  makeFabricCongestionRowId,
  normalizeFabricCongestionRow,
  resolveFabricCongestionThresholds,
  summarizeFabricCongestion,
  validateFabricCongestionExtra,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "fc-dc1",
    source: "protocol_fabric_congestion",
    lens: "fabric_congestion",
    scope: "prod:dc1",
    index: "cisco_dc",
    observer: "nd-dc1",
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
    lens: "fabric_congestion",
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

describe("validateFabricCongestionExtra", () => {
  it("accepts valid config including arista_lanz and rejects unknown keys or invalid values", () => {
    expect(validateFabricCongestionExtra(undefined)).toBeUndefined();
    expect(
      validateFabricCongestionExtra({
        sourceKind: "arista_lanz",
        sourcetype: "arista:eos:lanz",
        pfcWarnCount: 10,
        ecnWarnCount: 25,
        b2bZeroWarnCount: 2,
      }),
    ).toEqual({
      sourceKind: "arista_lanz",
      sourcetype: "arista:eos:lanz",
      pfcWarnCount: 10,
      ecnWarnCount: 25,
      b2bZeroWarnCount: 2,
    });

    expect(() => validateFabricCongestionExtra({ unknownFlag: true })).toThrow(
      /Unsupported fabric_congestion profile extra configuration key/,
    );
    expect(() =>
      validateFabricCongestionExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/fabric_congestion extra\.sourceKind/);
    expect(() =>
      validateFabricCongestionExtra({ sourcetype: "bad sourcetype!" }),
    ).toThrow(/fabric_congestion extra\.sourcetype/);
    expect(() => validateFabricCongestionExtra({ pfcWarnCount: 0 })).toThrow(
      /fabric_congestion extra\.pfcWarnCount/,
    );
    expect(() => validateFabricCongestionExtra({ ecnWarnCount: 1.5 })).toThrow(
      /fabric_congestion extra\.ecnWarnCount/,
    );
    expect(() =>
      validateFabricCongestionExtra({ b2bZeroWarnCount: -1 }),
    ).toThrow(/fabric_congestion extra\.b2bZeroWarnCount/);
    expect(() =>
      validateFabricCongestionExtra({ sourcetype: "custom:fabric" }),
    ).toThrow(/requires an explicit non-"auto" sourceKind/);
    expect(() =>
      validateFabricCongestionExtra({
        sourceKind: "auto",
        sourcetype: "custom:fabric",
      }),
    ).toThrow(/requires an explicit non-"auto" sourceKind/);
  });
});

describe("strict isolation and SPL allowlist safety", () => {
  it("keeps MDS, Hyperfabric, LANZ, and ACI/ND searches strictly isolated with no cross-joins", () => {
    const builders = [
      {
        name: "nd_congestion",
        spl: buildFabricCongestionNdSearch({ index: "cisco_dc", maxRows: 256 }),
        mustContain: `sourcetype="cisco:dc:nd:congestion"`,
        mustExclude: ["cisco:dc:mds", "cisco:dc:hyperfabric", "arista:lanz"],
      },
      {
        name: "nd_anomalies",
        spl: buildFabricCongestionNdAnomaliesSearch({
          index: "cisco_dc",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dc:nd:anomalies"`,
        mustExclude: ["cisco:dc:mds", "cisco:dc:hyperfabric", "arista:lanz"],
      },
      {
        name: "mso",
        spl: buildFabricCongestionMsoSearch({
          index: "cisco_dc",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dc:nd:mso"`,
        mustExclude: ["cisco:dc:mds", "cisco:dc:hyperfabric", "arista:lanz"],
      },
      {
        name: "hyperfabric",
        spl: buildFabricCongestionHyperfabricSearch({
          index: "cisco_hf",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dc:hyperfabric:performance"`,
        mustExclude: ["cisco:dc:mds", "cisco:dc:nd:", "arista:lanz"],
      },
      {
        name: "mds",
        spl: buildFabricCongestionMdsSearch({
          index: "cisco_mds",
          maxRows: 256,
        }),
        mustContain: `sourcetype="cisco:dc:mds:congestion"`,
        mustExclude: ["cisco:dc:hyperfabric", "cisco:dc:nd:", "arista:lanz"],
      },
      {
        name: "arista_lanz",
        spl: buildFabricCongestionAristaLanzSearch({
          index: "arista_net",
          maxRows: 256,
        }),
        mustContain: `sourcetype="arista:lanz"`,
        mustExclude: ["cisco:dc:mds", "cisco:dc:hyperfabric", "cisco:dc:nd:"],
      },
    ];

    for (const b of builders) {
      expect(b.spl).toContain(b.mustContain);
      expect(b.spl).toContain("| head 257");
      expect(b.spl).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
      for (const excluded of b.mustExclude) {
        expect(b.spl).not.toContain(excluded);
      }
      assertNoForbiddenFieldsInSpl("fabric_congestion", b.spl);
    }

    const allow = LENS_FIELD_ALLOWLISTS.fabric_congestion;
    for (const f of FABRIC_CONGESTION_PROJECTED_FIELDS) {
      expect(allow.includes(f)).toBe(true);
    }
    const projected = projectRowToLensAllowlist("fabric_congestion", {
      _time: EARLIEST,
      fabric: "dc1-aci",
      switch: "leaf-101",
      pfc_count: 10,
      _raw: "secret",
      cookie: "bad",
      login: "admin",
    });
    expect(projected).toEqual({
      _time: EARLIEST,
      fabric: "dc1-aci",
      switch: "leaf-101",
      pfc_count: 10,
    });
  });

  it("dispatches separate isolated searches in auto mode without cross-joining", async () => {
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        return { rows: [], warnings: [], errors: [] };
      }),
    };
    const profile = makeProfile();
    const config: ProtocolConfiguration = {
      profiles: [profile],
      fingerprint: "fp-fabric-auto",
    };

    await investigateFabricCongestion(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(seenSpls).toHaveLength(6);
    expect(seenSpls.some((s) => s.includes("cisco:dc:nd:congestion"))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes("cisco:dc:nd:anomalies"))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes("cisco:dc:nd:mso"))).toBe(true);
    expect(
      seenSpls.some((s) => s.includes("cisco:dc:hyperfabric:performance")),
    ).toBe(true);
    expect(seenSpls.some((s) => s.includes("cisco:dc:mds:congestion"))).toBe(
      true,
    );
    expect(seenSpls.some((s) => s.includes("arista:lanz"))).toBe(true);
    for (const s of seenSpls) {
      expect(s).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
    }
  });

  it("quotes raw-events deep links with literal() and rejects injection characters", () => {
    const url = buildFabricCongestionRawEventsUrl({
      index: "cisco_mds",
      sourceKind: "mds",
      sourcetypes: ["cisco:dc:mds:congestion"],
      switchName: "mds-core-01",
      fabric: "san-fab-a",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q).toContain(`sourcetype="cisco:dc:mds:congestion"`);
    expect(q).toContain(`vendor.switchName="mds-core-01"`);
    expect(q).toContain(`vendor.fabricName="san-fab-a"`);
    expect(q).not.toContain("cisco:dc:nd:");

    expect(() =>
      buildFabricCongestionRawEventsUrl({
        index: "cisco_mds",
        sourceKind: "mds",
        sourcetypes: ["cisco:dc:mds:congestion"],
        switchName: 'mds-01" OR "x"="x',
        fabric: "san-fab-a",
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toThrow(/Invalid literal/);
  });
});

describe("normalization, thresholds, not_covered, and ITEM_ID format", () => {
  it("flags PFC, ECN, and B2B-zero breaches as attention and preserves not_covered for missing subsystems", () => {
    const ndRaw = loadRawNdjson(
      "fixtures/protocols/fabric_congestion/nd_congestion.ndjson",
    );
    const hfMdsRaw = loadRawNdjson(
      "fixtures/protocols/fabric_congestion/hyperfabric_mds.ndjson",
    );
    const lanzRaw = loadRawNdjson(
      "fixtures/protocols/fabric_congestion/arista_lanz_unverified.ndjson",
    );

    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({
        extra: { pfcWarnCount: 1, ecnWarnCount: 1, b2bZeroWarnCount: 1 },
      }),
    );

    const events = [...ndRaw, ...hfMdsRaw, ...lanzRaw]
      .map((row) => normalizeFabricCongestionRow(row, undefined, thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));

    const result = buildFabricCongestionAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(result.verdictStatus).toBe("attention");
    expect(result.kpis).toHaveLength(4);
    expect(result.kpis.find((k) => k.id === "pfc-count")?.value).toBe("61");
    expect(result.kpis.find((k) => k.id === "pfc-count")?.unit).toBe("frames");
    expect(result.kpis.find((k) => k.id === "ecn-count")?.value).toBe("25");
    expect(result.kpis.find((k) => k.id === "mds-tx-wait")?.value).toBe("14");
    expect(result.kpis.find((k) => k.id === "mds-tx-wait")?.unit).toBe(
      "2.5µs ticks",
    );
    // 3 (Hyperfabric outDiscards delta) + 4 (LANZ queue_drops delta) = 7;
    // ND pfcPauseCount stays in PFC Frames only, and MDS creditLoss (2) stays in MDS Credit Loss.
    expect(result.kpis.find((k) => k.id === "pause-drops")?.value).toBe("7");

    // Missing subsystem telemetry (Hyperfabric inventory, Arista LANZ without metrics) -> not_covered
    const hfInventoryRow = result.rows.find(
      (r) => r.sourceKind === "hyperfabric" && r.switchName === "hf-leaf-02",
    );
    expect(hfInventoryRow?.status).toBe("not_covered");
    expect(hfInventoryRow?.pfcCount).toBeUndefined();
    expect(hfInventoryRow?.ecnCount).toBeUndefined();

    const lanzUncoveredRow = result.rows.find(
      (r) =>
        r.sourceKind === "arista_lanz" && r.switchName === "arista-leaf-02",
    );
    expect(lanzUncoveredRow?.status).toBe("not_covered");
    expect(lanzUncoveredRow?.unqualified).toBe(true);
    expect(lanzUncoveredRow?.sourceLabel).toContain("Unqualified");

    // MDS row stays isolated, splits txWait (2.5µs ticks) and creditLoss from Ethernet fields
    const mdsFlagged = result.rows.find(
      (r) => r.sourceKind === "mds" && r.switchName === "mds-core-01",
    );
    expect(mdsFlagged?.status).toBe("attention");
    expect(mdsFlagged?.txWaitTicks).toBe(14);
    expect(mdsFlagged?.creditLossCount).toBe(2);
    expect(mdsFlagged?.b2bZeroCount).toBeUndefined();
    expect(mdsFlagged?.pauseOrDropCount).toBeUndefined();
    expect(mdsFlagged?.pfcCount).toBeUndefined();
    expect(mdsFlagged?.ecnCount).toBeUndefined();

    // Every row ID satisfies ITEM_ID regex and uses __ (never ->)
    for (const row of result.rows) {
      expect(ITEM_ID_RE.test(row.id)).toBe(true);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
  });

  it("keeps Not covered telemetry gaps off the Attention verdict", () => {
    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { pfcWarnCount: 1000, ecnWarnCount: 1000 } }),
    );
    const events = [
      {
        _time: EARLIEST + 30,
        host: "nd-cluster-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1-aci",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        pfc_count: 10,
      },
      {
        _time: EARLIEST + 60,
        host: "nd-cluster-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1-aci",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        pfc_count: 12,
      },
      {
        _time: EARLIEST + 90,
        host: "hf-01",
        sourcetype: "cisco:dc:hyperfabric:inventory",
        fabric_name: "hf-dc1",
        node_name: "hf-leaf-02",
      },
    ]
      .map((row) => normalizeFabricCongestionRow(row, undefined, thresholds))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));
    const result = buildFabricCongestionAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(result.verdictStatus).toBe("ok");
    expect(result.verdictStatus).not.toBe("attention");
    expect(result.coverageStatus).toBe("ok");
    expect(result.coverageLabel).toMatch(/without telemetry/);
    expect(result.rows.some((r) => r.status === "not_covered")).toBe(true);
  });

  it("handles oversized row IDs safely under 128 chars with ITEM_ID compliance", () => {
    const longId = makeFabricCongestionRowId(
      "hyperfabric",
      "fabric-name-with-lots-of-segments-01234567890123456789",
      "switch->name/with spaces@and#symbols!01234567890123456789",
      "hf_performance_queue_drops_012345678901234567890123456789",
    );
    expect(longId.length).toBeLessThanOrEqual(128);
    expect(ITEM_ID_RE.test(longId)).toBe(true);
    expect(longId).not.toContain("->");
  });

  it("marks missing subsystems as not_covered KPIs when only MSO/inventory telemetry exists", () => {
    const thresholds = resolveFabricCongestionThresholds(makeProfile());
    const invEv = normalizeFabricCongestionRow(
      {
        _time: EARLIEST,
        host: "hf-01",
        sourcetype: "cisco:dc:hyperfabric:inventory",
        fabric_name: "hf-pod",
        node_name: "hf-leaf-09",
      },
      "hyperfabric",
      thresholds,
    );
    expect(invEv).toBeDefined();
    const res = buildFabricCongestionAnalysis({
      events: [{ event: invEv!, indexName: "cisco_hf" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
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
});

describe("blocked, unavailable, capped, and stale config safety", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("never produces none_observed when blocked, unavailable, or capped", async () => {
    const deniedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new SearchAccessDeniedError();
      }),
    };
    const profile = makeProfile({ extra: { sourceKind: "nd_congestion" } });
    const config: ProtocolConfiguration = {
      profiles: [profile],
      fingerprint: "fp-fabric-denied",
    };

    const deniedRes = await investigateFabricCongestion(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedRes.verdictStatus).toBe("unknown");
    expect(deniedRes.coverageStatus).toBe("unknown");
    expect(deniedRes.bannerState).toBe("blocked");

    const deniedSummary = await summarizeFabricCongestion(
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
    const failedRes = await investigateFabricCongestion(
      failedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(failedRes.verdictStatus).toBe("unknown");
    expect(failedRes.bannerState).toBe("unavailable");

    const cappedEmpty = buildFabricCongestionAnalysis({
      events: [],
      thresholds: resolveFabricCongestionThresholds(profile),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    expect(cappedEmpty.verdictStatus).toBe("unknown");
    expect(cappedEmpty.verdictStatus).not.toBe("none_observed");
  });

  it("discards results when adm_protocol_profiles fingerprint changes during investigation", async () => {
    vi.spyOn(
      protocolConfigClient,
      "readProtocolProfileDocument",
    ).mockResolvedValue({
      version: 1,
      profiles: [
        makeProfile({
          id: "fc-dc1-updated",
          index: "changed_index",
          extra: { sourceKind: "nd_congestion", pfcWarnCount: 5 },
        }),
      ],
    });

    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "nd-cluster-01",
            sourcetype: "cisco:dc:nd:congestion",
            fabric: "dc1-aci",
            switch: "leaf-101",
            subsystem: "pfc",
            pfc_count: 12,
            sourceKind: "nd_congestion",
          },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "nd_congestion" } })],
      fingerprint: "fp-original-001",
    };

    const res = await investigateFabricCongestion(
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
});

describe("FIELDS.md provenance and Arista LANZ unqualified marker", () => {
  it("documents grounded sourcetypes and explicitly labels Arista LANZ 1918 unqualified", () => {
    const fieldsDoc = readFileSync(
      "fixtures/protocols/fabric_congestion/FIELDS.md",
      "utf8",
    );
    expect(fieldsDoc).toContain("cisco-dc-networking_2010");
    expect(fieldsDoc).toContain("cisco:dc:nd:congestion");
    expect(fieldsDoc).toContain("cisco:dc:mds:congestion");
    expect(fieldsDoc).toContain("cisco:dc:hyperfabric:performance");
    expect(fieldsDoc.toLowerCase()).toContain("unqualified");
    expect(fieldsDoc).toContain("1918");
    expect(fieldsDoc).toContain("https://splunkbase.splunk.com/app/1918");
    expect(fieldsDoc).toContain("nanoseconds");
    expect(fieldsDoc).toContain("buffer entries");

    const operatorDoc = readFileSync(
      "docs/operators/protocol-fabric-congestion.md",
      "utf8",
    );
    expect(operatorDoc.toLowerCase()).toContain("unqualified");
    expect(operatorDoc).toContain("1918");
  });
});

describe("M11/M15/M16, MSO iface filter, and degraded-source non-OK invariants", () => {
  it("includes per-kind fabric derivation fields in raw-events drilldown URLs (M11)", () => {
    const cases = [
      {
        kind: "nd_congestion" as const,
        sourcetypes: ["cisco:dc:nd:congestion"],
        fabric: "nd-cluster-01",
        mustContain: ['nd_host="nd-cluster-01"'],
      },
      {
        kind: "mso" as const,
        sourcetypes: ["cisco:dc:nd:mso"],
        fabric: "site-1",
        mustContain: ['name="site-1"', 'mso_site_id="site-1"', 'site="site-1"'],
      },
      {
        kind: "hyperfabric" as const,
        sourcetypes: ["cisco:dc:hyperfabric:performance"],
        fabric: "fab-hf-1",
        mustContain: ['fabric_id="fab-hf-1"', 'fabric_name="fab-hf-1"'],
      },
      {
        kind: "mds" as const,
        sourcetypes: ["cisco:dc:mds:congestion"],
        fabric: "san-fab-a",
        mustContain: [
          'fabric_db_id="san-fab-a"',
          'vendor.fabric_name="san-fab-a"',
          'vendor.fabricName="san-fab-a"',
        ],
      },
    ];

    for (const c of cases) {
      const url = buildFabricCongestionRawEventsUrl({
        index: "cisco_dc",
        sourceKind: c.kind,
        sourcetypes: c.sourcetypes,
        switchName: "sw-01",
        fabric: c.fabric,
        earliest: EARLIEST,
        latest: LATEST,
      });
      const q = new URL(url, "https://splunk.local").searchParams.get("q")!;
      for (const expected of c.mustContain) {
        expect(q).toContain(expected);
      }
      assertNoForbiddenFieldsInSpl("fabric_congestion", q);
    }
  });

  it("computes per-entity max-min delta across multi-poll cumulative counters and handles resets (M15)", () => {
    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { pfcWarnCount: 1, ecnWarnCount: 1 } }),
    );
    const multiPollRows: Record<string, unknown>[] = [
      // Eth1/49: 3 monotonic polls (1000 -> 1010 -> 1015 => delta 15)
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 1000,
      },
      {
        _time: EARLIEST + 180,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 1010,
      },
      {
        _time: EARLIEST + 300,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 1015,
      },
      // Eth1/50 on same switch: flat cumulative polls (500 -> 500 => delta 0)
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/50",
        counterName: "pfcPauseCount",
        event_value: 500,
      },
      {
        _time: EARLIEST + 300,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/50",
        counterName: "pfcPauseCount",
        event_value: 500,
      },
      // leaf-102: flat cumulative polls only (42 -> 42 => delta 0, status ok)
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-102",
        interfaceName: "Eth1/1",
        counterName: "ecnMarkedCount",
        event_value: 42,
      },
      {
        _time: EARLIEST + 300,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-102",
        interfaceName: "Eth1/1",
        counterName: "ecnMarkedCount",
        event_value: 42,
      },
      // leaf-103: counter reset (5000 -> 0 => latest 0, status unknown)
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-103",
        interfaceName: "Eth1/2",
        counterName: "pfcPauseCount",
        event_value: 5000,
      },
      {
        _time: EARLIEST + 300,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-103",
        interfaceName: "Eth1/2",
        counterName: "pfcPauseCount",
        event_value: 0,
      },
    ];

    const events = multiPollRows
      .map((r) => normalizeFabricCongestionRow(r, "nd_congestion", thresholds)!)
      .map((event) => ({ event, indexName: "cisco_dc" }));

    const analysis = buildFabricCongestionAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const leaf101 = analysis.rows.find((r) => r.switchName === "leaf-101");
    expect(leaf101?.pfcCount).toBe(15);
    expect(leaf101?.status).toBe("attention");

    const leaf102 = analysis.rows.find((r) => r.switchName === "leaf-102");
    expect(leaf102?.ecnCount).toBe(0);
    expect(leaf102?.status).toBe("ok");

    const leaf103 = analysis.rows.find((r) => r.switchName === "leaf-103");
    expect(leaf103?.pfcCount).toBe(0);
    expect(leaf103?.status).toBe("unknown");
    expect(
      leaf103?.reasons.some((r) => r.toLowerCase().includes("reset")),
    ).toBe(true);

    expect(analysis.kpis.find((k) => k.id === "pfc-count")?.value).toBe("15");
    expect(analysis.kpis.find((k) => k.id === "ecn-count")?.value).toBe("0");
  });

  it("splits MDS txWait (2.5µs ticks) and creditLoss from b2b_zero_count and Pause/Drops pkts (M16)", () => {
    const mdsSpl = buildFabricCongestionMdsSearch({
      index: "cisco_mds",
      maxRows: 256,
    });
    expect(mdsSpl).not.toContain(
      "b2b_zero_count=coalesce(b2b_zero_count, 'vendor.b2bZero', 'vendor.bbCreditZero', 'vendor.txWait'",
    );
    expect(mdsSpl).not.toContain(
      "queue_drops=coalesce(queue_drops, 'vendor.creditLoss'",
    );
    assertNoForbiddenFieldsInSpl("fabric_congestion", mdsSpl);

    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { sourceKind: "mds" } }),
    );
    const splProjectedRow = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "mds-san-01",
        sourcetype: "cisco:dc:mds:san_analytics",
        fabric: "san-fab-a",
        switch: "mds-core-01",
        interface: "fc1/5",
        vsan: "100",
        descr: "Slow drain txWait=14 creditLoss=2",
        sourceKind: "mds",
      },
      "mds",
      thresholds,
    )!;
    expect(splProjectedRow.txWaitTicks).toBe(14);
    expect(splProjectedRow.creditLossCount).toBe(2);
    expect(splProjectedRow.b2bZeroCount).toBeUndefined();
    expect(splProjectedRow.queueDrops).toBeUndefined();

    const analysis = buildFabricCongestionAnalysis({
      events: [{ event: splProjectedRow, indexName: "cisco_mds" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-mds",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.kpis.find((k) => k.id === "mds-tx-wait")?.value).toBe("14");
    expect(analysis.kpis.find((k) => k.id === "mds-tx-wait")?.unit).toBe(
      "2.5µs ticks",
    );
    expect(analysis.kpis.find((k) => k.id === "mds-credit-loss")?.value).toBe(
      "2",
    );
    expect(analysis.kpis.find((k) => k.id === "mds-credit-loss")?.unit).toBe(
      "events",
    );
    expect(analysis.kpis.find((k) => k.id === "pause-drops")).toBeUndefined();
  });

  it("marks MSO with iface filter as not_covered (never none_observed) and prevents OK in mixed scope", async () => {
    const msoSpl = buildFabricCongestionMsoSearch({
      index: "cisco_dc",
      filter: { iface: "Eth1/49" },
      maxRows: 256,
    });
    expect(msoSpl).not.toContain('interface="Eth1/49"');

    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    const msoRes = await investigateFabricCongestion(
      { search },
      makeRequest({ filter: { iface: "Eth1/49" } }),
      {
        profiles: [makeProfile({ extra: { sourceKind: "mso" } })],
        fingerprint: "fp-mso-iface",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).not.toHaveBeenCalled();
    expect(msoRes.verdictStatus).toBe("not_covered");
    expect(msoRes.coverageStatus).toBe("not_covered");
    expect(msoRes.verdictStatus).not.toBe("none_observed");

    // Mixed scope: healthy ND (2 polls) + MSO with iface filter -> never OK
    const mixedClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 30,
            host: "nd-01",
            sourcetype: "cisco:dc:nd:congestion",
            sourceKind: "nd_congestion",
            fabric: "dc1",
            switch: "leaf-101",
            interface: "Eth1/49",
            subsystem: "pfc",
            pfc_count: 0,
          },
          {
            _time: EARLIEST + 60,
            host: "nd-01",
            sourcetype: "cisco:dc:nd:congestion",
            sourceKind: "nd_congestion",
            fabric: "dc1",
            switch: "leaf-101",
            interface: "Eth1/49",
            subsystem: "pfc",
            pfc_count: 0,
          },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const mixedRes = await investigateFabricCongestion(
      mixedClient,
      makeRequest({ filter: { iface: "Eth1/49" } }),
      {
        profiles: [
          makeProfile({ id: "fc-nd", extra: { sourceKind: "nd_congestion" } }),
          makeProfile({ id: "fc-mso", extra: { sourceKind: "mso" } }),
        ],
        fingerprint: "fp-mixed-mso-iface",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(mixedRes.rows).toHaveLength(1);
    expect(mixedRes.rows[0].status).toBe("ok");
    expect(mixedRes.verdictStatus).not.toBe("ok");
  });

  it("never reports OK when healthy rows exist alongside a blocked or unavailable source", async () => {
    for (const mode of ["blocked", "unavailable"] as const) {
      const client: SearchClient = {
        search: vi.fn(async (opts: { search: string }) => {
          if (opts.search.includes("cisco:dc:nd:congestion")) {
            return {
              rows: [
                {
                  _time: EARLIEST + 30,
                  host: "nd-01",
                  sourcetype: "cisco:dc:nd:congestion",
                  sourceKind: "nd_congestion",
                  fabric: "dc1",
                  switch: "leaf-101",
                  interface: "Eth1/49",
                  subsystem: "pfc",
                  pfc_count: 0,
                },
                {
                  _time: EARLIEST + 60,
                  host: "nd-01",
                  sourcetype: "cisco:dc:nd:congestion",
                  sourceKind: "nd_congestion",
                  fabric: "dc1",
                  switch: "leaf-101",
                  interface: "Eth1/49",
                  subsystem: "pfc",
                  pfc_count: 0,
                },
              ],
              warnings: [],
              errors: [],
            };
          }
          if (opts.search.includes("cisco:dc:mds:")) {
            if (mode === "blocked") throw new SearchAccessDeniedError();
            throw new Error("MDS search timeout");
          }
          return { rows: [], warnings: [], errors: [] };
        }),
      };

      const cfg: ProtocolConfiguration = {
        profiles: [
          makeProfile({ id: "fc-nd", extra: { sourceKind: "nd_congestion" } }),
          makeProfile({
            id: "fc-mds",
            index: "cisco_mds",
            extra: { sourceKind: "mds" },
          }),
        ],
        fingerprint: "fp-fc-degraded",
      };

      const res = await investigateFabricCongestion(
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

      const summary = await summarizeFabricCongestion(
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

describe("reviewer regression fixes (ND cleared/flagged, single counter sample, lower-bound KPIs, MSO congestion scope)", () => {
  it("filters cleared ND anomalies in SPL and flags only elevated severity or positive anomalyScore (H3)", () => {
    const spl = buildFabricCongestionNdAnomaliesSearch({
      index: "cisco_dc",
      maxRows: 128,
    });
    expect(spl).toContain("cleared");
    expect(spl).toContain('!="cleared"');

    const thresholds = resolveFabricCongestionThresholds(makeProfile());
    const clearedEv = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:anomalies",
        fabricName: "dc1",
        nodeName: "leaf-101",
        severity: "critical",
        anomalyScore: 90,
        anomalyStr: "Buffer spike",
        cleared: true,
      },
      "nd_anomalies",
      thresholds,
    );
    expect(clearedEv?.flagged).toBe(false);

    const infoAdvisory = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:advisories",
        fabricName: "dc1",
        nodeName: "leaf-101",
        severity: "informational",
        anomalyScore: 0,
        title: "Informational BGP config notice",
        descr: "Informational BGP config notice",
      },
      "nd_anomalies",
      thresholds,
    );
    expect(infoAdvisory?.flagged).toBe(false);

    const activeHigh = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:anomalies",
        fabricName: "dc1",
        nodeName: "leaf-101",
        severity: "warning",
        anomalyScore: 75,
        anomalyStr: "Buffer spike",
        cleared: false,
      },
      "nd_anomalies",
      thresholds,
    );
    expect(activeHigh?.flagged).toBe(true);
  });

  it("never treats a single cumulative counter sample as a delta or attention alert (M8)", () => {
    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { pfcWarnCount: 1, ecnWarnCount: 1 } }),
    );
    const singlePfc = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 42,
      },
      "nd_congestion",
      thresholds,
    )!;
    const singleHf = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "hf-01",
        sourcetype: "cisco:dc:hyperfabric:performance",
        fabric_name: "hf-pod",
        node_name: "hf-leaf-01",
        vendor: {
          interfaceName: "Ethernet1/8",
          outDiscards: 3,
        },
      },
      "hyperfabric",
      thresholds,
    )!;
    expect(singleHf.flagged).toBe(false);

    const analysis = buildFabricCongestionAnalysis({
      events: [
        { event: singlePfc, indexName: "cisco_dc" },
        { event: singleHf, indexName: "cisco_hf" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.verdictStatus).toBe("unknown");
    expect(analysis.verdict).toContain("Single counter sample");
    expect(analysis.rows.every((r) => r.status === "unknown")).toBe(true);
    expect(analysis.rows.every((r) => r.pfcCount === undefined)).toBe(true);
    expect(analysis.rows.every((r) => r.pauseOrDropCount === undefined)).toBe(
      true,
    );
    expect(analysis.kpis.find((k) => k.id === "pfc-count")?.value).toBe(
      "Not covered",
    );
    expect(analysis.kpis.find((k) => k.id === "pause-drops")?.value).toBe(
      "Not covered",
    );
  });

  it("prefixes capped KPI counts with >= lower-bound indicator (M18)", () => {
    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { pfcWarnCount: 1 } }),
    );
    const p1 = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 30,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 10,
      },
      "nd_congestion",
      thresholds,
    )!;
    const p2 = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101",
        interfaceName: "Eth1/49",
        counterName: "pfcPauseCount",
        event_value: 20,
      },
      "nd_congestion",
      thresholds,
    )!;
    const analysis = buildFabricCongestionAnalysis({
      events: [
        { event: p1, indexName: "cisco_dc" },
        { event: p2, indexName: "cisco_dc" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    const pfcKpi = analysis.kpis.find((k) => k.id === "pfc-count");
    expect(pfcKpi?.value).toBe("≥ 10");
    expect(pfcKpi?.hint).toContain("lower bound; sample capped");
  });

  it("restricts MSO attention to congestion faults and labels health_score as non-congestion site health (L24)", () => {
    const thresholds = resolveFabricCongestionThresholds(makeProfile());
    const degradedHealthNoCong = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "ndo-01",
        sourcetype: "cisco:dc:nd:mso",
        mso_site_id: "site-1",
        name: "dc1-aci",
        health_score: 92,
        "faults_count{}": ["1"],
        "faults_type{}": ["license"],
        "faults_message{}": ["NTP sync warning on apic-1"],
      },
      "mso",
      thresholds,
    )!;
    expect(degradedHealthNoCong.flagged).toBe(false);
    expect(degradedHealthNoCong.signalLabel).toContain("non-congestion");

    const congestionFault = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "ndo-01",
        sourcetype: "cisco:dc:nd:mso",
        mso_site_id: "site-1",
        name: "dc1-aci",
        health_score: 92,
        "faults_count{}": ["2"],
        "faults_type{}": ["congestion"],
        "faults_message{}": ["Buffer threshold exceeded"],
      },
      "mso",
      thresholds,
    )!;
    expect(congestionFault.flagged).toBe(true);
    expect(congestionFault.signalLabel).toContain("congestion");
  });

  it("skips delta computation and marks unknown when counter events lack interfaceOrQueue", () => {
    const thresholds = resolveFabricCongestionThresholds(
      makeProfile({ extra: { pfcWarnCount: 1 } }),
    );
    // Two different unknown-entity counter samples increasing from 100 -> 500 would falsely trigger
    // delta=400 >= warn threshold (attention) if merged under key "".
    const c1 = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 30,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101.dc1.example",
        counterName: "pfcPauseCount",
        event_value: 100,
      },
      "nd_congestion",
      thresholds,
    )!;
    const c2 = normalizeFabricCongestionRow(
      {
        _time: EARLIEST + 60,
        host: "nd-01",
        sourcetype: "cisco:dc:nd:congestion",
        fabricName: "dc1",
        switchName: "leaf-101.dc1.example",
        counterName: "pfcPauseCount",
        event_value: 500,
      },
      "nd_congestion",
      thresholds,
    )!;
    const analysis = buildFabricCongestionAnalysis({
      events: [
        { event: c1, indexName: "cisco_dc" },
        { event: c2, indexName: "cisco_dc" },
      ],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_fabric_congestion",
          profile: "fc-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.rows[0].status).toBe("unknown");
    expect(analysis.rows[0].pfcCount).toBeUndefined();
    expect(analysis.rows[0].reasons.join(" ")).toContain(
      "Counter entity identity (interface or queue) is missing",
    );
    expect(analysis.verdictStatus).toBe("unknown");
    expect(analysis.matrixCells[0]?.status).toBe("unknown");
  });
});
