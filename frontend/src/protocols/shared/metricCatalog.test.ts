import { describe, expect, it } from "vitest";
import { PROTOCOL_LENS_IDS } from "./contract";
import { isFieldAllowedForLens } from "./fields";
import { METRIC_NAME_RE } from "./metricsRunner";
import {
  MAX_EXTRA_METRICS,
  collectExtraMetricValues,
  extraMetricCatalogForLens,
  formatExtraMetricValue,
  mergePickedMetricSeries,
  metricCatalogForLens,
  validateExtraMetricIds,
} from "./metricCatalog";

describe("protocol metric catalog", () => {
  it("covers every lens with allowlisted fields, literal mstats names, and sourceGroups", () => {
    for (const lens of PROTOCOL_LENS_IDS) {
      const catalog = metricCatalogForLens(lens);
      expect(catalog.length).toBeGreaterThan(0);
      expect(extraMetricCatalogForLens(lens).length).toBeGreaterThan(0);
      for (const entry of catalog) {
        expect(isFieldAllowedForLens(lens, entry.field)).toBe(true);
        if (entry.kind === "mstats") {
          expect(entry.metric).toBeTruthy();
          expect(entry.sourceGroup).toBeTruthy();
          expect(METRIC_NAME_RE.test(entry.metric!)).toBe(true);
          expect(entry.metric).not.toContain("*");
        }
      }
    }
  });

  it("accepts catalog extras, drops unknown or pinned ids, and caps at 8", () => {
    expect(
      validateExtraMetricIds("ai_fabric", "symbol_errors,vl15_dropped"),
    ).toEqual(["symbol_errors", "vl15_dropped"]);
    expect(
      validateExtraMetricIds("ai_fabric", "symbol_errors,not_a_metric"),
    ).toEqual(["symbol_errors"]);
    expect(validateExtraMetricIds("ai_fabric", "pfc_watchdog")).toEqual([]);
    expect(() => validateExtraMetricIds("ai_fabric", "rdma_*")).toThrow(
      /Invalid extra metric selection/,
    );
    const extras = extraMetricCatalogForLens("ai_fabric");
    expect(extras.length).toBeGreaterThanOrEqual(MAX_EXTRA_METRICS);
    expect(
      validateExtraMetricIds(
        "ai_fabric",
        extras.map((e) => e.id),
      ).length,
    ).toBe(MAX_EXTRA_METRICS);
  });

  it("merges picked mstats series only into their matching sourceGroup", () => {
    const base = [
      {
        metric: "rdma_out_of_sequence_total",
        agg: "max" as const,
        alias: "out_of_sequence",
      },
    ];
    // Without sourceGroup, merges nothing (fail-closed)
    expect(
      mergePickedMetricSeries("ai_fabric", base, [
        "packet_seq_err",
        "symbol_errors",
      ]),
    ).toEqual(base);

    // Matching gpu_nic_rdma merges only RDMA extras, never UFM or gNMI
    const rdmaMerged = mergePickedMetricSeries(
      "ai_fabric",
      base,
      ["packet_seq_err", "symbol_errors", "queue_drops", "out_of_sequence"],
      "gpu_nic_rdma",
    );
    expect(rdmaMerged.map((s) => s.alias)).toEqual([
      "out_of_sequence",
      "packet_seq_err",
    ]);
    expect(rdmaMerged.every((s) => METRIC_NAME_RE.test(s.metric))).toBe(true);
  });

  it("reads extra values from normalized display RowT keys and raw fields", () => {
    expect(
      collectExtraMetricValues({ peerAsn: 65001, flapCount: 3 }, "routing", [
        "bgpPeerRemoteAs",
        "flap_count",
      ]),
    ).toEqual([
      {
        id: "bgpPeerRemoteAs",
        label: "Peer ASN",
        unit: "",
        format: "integer",
        value: 65001,
      },
      {
        id: "flap_count",
        label: "Flap count",
        unit: "flaps",
        format: "count",
        value: 3,
      },
    ]);

    expect(
      collectExtraMetricValues({ holdTimeSec: 180 }, "evpn_overlay", [
        "hold_time",
      ])[0]?.value,
    ).toBe(180);

    expect(
      collectExtraMetricValues({ domRxPowerDbm: -3.4 }, "optics_hardware", [
        "dom_rx_power",
      ])[0]?.value,
    ).toBe(-3.4);

    expect(
      collectExtraMetricValues(
        { ifHighSpeedMbps: 100000 },
        "interface_health",
        ["ifHighSpeed"],
      )[0]?.value,
    ).toBe(100000);

    expect(
      collectExtraMetricValues(
        { symbol_errors: 4, vl15_dropped: 9 },
        "ai_fabric",
        ["symbol_errors", "vl15_dropped"],
      ).map((v) => v.value),
    ).toEqual([4, 9]);
  });

  it("formats integers, decimals, percents, bytes, and durations without mangling", () => {
    expect(
      formatExtraMetricValue({ value: 65001, unit: "", format: "integer" }),
    ).toBe("65001");
    expect(
      formatExtraMetricValue({ value: 8443, unit: "", format: "integer" }),
    ).toBe("8443");
    expect(
      formatExtraMetricValue({ value: -3.4, unit: "dBm", format: "decimal" }),
    ).toBe("-3.4 dBm");
    expect(
      formatExtraMetricValue({ value: 0.04, unit: "pps", format: "decimal" }),
    ).toBe("0.04 pps");
    expect(
      formatExtraMetricValue({ value: 1e-7, unit: "pps", format: "decimal" }),
    ).toBe("<0.0001 pps");
    expect(
      formatExtraMetricValue({ value: 0.4, unit: "", format: "percent" }),
    ).toBe("0.4%");
    expect(
      formatExtraMetricValue({ value: 0.04, unit: "", format: "percent" }),
    ).toBe("0.04%");
    expect(
      formatExtraMetricValue({ value: 99.6, unit: "", format: "percent" }),
    ).toBe("99.6%");
    expect(
      formatExtraMetricValue({ value: 18.5, unit: "", format: "duration_ms" }),
    ).toBe("19 ms");
    expect(
      formatExtraMetricValue({ value: -4.2, unit: "", format: "duration_ms" }),
    ).toBe("-4.2 ms");
    expect(
      formatExtraMetricValue({ value: 2048, unit: "", format: "bytes" }),
    ).toBe("2.0 KiB");
  });
});
