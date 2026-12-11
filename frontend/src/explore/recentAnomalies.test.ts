import { describe, expect, it } from "vitest";
import {
  ANOMALY_SEARCHES,
  anomalyHref,
  parseAnomalyRows,
} from "./anomalySearch";

describe("recent anomalies", () => {
  it("builds caller searches against adm_summary rather than owner alerts", () => {
    expect(ANOMALY_SEARCHES.newly_blocked).toContain("`adm_index_summary`");
    expect(ANOMALY_SEARCHES.newly_blocked).not.toContain("savedsearch");
    expect(ANOMALY_SEARCHES.new_dependency).toContain("adm:conversation");
  });

  it("deep-links blocked pairs onto Map with a sanitized window", () => {
    const href = anomalyHref({
      kind: "newly_blocked",
      scope: "fabric-a",
      src: "10.0.0.1",
      dst: "10.0.0.2",
    });
    expect(href).toContain("/map");
    expect(href).toContain("trace_src=10.0.0.1");
    expect(href).toContain("scope=fabric-a");
  });

  it("treats an empty netflow probe as telemetry blindness", () => {
    expect(parseAnomalyRows("telemetry_blindness", [])).toHaveLength(1);
    expect(
      parseAnomalyRows("telemetry_blindness", [
        { kind: "telemetry_blindness" },
      ]),
    ).toHaveLength(0);
  });
});
