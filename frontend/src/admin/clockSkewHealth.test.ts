import { describe, expect, it } from "vitest";
import {
  ATLAS_HANDOFF_WINDOW_MS,
  CLOCK_SKEW_HEALTH_COPY,
  CLOCK_SKEW_WARN_MS,
  mgmtPlaneClockSkewHref,
} from "./clockSkewHealth";

describe("clockSkewHealth", () => {
  it("keeps the Atlas handoff window and warn threshold in admin without importing mgmt_plane", () => {
    expect(ATLAS_HANDOFF_WINDOW_MS).toBe(1000);
    expect(CLOCK_SKEW_WARN_MS).toBe(500);
    expect(CLOCK_SKEW_HEALTH_COPY.title).toBe("Clock-sync hygiene");
    expect(CLOCK_SKEW_HEALTH_COPY.body.toLowerCase()).toMatch(/hygiene/);
    expect(CLOCK_SKEW_HEALTH_COPY.body.toLowerCase()).not.toMatch(
      /device down|host is down|adm_handoff_window/,
    );
    expect(CLOCK_SKEW_HEALTH_COPY.body.trim().split(/\s+/).length).toBeLessThan(
      30,
    );
  });

  it("links Data Health to the mgmt_plane lens", () => {
    const href = mgmtPlaneClockSkewHref("/app/splunk_adm/data_health");
    expect(href).toContain("/app/splunk_adm/protocols");
    expect(href).toContain("p_lens=mgmt_plane");
    expect(href).toContain("p_v=1");
  });
});
