import { describe, expect, it } from "vitest";
import {
  detectedSourceIds,
  detectedSourceIdsFromProbe,
  jobsForSources,
  preparationForIndexes,
  sourceProbeSearch,
  sourcetypesFromProbe,
  unlocksWith,
} from "./sourceProbe";

describe("quickStart", () => {
  it("recommends hubble+k8s jobs from matching indexes", () => {
    const sources = detectedSourceIds(["cilium_hubble", "k8s", "main"]);
    expect(sources).toEqual(expect.arrayContaining(["hubble", "k8s"]));
    const jobs = jobsForSources(sources);
    expect(jobs.length).toBeGreaterThan(0);
    expect(jobs.some((name) => /catalog|identity|binding/i.test(name))).toBe(
      true,
    );
  });

  it("lists later sources that are not detected", () => {
    const later = unlocksWith(["hubble", "k8s"]);
    expect(later.join(" ")).toMatch(/NetFlow|ACI|FTD/i);
  });

  it("reads index and sourcetype columns from a tstats probe", () => {
    expect(
      sourcetypesFromProbe([
        { index: "cilium_hubble", sourcetype: "cilium:hubble:flow", count: 9 },
        { index: "k8s", sourcetype: "kube:object:pods" },
      ]),
    ).toEqual({
      indexes: ["cilium_hubble", "k8s"],
      sourcetypes: ["cilium:hubble:flow", "kube:object:pods"],
    });
  });

  it("reports first-use preparation instead of requiring a manual job choice", () => {
    const preparation = preparationForIndexes(
      ["customer_netflow"],
      ["stream:netflow"],
      [],
      [],
      [{ index: "customer_netflow", sourcetype: "stream:netflow", count: 4 }],
    );
    expect(preparation.state).toBe("preparing");
    expect(preparation.sourceIds).toContain("netflow");
    expect(preparation.message).toMatch(/awaiting activation/i);
  });

  it("reports ready after all detected preparation jobs are active", () => {
    const detected = preparationForIndexes(
      ["netflow"],
      [],
      [],
      [],
      [{ index: "netflow", sourcetype: "stream:netflow", count: 4 }],
    );
    const ready = preparationForIndexes(
      ["netflow"],
      [],
      detected.jobs,
      detected.jobs,
      [{ index: "netflow", sourcetype: "stream:netflow", count: 4 }],
    );
    expect(ready.state).toBe("ready");
    expect(ready.message).toMatch(/coverage/i);
  });

  it("distinguishes unavailable source inspection from no visible data", () => {
    expect(preparationForIndexes(undefined).state).toBe("unavailable");
    expect(preparationForIndexes(["customer_events"]).state).toBe("no_data");
  });

  it("builds a bounded probe only from valid granted indexes", () => {
    expect(sourceProbeSearch(["customer_netflow", "bad name"])).toContain(
      "index=customer_netflow",
    );
    expect(sourceProbeSearch(["*"])).toBeUndefined();
  });

  it("requires an observed index and sourcetype pair", () => {
    expect(
      detectedSourceIdsFromProbe([
        { index: "customer_netflow", sourcetype: "stream:netflow", count: 4 },
      ]),
    ).toContain("netflow");
    expect(
      detectedSourceIdsFromProbe([
        { index: "netflow", sourcetype: "unrelated:type", count: 4 },
      ]),
    ).toEqual([]);
  });

  it("does not call a scheduled job covered until coverage is current", () => {
    const pending = preparationForIndexes(
      ["netflow"],
      ["stream:netflow"],
      jobsForSources(["netflow"]),
      [],
      [{ index: "netflow", sourcetype: "stream:netflow", count: 4 }],
    );
    expect(pending.state).toBe("preparing");
  });

  it("ignores ungranted indexes and invalid probe counts", () => {
    const row = { index: "netflow", sourcetype: "stream:netflow", count: 1 };
    expect(
      preparationForIndexes(["other"], [], [], [], [row]).sourceIds,
    ).toEqual([]);
    for (const count of [undefined, 0, NaN, "n/a", 1.5, "-1"])
      expect(detectedSourceIdsFromProbe([{ ...row, count }])).toEqual([]);
    const jobs = ["ADM - Conversation rollup"];
    const result = preparationForIndexes(
      ["netflow"],
      [],
      jobs,
      [],
      [row],
      jobs,
    );
    expect(result.jobs).toEqual(jobs);
    expect(result.message).toMatch(/unverified/);
  });
});

describe("formatDuration", () => {
  it("formats durations consistently without misleading rounding", async () => {
    const { formatDuration } = await import("../pages/SetupPage");
    expect(formatDuration(0)).toBe("");
    expect(formatDuration(Number.NaN)).toBe("");
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(60)).toBe("1m");
    expect(formatDuration(90)).toBe("1.5m");
    expect(formatDuration(300)).toBe("5m");
    expect(formatDuration(3600)).toBe("1h");
    expect(formatDuration(5400)).toBe("90m");
    expect(formatDuration(5430)).toBe("1.5h");
    expect(formatDuration(86400)).toBe("1d");
  });
});
