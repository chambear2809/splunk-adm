import { describe, expect, it } from "vitest";
import {
  detectedSourceIds,
  jobsForSources,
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
});
