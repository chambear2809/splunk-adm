import { describe, expect, it } from "vitest";
import { draftObserversFromRows } from "./observerDrafts";

describe("draftObserversFromRows", () => {
  it("proposes unique lowercase exporters and skips stored observers", () => {
    expect(
      draftObserversFromRows(
        [
          { sourcetype: "stream:netflow", exporter_ip: "10.0.0.8" },
          { sourcetype: "stream:netflow", exporter_ip: "10.0.0.8" },
          { sourcetype: "cisco:dc:aci:class", exporter_ip: "10.0.0.9" },
          { sourcetype: "stream:netflow", exporter_ip: "10.0.0.1" },
        ],
        [{ observer: "10.0.0.1" }],
      ),
    ).toEqual([
      {
        observer_kind: "exporter",
        observer: "10.0.0.8",
        scope: "",
        mapping_status: "mapped",
      },
      {
        observer_kind: "apic",
        observer: "10.0.0.9",
        scope: "",
        mapping_status: "mapped",
      },
    ]);
  });
});
