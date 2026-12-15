import { describe, expect, it } from "vitest";
import { normalizeAciFabricSnapshot } from "./aciFabric";
import snapshot from "../../../fixtures/cv-observations/aci_snapshot.json";

describe("Cisco Validated observation fixture", () => {
  it("passes the production ACI snapshot normalizer", () => {
    const result = normalizeAciFabricSnapshot(
      [{ snapshot: JSON.stringify(snapshot) }],
      snapshot.as_of + 1,
    );
    expect(result.scope).toBe("CV");
    expect(result.devices.map((device) => device.role)).toEqual([
      "leaf",
      "spine",
    ]);
    expect(result.links[0]).toMatchObject({
      source: "leaf-101",
      target: "spine-201",
      source_interface: "eth1/49",
    });
  });
});
