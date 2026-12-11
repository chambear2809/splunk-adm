import { describe, expect, it } from "vitest";
import {
  cloudRbacMessage,
  httpStatusOf,
  isForbiddenStatus,
  messageForHttpStatus,
} from "./cloudRbac";

describe("cloudRbac", () => {
  it("names the missing Cloud role on 403 and leaves other statuses generic", () => {
    expect(isForbiddenStatus(403)).toBe(true);
    expect(isForbiddenStatus(503)).toBe(false);
    expect(cloudRbacMessage("adm_investigate")).toContain("adm_investigate");
    expect(cloudRbacMessage("adm_investigate")).toContain("sc_admin");
    expect(messageForHttpStatus(403, "adm_viewer")).toContain("adm_viewer");
    expect(messageForHttpStatus(503, "adm_viewer", "Writes unavailable.")).toBe(
      "Writes unavailable.",
    );
  });

  it("reads HTTP status from REST errors without treating 503 as RBAC", () => {
    expect(httpStatusOf({ status: 403 })).toBe(403);
    expect(httpStatusOf(new Error("unavailable"))).toBeUndefined();
  });
});
