import { describe, expect, it } from "vitest";
import { srchFilterFor } from "./TenantScoping";

describe("srchFilterFor", () => {
  it("quotes a routing scope for Splunk role srchFilter", () => {
    expect(srchFilterFor("tenant_a")).toBe('scope="tenant_a"');
    expect(srchFilterFor('evil"or')).toBe('scope="evilor"');
  });
});
