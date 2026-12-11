import { describe, expect, it } from "vitest";
import { PROTOCOL_LENS_IDS } from "../protocols/shared/contract";
import {
  QUICK_JUMP_PROTOCOLS,
  buildQuickJumpItems,
  filterQuickJumpItems,
  isSafeJumpHref,
  parseRecentItems,
} from "./quickJumpCatalog";

describe("buildQuickJumpItems", () => {
  it("includes Map and preserves ?mode=demo on the Map href", () => {
    const items = buildQuickJumpItems("?mode=demo");
    const map = items.find((item) => item.label === "Map");
    expect(map).toBeDefined();
    expect(map?.group).toBe("Pages");
    expect(map?.href).toContain("mode=demo");
  });

  it("includes DNS Operations and Multicast in the Protocols group", () => {
    const items = buildQuickJumpItems("");
    expect(
      items.some(
        (item) =>
          item.group === "Protocols" && item.label.includes("DNS Operations"),
      ),
    ).toBe(true);
    expect(
      items.some(
        (item) =>
          item.group === "Protocols" && item.label.includes("Multicast"),
      ),
    ).toBe(true);
  });
});

describe("filterQuickJumpItems", () => {
  it("matches Routing and/or EVPN for query bgp", () => {
    const matches = filterQuickJumpItems(buildQuickJumpItems(""), "bgp");
    expect(matches.length).toBeGreaterThan(0);
    expect(
      matches.some(
        (item) => item.label.includes("Routing") || item.label.includes("EVPN"),
      ),
    ).toBe(true);
  });

  it("adds device and Explore Actions for an IPv4 query without a partial endpoint link", () => {
    const matches = filterQuickJumpItems(
      buildQuickJumpItems("?mode=live"),
      "10.42.0.15",
    );
    expect(
      matches.some(
        (item) => item.group === "Actions" && item.href.includes("device"),
      ),
    ).toBe(true);
    expect(
      matches.some(
        (item) =>
          item.group === "Actions" &&
          item.href.includes("find=10.42.0.15") &&
          item.href.includes("applications"),
      ),
    ).toBe(true);
    expect(
      matches.some(
        (item) => item.group === "Actions" && item.href.includes("endpoint_ip"),
      ),
    ).toBe(false);
  });

  it("omits Actions for Find injection text", () => {
    const matches = filterQuickJumpItems(
      buildQuickJumpItems("?mode=live"),
      '10.42.0.15"|delete',
    );
    expect(matches.filter((item) => item.group === "Actions")).toHaveLength(0);
  });
});

describe("QUICK_JUMP_PROTOCOLS", () => {
  it("ids match PROTOCOL_LENS_IDS 1:1", () => {
    expect(QUICK_JUMP_PROTOCOLS.map((lens) => lens.id)).toEqual([
      ...PROTOCOL_LENS_IDS,
    ]);
  });
});

describe("parseRecentItems", () => {
  it("drops invalid hrefs such as //evil.test and javascript:alert(1)", () => {
    const recent = parseRecentItems(
      JSON.stringify([
        { href: "//evil.test", label: "Evil", id: "evil" },
        { href: "javascript:alert(1)", label: "xss", id: "xss" },
        { href: "/app/splunk_adm/map", label: "Map", id: "page-map" },
      ]),
    );
    expect(recent).toEqual([
      expect.objectContaining({
        id: "recent-page-map",
        label: "Map",
        href: "/app/splunk_adm/map",
        group: "Recent",
      }),
    ]);
  });

  it("rejects same-origin paths outside Application Atlas", () => {
    expect(isSafeJumpHref("/en-US/account/logout")).toBe(false);
    expect(isSafeJumpHref("/app/splunk_adm/map")).toBe(true);
    expect(isSafeJumpHref("/applications?mode=demo")).toBe(true);
  });
});
