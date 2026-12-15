import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../data/searchClient";
import { pageURL } from "../app/urlState";
import {
  applyProtocolParamPatch,
  hubSummaryVerdict,
  hubSearchWindow,
  hubLensVisible,
  namedAttentionVerdict,
  ProtocolsPage,
  sortHubLenses,
} from "./ProtocolsPage";
import { protocolLink } from "./inputs";
import { PROTOCOL_LENSES } from "./registry";
import type { ProtocolLensId, ProtocolLensSummary } from "./shared/contract";

describe("ProtocolsPage hub landing", () => {
  it("keeps the requested hub window and bounds event searches after metrics drilldown", () => {
    expect(hubSearchWindow(1797307500, 1797307650)).toEqual({
      earliest: 1797307500,
      latest: 1797307650,
    });
    expect(hubSearchWindow(100, 86500)).toEqual({
      earliest: 82900,
      latest: 86500,
    });
  });
  it("does not report unknown or mixed coverage as no active exceptions", () => {
    const summary = (
      status: ProtocolLensSummary["status"],
    ): ProtocolLensSummary => ({
      lens: "agent_protocols",
      status,
      verdict: status,
      checkedAt: 1,
      capped: false,
      outcomes: [],
    });
    expect(hubSummaryVerdict([summary("unknown")], [], 1)).toContain(
      "incomplete or unknown coverage",
    );
    expect(
      hubSummaryVerdict([summary("none_observed"), summary("unknown")], [], 2),
    ).toContain("incomplete or unknown coverage");
    expect(hubSummaryVerdict([summary("none_observed")], [], 1)).toContain(
      "no matching activity",
    );
  });
  it("renders Multicast standalone card and all protocol lens cards without auto-searching", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <ProtocolsPage client={client} live={false} theme="light" />,
    );
    expect(html).toContain("Multicast / IGMP");
    for (const lens of PROTOCOL_LENSES) {
      expect(html).toContain(`protocol-card-${lens.id}`);
    }
    expect(search).not.toHaveBeenCalled();
  });

  it("links unconfigured hub verdict to Admin → Setup", () => {
    const html = renderToStaticMarkup(
      <ProtocolsPage live={false} theme="light" />,
    );
    expect(html).toContain("Admin → Setup");
    expect(html).toContain(`href="${pageURL("setup")}"`);
    expect(html).toContain('aria-label="Filter protocol lenses"');
    expect(html).toContain("Filter lenses…");
    expect(html).toContain('aria-label="Lens coverage"');
  });

  it("matches DNS Operations on query dns and hides TCP Health & TLS", () => {
    expect(
      hubLensVisible({
        title: "DNS Operations",
        summary:
          "Resolver errors, latency, answer churn, and search-suffix amplification.",
        query: "dns",
        configured: false,
        coverage: "all",
      }),
    ).toBe(true);
    expect(
      hubLensVisible({
        title: "TCP Health & TLS",
        summary:
          "Client vs server RTT, retransmits, resets, and TLS certificate posture.",
        query: "dns",
        configured: true,
        coverage: "all",
      }),
    ).toBe(false);
  });

  it("hides unconfigured lenses only when coverage is configured", () => {
    expect(
      hubLensVisible({
        title: "DNS Operations",
        summary: "Resolver errors",
        query: "",
        configured: false,
        coverage: "configured",
      }),
    ).toBe(false);
    expect(
      hubLensVisible({
        title: "DNS Operations",
        summary: "Resolver errors",
        query: "",
        configured: false,
        coverage: "all",
      }),
    ).toBe(true);
  });

  it("sorts hub cards attention-first and names the lenses that need attention", () => {
    const lenses = PROTOCOL_LENSES.map((lens) => ({ id: lens.id }));
    const configured = new Map<ProtocolLensId, number>([
      ["drops", 1],
      ["routing", 1],
      ["evpn_overlay", 1],
      ["tcp_tls", 1],
    ]);
    const summary = (
      id: ProtocolLensId,
      status: ProtocolLensSummary["status"],
    ): ProtocolLensSummary => ({
      lens: id,
      status,
      verdict: status,
      checkedAt: 1,
      capped: false,
      outcomes: [],
    });
    const summaries: Partial<Record<ProtocolLensId, ProtocolLensSummary>> = {
      drops: summary("drops", "attention"),
      evpn_overlay: summary("evpn_overlay", "attention"),
      routing: summary("routing", "ok"),
      tcp_tls: summary("tcp_tls", "none_observed"),
    };
    expect(
      sortHubLenses(lenses, configured, summaries).map((l) => l.id),
    ).toEqual([
      "drops",
      "evpn_overlay",
      "routing",
      "tcp_tls",
      ...PROTOCOL_LENSES.map((l) => l.id).filter(
        (id) =>
          id !== "drops" &&
          id !== "evpn_overlay" &&
          id !== "routing" &&
          id !== "tcp_tls",
      ),
    ]);
    expect(namedAttentionVerdict(["Drops", "EVPN Overlay"], 4)).toBe(
      "2 of 4 checked lenses need attention: Drops, EVPN Overlay.",
    );
  });

  it("renders live hub without issuing any SPL search during initial mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <ProtocolsPage client={client} live={true} theme="light" />,
    );
    expect(html).toContain("Protocols");
    expect(search).not.toHaveBeenCalled();
  });

  it("clears filter params from URL state and sanitizes malformed Focus pivot filters", () => {
    const win = { earliest: 1800000000 - 900, latest: 1800000000 };
    const withFilter = applyProtocolParamPatch(
      { lens: "tcp_tls", scope: "dc1", view: "overview" },
      "tcp_tls",
      "dc1",
      win,
      {
        filter: {
          src: "10.0.0.1",
          dst: "10.0.0.2",
          port: "443",
          bidirectional: true,
        },
      },
    );
    expect(withFilter.filter).toEqual({
      src: "10.0.0.1",
      dst: "10.0.0.2",
      port: "443",
      bidirectional: true,
    });

    const cleared = applyProtocolParamPatch(withFilter, "tcp_tls", "dc1", win, {
      filter: undefined,
    });
    expect(cleared.filter).toBeUndefined();
    const qs = protocolLink(cleared, 1800000000);
    expect(qs.has("p_src")).toBe(false);
    expect(qs.has("p_dst")).toBe(false);
    expect(qs.has("p_port")).toBe(false);
    expect(qs.has("p_bidir")).toBe(false);

    const sanitized = applyProtocolParamPatch(
      cleared,
      "interface_health",
      "dc1",
      win,
      {
        filter: {
          device: "leaf1.dc1",
          iface: "eth1/1|bad",
        },
      },
    );
    expect(sanitized.filter).toEqual({ device: "leaf1.dc1" });
  });

  it("keeps the last valid scope, window, view and item when a lens patch is invalid", () => {
    const now = 1800000000;
    const win = { earliest: now - 900, latest: now };
    const current = {
      lens: "tcp_tls" as const,
      scope: "dc1",
      view: "overview" as const,
    };
    const next = applyProtocolParamPatch(
      current,
      "tcp_tls",
      "dc1",
      win,
      {
        scope: "unmapped:x",
        earliest: now - 30 * 86400,
        latest: now,
        view: "bogus" as unknown as "overview",
        item: "bad item|x",
      },
      now,
    );
    expect(next.scope).toBe("dc1");
    expect(next.earliest).toBe(win.earliest);
    expect(next.latest).toBe(win.latest);
    expect(next.view).toBe("overview");
    expect(next.item).toBeUndefined();

    const shifted = applyProtocolParamPatch(
      current,
      "tcp_tls",
      "dc1",
      win,
      { earliest: now - 1800, latest: now - 600, item: "leaf1:[::1]" },
      now,
    );
    expect(shifted.earliest).toBe(now - 1800);
    expect(shifted.latest).toBe(now - 600);
    expect(shifted.item).toBe("leaf1:[::1]");
  });

  it("drops endpoint filters that the SPL literal quoter would reject", () => {
    const win = { earliest: 1800000000 - 900, latest: 1800000000 };
    const next = applyProtocolParamPatch(
      { lens: "tcp_tls", scope: "dc1", view: "overview" },
      "tcp_tls",
      "dc1",
      win,
      { filter: { src: "[2001:db8::1]", dst: "2001:db8::2" } },
    );
    expect(next.filter).toEqual({ dst: "2001:db8::2" });
  });

  it("persists extra metric picks, preserves open drawer item, and drops unknown catalog ids", () => {
    const win = { earliest: 1800000000 - 900, latest: 1800000000 };
    const next = applyProtocolParamPatch(
      { lens: "ai_fabric", scope: "dc1", view: "overview", item: "row-1" },
      "ai_fabric",
      "dc1",
      win,
      { extraMetrics: ["symbol_errors", "pfc_watchdog", "not_a_metric"] },
    );
    expect(next.extraMetrics).toEqual(["symbol_errors"]);
    expect(next.item).toBe("row-1");
    const qs = protocolLink(next, 1800000000);
    expect(qs.get("p_xmet")).toBe("symbol_errors");
    const cleared = applyProtocolParamPatch(next, "ai_fabric", "dc1", win, {
      extraMetrics: [],
    });
    expect(cleared.extraMetrics).toBeUndefined();
    expect(cleared.item).toBe("row-1");
  });
});
