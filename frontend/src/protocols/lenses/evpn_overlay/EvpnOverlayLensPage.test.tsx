import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  EvpnOverlayLensPage,
  buildEvpnOverlayAnalysis,
  normalizeEvpnOverlayRow,
  resolveEvpnOverlayThresholds,
  type EvpnOverlayInvestigationResult,
  type NormalizedEvpnOverlayEvent,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const YANG_GRPC_PROFILE: BaseProtocolProfile = {
  id: "evpn-yang-grpc",
  source: "protocol_evpn_overlay",
  lens: "evpn_overlay",
  scope: "prod:dc1",
  index: "netmetrics",
  observer: "otel-yang-grpc-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
  extra: { sourceKind: "yang_grpc" },
};

const OPENCONFIG_PROFILE: BaseProtocolProfile = {
  id: "evpn-openconfig",
  source: "protocol_evpn_overlay",
  lens: "evpn_overlay",
  scope: "prod:dc1",
  index: "netmetrics_oc",
  observer: "otel-oc-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
  extra: { sourceKind: "openconfig_evpn" },
};

const AUTO_PROFILE: BaseProtocolProfile = {
  ...YANG_GRPC_PROFILE,
  id: "evpn-auto",
  extra: { sourceKind: "auto" },
};

const YANG_CONFIG: ProtocolConfiguration = {
  profiles: [YANG_GRPC_PROFILE],
  fingerprint: "fp-evpn-yang",
};

const MIXED_CONFIG: ProtocolConfiguration = {
  profiles: [YANG_GRPC_PROFILE, OPENCONFIG_PROFILE],
  fingerprint: "fp-evpn-mixed",
};

const AUTO_CONFIG: ProtocolConfiguration = {
  profiles: [AUTO_PROFILE],
  fingerprint: "fp-evpn-auto",
};

function readNdjson(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function sampleResult(capped = false): EvpnOverlayInvestigationResult {
  const thresholds = resolveEvpnOverlayThresholds(YANG_GRPC_PROFILE);
  const yangEvents = readNdjson(
    "fixtures/protocols/evpn_overlay/yang_grpc_evpn.ndjson",
  )
    .map((r) => normalizeEvpnOverlayRow(r, "yang_grpc", thresholds))
    .filter((e): e is NormalizedEvpnOverlayEvent => Boolean(e))
    .map((event) => ({ event, indexName: "netmetrics" }));

  const ocEvents = readNdjson(
    "fixtures/protocols/evpn_overlay/openconfig_evpn_unverified.ndjson",
  )
    .map((r) => normalizeEvpnOverlayRow(r, "openconfig_evpn", thresholds))
    .filter((e): e is NormalizedEvpnOverlayEvent => Boolean(e))
    .map((event) => ({ event, indexName: "netmetrics_oc" }));

  return buildEvpnOverlayAnalysis({
    events: [...yangEvents, ...ocEvents],
    thresholds,
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_evpn_overlay",
        profile: "evpn-yang-grpc",
        state: capped ? "partial" : "complete",
        ...(capped ? { capped: true } : {}),
      },
    ],
    capped,
  });
}

function countVisibleTextWords(html: string): number {
  const stripped = html
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
  return stripped ? stripped.split(" ").length : 0;
}

const noop = () => undefined;

describe("EvpnOverlayLensPage", () => {
  it("never auto-searches on mount and stays under 60 chrome words", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <EvpnOverlayLensPage
        client={client}
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={YANG_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("EVPN Overlay");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
    expect(countVisibleTextWords(html)).toBeLessThan(60);
  });

  it("renders Not covered when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc2"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={YANG_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Not covered");
    expect(html).toContain("prod:dc2");
  });

  it("renders <=4 KPIs with units, <=8 columns, timeline, and Not covered for missing route scale", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);

    const html = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={MIXED_CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("NVE peers down");
    expect(html).toContain("VNI-VRF mismatches");
    expect(html).toContain("Peak EVPN routes");
    expect(html).toContain("Hold-time anomalies");
    expect(html).toContain("EVPN overlay timeline");
    expect(html).toContain("Show all (10)");

    const headerCount = (html.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);

    // When a BGP EVPN row lacks route_count, the table renders "Not covered" (never 0)
    const missingScaleOnly = buildEvpnOverlayAnalysis({
      events: [
        {
          event: normalizeEvpnOverlayRow(
            {
              _time: EARLIEST + 60,
              host: "leaf-104.dc1.example",
              bgp_peer: "10.255.0.2",
              vrf: "default",
              hold_time: 90,
              status: 6,
            },
            "yang_grpc",
            resolveEvpnOverlayThresholds(YANG_GRPC_PROFILE),
            "iosxe",
          )!,
          indexName: "netmetrics",
        },
      ],
      thresholds: resolveEvpnOverlayThresholds(YANG_GRPC_PROFILE),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_evpn_overlay",
          profile: "evpn-yang-grpc",
          state: "complete",
        },
      ],
      capped: false,
    });
    const missingHtml = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={YANG_CONFIG}
        initialResult={missingScaleOnly}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(missingHtml).toContain("Not covered");
  });

  it("renders Matrix view with AdjacencyOverlay and HeatMatrix (none_observed vs unknown when capped)", () => {
    const completeHtml = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={MIXED_CONFIG}
        initialResult={sampleResult(false)}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(completeHtml).toContain("VTEP ↔ overlay peer adjacencies");
    expect(completeHtml).toContain("VTEP × VNI / peer");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={MIXED_CONFIG}
        initialResult={sampleResult(true)}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(cappedHtml).toContain("Unknown");
  });

  it("renders Detail Drawer with Status first, explicit Alpha receiver notice, CopyableIp, ul.pl-kv-list, and literal | mstats link", () => {
    const res = sampleResult();
    const surgeRow = res.rows.find(
      (r) => r.recordKind === "bgp_evpn" && r.routeScaleSurge,
    );
    expect(surgeRow).toBeDefined();

    const html = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={surgeRow!.id}
        configuration={MIXED_CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    const statusIdx = html.indexOf("<dt>Status</dt>");
    const vtepIdx = html.indexOf("<dt>VTEP</dt>");
    expect(statusIdx).toBeGreaterThan(-1);
    expect(statusIdx).toBeLessThan(vtepIdx);
    expect(html).toContain("<dt>Receiver Maturity</dt>");
    expect(html).toContain("Alpha (Opt-in)");
    expect(html).toContain("<dt>Exceptions</dt>");
    expect(html).toContain('class="pl-kv-list"');
    expect(html).toContain("Copy VTEP");
    expect(html).toContain("/app/splunk_adm/search?");
    expect(html).toContain("mstats");

    const missingScaleRow = res.rows.find(
      (r) => r.device === "leaf-104.dc1.example" && r.recordKind === "bgp_evpn",
    );
    expect(missingScaleRow).toBeDefined();
    const missingScaleHtml = renderToStaticMarkup(
      <EvpnOverlayLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={missingScaleRow!.id}
        configuration={MIXED_CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(missingScaleHtml).toContain("<dt>EVPN Routes</dt>");
    expect(missingScaleHtml).toContain("Not covered");
  });

  it("enables 1d/7d metricsPresets when active profiles are mstats-only (yang_grpc, openconfig_evpn, auto)", () => {
    for (const cfg of [YANG_CONFIG, MIXED_CONFIG, AUTO_CONFIG]) {
      const html = renderToStaticMarkup(
        <EvpnOverlayLensPage
          live
          scope="prod:dc1"
          scopes={["prod:dc1"]}
          earliest={EARLIEST}
          latest={LATEST}
          view="overview"
          configuration={cfg}
          onChangeParams={noop}
          onBackToHub={noop}
          onRefreshConfig={noop}
        />,
      );
      expect(html).toContain(">1d<");
      expect(html).toContain(">7d<");
    }
  });
});
