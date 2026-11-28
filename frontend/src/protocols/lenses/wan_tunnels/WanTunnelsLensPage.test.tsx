import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildWanTunnelsAnalysis,
  normalizeWanTunnelsRow,
  resolveWanTunnelsThresholds,
  WanTunnelsLensPage,
  type WanTunnelsInvestigationResult,
} from "./index";

const EARLIEST = 1791373700;
const LATEST = 1791374500;

const PROFILE: BaseProtocolProfile = {
  id: "wan-sdwan-dc1",
  source: "protocol_wan_tunnels",
  lens: "wan_tunnels",
  scope: "prod:dc1",
  index: "cisco_sdwan",
  observer: "vmanage-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-wan-ui-test",
};

function loadFixtureEvents(path: string, indexName: string) {
  return readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .map((line) => {
      const env = JSON.parse(line) as {
        time: number;
        host: string;
        sourcetype: string;
        event: Record<string, unknown>;
      };
      return normalizeWanTunnelsRow({
        _time: env.time,
        host: env.host,
        sourcetype: env.sourcetype,
        ...env.event,
      });
    })
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleWanResult(
  overrides?: Partial<{ lossWarnPct: number }>,
): WanTunnelsInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/wan_tunnels/catalyst_sdwan.ndjson",
      "cisco_sdwan",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/wan_tunnels/meraki_wan.ndjson",
      "meraki",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/wan_tunnels/pan_fortigate_wan.ndjson",
      "pan",
    ),
  ];

  return buildWanTunnelsAnalysis({
    events,
    thresholds: resolveWanTunnelsThresholds({
      ...PROFILE,
      ...(overrides ? { extra: overrides } : {}),
    }),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_wan_tunnels",
        profile: "wan-sdwan-dc1",
        state: "complete",
      },
    ],
    capped: false,
  });
}

const noop = () => undefined;

describe("WanTunnelsLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        client={client}
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("WAN Tunnels &amp; SLA");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc2"
        scopes={["prod:dc2"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain('data-testid="protocol-state-unavailable"');
    expect(html).toContain("Not covered");
  });

  it("renders Overview with verdict above the fold, <=4 KPIs, <=8 columns, SwimlaneTimeline, and <60 chrome words", () => {
    const initial = sampleWanResult();
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain('data-testid="protocol-verdict"');
    expect(html).toContain("need attention");
    expect(html.match(/data-testid="protocol-kpi-tile"/g)?.length).toBe(4);
    expect(html).toContain("SLA Breaches");
    expect(html).toContain("Peak Loss");
    expect(html).toContain("Peak Latency");
    expect(html).toContain("Tunnel Flaps");
    expect(html).toContain('data-testid="protocol-timeline"');
    expect(html).toContain("Flaps &amp; SLA transitions");
    expect(html).toContain("Show all (9)");
    expect(html).not.toContain("&gt;=");

    // Column count <= 8
    expect(html.match(/<th scope="col"/g)?.length).toBe(8);

    const stripped = html
      .replace(/<svg[\s\S]*?<\/svg>/g, " ")
      .replace(
        /<([a-z0-9-]+)[^>]*data-pl-data="true"[^>]*>[\s\S]*?<\/\1>/g,
        " ",
      )
      .replace(/<span class="atlas-visually-hidden">[^<]*<\/span>/g, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&amp;/g, "&")
      .trim();
    const words = stripped.split(/\s+/).filter(Boolean);
    expect(words.length).toBeLessThan(60);
  });

  it("renders StatusChip not_covered (never dash or synthetic 0%) when SLA metrics are missing", () => {
    const linkOnly = buildWanTunnelsAnalysis({
      events: [
        {
          event: normalizeWanTunnelsRow(
            {
              _time: EARLIEST + 25,
              host: "edge-branch-02",
              sourcetype: "cisco:sdwan:linkhealth",
              site_id: "site-102",
              ifname: "GigabitEthernet0/0/1",
              state: "up",
            },
            "catalyst_sdwan",
          )!,
          indexName: "cisco_sdwan",
        },
      ],
      thresholds: resolveWanTunnelsThresholds(PROFILE),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        initialResult={linkOnly}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("pl-status-not_covered");
    expect(html).toContain("Not covered");
    expect(html).not.toContain("0%");
  });

  it("renders Matrix view with None observed when complete, Unknown when capped, and top reason in attention cells", () => {
    const initial = sampleWanResult();
    const completeHtml = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(completeHtml).toContain('data-testid="protocol-heat-matrix"');
    expect(completeHtml).toContain("Loss 3.4%");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={CONFIG}
        initialResult={{ ...initial, capped: true }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(cappedHtml).toContain("Unknown");
  });

  it("renders Detail Drawer with Status first, Exceptions pl-kv-list, CopyableIp, and literal() raw link", () => {
    const initial = sampleWanResult();
    const sdwanRow = initial.rows.find(
      (r) => r.sourceFamily === "catalyst_sdwan" && r.attention,
    )!;
    const drawerHtml = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={sdwanRow.id}
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(drawerHtml).toContain('data-testid="protocol-detail-drawer"');
    expect(drawerHtml).toContain("<dt>Status</dt>");
    expect(drawerHtml).toContain("Copy local IP 10.255.1.11");
    expect(drawerHtml).toContain("Copy remote IP 10.255.0.1");
    expect(drawerHtml).toContain("pl-kv-list");
    expect(drawerHtml).toContain("Loss 3.4% (≥ 2%)");
    expect(drawerHtml).toContain("/app/splunk_adm/search?");
  });

  it("uses None observed wording on empty complete result", () => {
    const emptyResult = buildWanTunnelsAnalysis({
      events: [],
      thresholds: resolveWanTunnelsThresholds(PROFILE),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(emptyResult.verdictStatus).toBe("none_observed");
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        initialResult={emptyResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain('data-testid="protocol-state-empty"');
    expect(html).toContain("None observed");
  });

  it("renders Aruba EdgeConnect sourceKind visibly with Unqualified label and not_covered for missing SLA", () => {
    const ecEvents = loadFixtureEvents(
      "fixtures/protocols/wan_tunnels/aruba_edgeconnect_unverified.ndjson",
      "aruba_sdwan",
    );
    const ecResult = buildWanTunnelsAnalysis({
      events: ecEvents,
      thresholds: resolveWanTunnelsThresholds({
        ...PROFILE,
        extra: { sourceKind: "aruba_edgeconnect" },
      }),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-aruba-ec",
          state: "complete",
        },
      ],
      capped: false,
    });
    const html = renderToStaticMarkup(
      <WanTunnelsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        initialResult={ecResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Aruba EdgeConnect (Unqualified)");
    expect(html).toContain('data-source-kind="aruba_edgeconnect"');
    expect(html).toContain("pl-status-not_covered");
    expect(html.match(/data-testid="protocol-kpi-tile"/g)?.length).toBe(4);
    expect(html.match(/<th scope="col"/g)?.length).toBe(8);
  });
});
