import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  RoutingLensPage,
  buildRoutingAnalysis,
  normalizeRoutingDmeRow,
  normalizeRoutingSc4snmpMetricRow,
  normalizeRoutingSc4snmpTrapRow,
  normalizeRoutingSflowBgpRow,
  normalizeRoutingSyslogRow,
  resolveRoutingThresholds,
  type RoutingInvestigationResult,
} from "./index";

const EARLIEST = 1764246600;
const NOW = 1764248400;

const PROFILE: BaseProtocolProfile = {
  id: "routing-dc1",
  source: "protocol_routing",
  lens: "routing",
  scope: "prod:dc1",
  index: "cisco_dc",
  observer: "sc4s-dc1",
  validFrom: EARLIEST - 3600,
  validUntil: NOW + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-routing-test",
};

function sampleRoutingResult(syslogOnly = false): RoutingInvestigationResult {
  const syslogRows = readFileSync(
    "fixtures/protocols/routing/nxos_routing_syslog.ndjson",
    "utf8",
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
  const dmeRows = syslogOnly
    ? []
    : readFileSync("fixtures/protocols/routing/dcn_bgp_dme.ndjson", "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);

  const events = [
    ...syslogRows
      .map((r, i) => normalizeRoutingSyslogRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" })),
    ...dmeRows
      .map((r, i) => normalizeRoutingDmeRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" })),
  ];

  return buildRoutingAnalysis({
    events,
    thresholds: resolveRoutingThresholds(PROFILE),
    earliest: EARLIEST,
    latest: NOW,
    outcomes: [
      {
        source: "protocol_routing",
        profile: "routing-dc1",
        state: "complete",
      },
    ],
    capped: false,
  });
}

const noop = () => undefined;

describe("RoutingLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <RoutingLensPage
        client={client}
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Routing Control Plane");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc2"
        scopes={["prod:dc2"]}
        earliest={EARLIEST}
        latest={NOW}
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

  it("renders Overview with single-sentence verdict, 4 KPIs, flagged-first rows, SwimlaneTimeline, and <60 chrome words", () => {
    const initial = sampleRoutingResult();
    const html = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain('data-testid="protocol-verdict"');
    expect(html).toContain("3 of 5 sessions need attention");
    expect(html.match(/data-testid="protocol-kpi-tile"/g)?.length).toBe(4);
    expect(html).toContain("Down Sessions");
    expect(html).toContain("Total Flaps");
    expect(html).toContain("Tracked Sessions");
    expect(html).toContain("Affected Devices");
    // Healthy rows hidden behind Show all (5) in the overview table
    const tablePart = html.split("Show all (5)")[0];
    expect(tablePart).toContain("leaf1.dc1");
    expect(tablePart).not.toContain("10.255.0.10");
    expect(tablePart).not.toContain("spine1.dc1");
    expect(html).toContain("Show all (5)");
    expect(html).toContain('data-testid="protocol-timeline"');
    expect(html).toContain("Adjacency transitions");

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

  it("renders Matrix view with AdjacencyOverlay and HeatMatrix (none_observed vs unknown when capped)", () => {
    const initial = sampleRoutingResult();
    const completeHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="matrix"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(completeHtml).toContain('data-testid="protocol-adjacency"');
    expect(completeHtml).toContain('data-testid="protocol-heat-matrix"');
    expect(completeHtml).toContain("None observed");
    expect(completeHtml).toContain("leaf1.dc1 to 10.255.0.2");

    const cappedHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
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

  it("renders Detail Drawer with Status chip first, CopyableIp, recent mnemonics, Exceptions list, and literal search link", () => {
    const initial = sampleRoutingResult();
    const drawerHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem="leaf1.dc1__BGP__10.255.0.2"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(drawerHtml).toContain('data-testid="protocol-detail-drawer"');
    expect(drawerHtml).toContain("Peer AS 65002");
    expect(drawerHtml).toContain("Local AS 65001");
    expect(drawerHtml).toContain("BGP-5-ADJCHANGE");
    expect(drawerHtml).toContain("pl-kv-list");
    expect(drawerHtml).toContain("/app/splunk_adm/search?");

    const syslogOnly = sampleRoutingResult(true);
    const syslogDrawerHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem="leaf1.dc1__BGP__10.255.0.2"
        configuration={CONFIG}
        initialResult={syslogOnly}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(syslogDrawerHtml).toContain("Not covered");
  });

  it("enables 24h/7d metricsPresets ONLY when all active scoped profiles are sc4snmp_metrics", () => {
    const metricsProfile: BaseProtocolProfile = {
      ...PROFILE,
      id: "routing-metrics",
      scope: "dc:metrics",
      index: "netmetrics",
      extra: { sourceKind: "sc4snmp_metrics" },
    };
    const trapProfile: BaseProtocolProfile = {
      ...PROFILE,
      id: "routing-traps",
      scope: "dc:traps",
      index: "netops",
      extra: { sourceKind: "sc4snmp_traps" },
    };
    const sflowProfile: BaseProtocolProfile = {
      ...PROFILE,
      id: "routing-sflow",
      scope: "dc:sflow",
      index: "sflow",
      extra: { sourceKind: "sflow_bgp" },
    };
    const mixedConfig: ProtocolConfiguration = {
      profiles: [
        PROFILE,
        metricsProfile,
        trapProfile,
        sflowProfile,
        {
          ...PROFILE,
          id: "routing-mixed-dme",
          scope: "dc:mixed",
          extra: { sourceKind: "dme" },
        },
        {
          ...metricsProfile,
          id: "routing-mixed-metrics",
          scope: "dc:mixed",
        },
      ],
      fingerprint: "fp-routing-presets",
    };

    const metricsHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="dc:metrics"
        scopes={["dc:metrics", "prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={mixedConfig}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(metricsHtml).toContain(">1d<");
    expect(metricsHtml).toContain(">7d<");

    for (const nonMetricsScope of [
      "prod:dc1",
      "dc:traps",
      "dc:sflow",
      "dc:mixed",
    ]) {
      const html = renderToStaticMarkup(
        <RoutingLensPage
          live
          scope={nonMetricsScope}
          scopes={["dc:metrics", nonMetricsScope]}
          earliest={EARLIEST}
          latest={NOW}
          view="overview"
          configuration={mixedConfig}
          onChangeParams={noop}
          onBackToHub={noop}
          onRefreshConfig={noop}
        />,
      );
      expect(html).not.toContain(">1d<");
      expect(html).not.toContain(">7d<");
      expect(html).toContain(">15m<");
      expect(html).toContain(">60m<");
    }
  });

  it("renders SNMP/trap source labels, Not covered prefixes/ASN, and sFlow AS-path context without marking BGP health OK", () => {
    const metricEvent = normalizeRoutingSc4snmpMetricRow(
      {
        host: "edge-bgp-01.dc1",
        peer_ip: "198.51.100.10",
        bgpPeerState: 6,
        bgpPeerRemoteAs: 65201,
      },
      0,
    )!;
    const trapEvent = normalizeRoutingSc4snmpTrapRow(
      {
        _time: EARLIEST + 120,
        host: "edge-ospf-01.dc1",
        sourcetype: "sc4snmp:traps",
        trap_name: "ospfNbrStateChange",
        neighbor_ip: "198.51.100.13",
        ospfNbrState: 1,
      },
      1,
    )!;
    const snmpAndTrapResult = buildRoutingAnalysis({
      events: [
        { event: metricEvent, indexName: "netmetrics" },
        { event: trapEvent, indexName: "netops" },
      ],
      thresholds: resolveRoutingThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_routing", state: "complete" }],
      capped: false,
    });
    const snmpHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={snmpAndTrapResult.rows[0].id}
        configuration={CONFIG}
        initialResult={snmpAndTrapResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(snmpHtml).toContain("SNMP trap");
    expect(snmpHtml).toContain("Not covered");
    expect(snmpHtml).toContain("Show all (2)");

    const sflowEvent = normalizeRoutingSflowBgpRow(
      {
        _time: EARLIEST + 60,
        host: "stream-fwd-01",
        sourcetype: "stream:sflow",
        exporter_ip: "192.0.2.21",
        src_ip: "10.42.0.20",
        dest_ip: "203.0.113.50",
        as_path: "65200 65300",
        next_hop_address: "192.0.2.1",
        bytes: 1478,
        packets: 1,
      },
      0,
    )!;
    const sflowResult = buildRoutingAnalysis({
      events: [{ event: sflowEvent, indexName: "sflow" }],
      thresholds: resolveRoutingThresholds(),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [{ source: "protocol_routing", state: "complete" }],
      capped: false,
    });
    const sflowHtml = renderToStaticMarkup(
      <RoutingLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={sflowResult.rows[0].id}
        configuration={CONFIG}
        initialResult={sflowResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(sflowHtml).toContain("sFlow BGP");
    expect(sflowHtml).toContain("65200 65300");
    expect(sflowHtml).toContain("192.0.2.1");
    expect(sflowHtml).toContain("Not covered");
    expect(sflowHtml).toContain("BGP session health is Not covered");
  });
});
