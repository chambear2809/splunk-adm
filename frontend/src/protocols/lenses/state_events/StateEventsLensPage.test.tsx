import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  StateEventsLensPage,
  buildStateEventsAnalysis,
  normalizeAciFaultEventRow,
  normalizeChangeMarkerRow,
  normalizeStateMultiVendorRow,
  normalizeStateSyslogRow,
  resolveStateEventsThresholds,
  type StateEventsInvestigationResult,
} from "./index";

const EARLIEST = 1764246600;
const NOW = 1764248400;

const PROFILE: BaseProtocolProfile = {
  id: "state-events-dc1",
  source: "protocol_state_events",
  lens: "state_events",
  scope: "prod:dc1",
  index: "cisco_dc",
  observer: "sc4s-dc1",
  validFrom: EARLIEST - 3600,
  validUntil: NOW + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-state-events-test",
};

function sampleStateEventsResult(): StateEventsInvestigationResult {
  const syslogRows = readFileSync(
    "fixtures/protocols/state_events/nxos_state_syslog.ndjson",
    "utf8",
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
  const aciRows = readFileSync(
    "fixtures/protocols/state_events/aci_fault_event.ndjson",
    "utf8",
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);

  const events = [
    ...syslogRows
      .map((r, i) => normalizeStateSyslogRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" })),
    ...aciRows
      .map((r, i) => normalizeAciFaultEventRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" })),
  ];

  return buildStateEventsAnalysis({
    events,
    thresholds: resolveStateEventsThresholds(PROFILE),
    earliest: EARLIEST,
    latest: NOW,
    outcomes: [
      {
        source: "protocol_state_events",
        profile: "state-events-dc1",
        state: "complete",
      },
    ],
    capped: false,
  });
}

const noop = () => undefined;

describe("StateEventsLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(html).toContain("State-Change Timeline");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <StateEventsLensPage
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

  it("renders Overview with verdict, <=4 KPIs, flagged-first rows, SwimlaneTimeline, DistributionBar, and <60 chrome words", () => {
    const initial = sampleStateEventsResult();
    const html = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(html).toContain("14 state changes across 6 devices");
    expect(html.match(/data-testid="protocol-kpi-tile"/g)?.length).toBe(4);
    expect(html).toContain("State Events");
    expect(html).toContain("Critical / Error");
    expect(html).toContain("Burst Devices");

    // Healthy rows hidden behind Show all (6) in the overview table
    const tablePart = html.split("Show all (6)")[0];
    expect(tablePart).toContain("192.0.2.11");
    expect(tablePart).toContain("pod-1/node-201");
    expect(tablePart).not.toContain("spine-01");
    expect(html).toContain("Show all (6)");

    expect(html).toContain('data-testid="protocol-timeline"');
    expect(html).toContain("Device timeline");
    expect(html).toContain('data-testid="protocol-distribution-bar"');
    expect(html).toContain("Operational domains");

    const stripped = html
      .replace(/<svg[\s\S]*?<\/svg>/g, " ")
      .replace(
        /<div class="pl-dist-list" data-pl-data="true">[\s\S]*?<\/section>/g,
        "</section>",
      )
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

  it("renders Matrix view with Device × operational domain HeatMatrix (none_observed vs unknown when capped/partial)", () => {
    const initial = sampleStateEventsResult();
    const completeHtml = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(completeHtml).toContain('data-testid="protocol-heat-matrix"');
    expect(completeHtml).toContain("None observed");
    expect(completeHtml).toContain("192.0.2.11 to HSRP/VRRP");

    const cappedHtml = renderToStaticMarkup(
      <StateEventsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="matrix"
        configuration={CONFIG}
        initialResult={{ ...initial, capped: true, bannerState: "partial" }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(cappedHtml).toContain("Unknown");
  });

  it("renders Detail Drawer with Status first, CopyableIp, transitions list, HSRP/VRRP syslog note, and literal search link", () => {
    const initial = sampleStateEventsResult();
    const drawerHtml = renderToStaticMarkup(
      <StateEventsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem="192.0.2.11"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(drawerHtml).toContain('data-testid="protocol-detail-drawer"');
    expect(drawerHtml).toContain("Copy device 192.0.2.11");
    expect(drawerHtml).toContain("pl-kv-list");
    expect(drawerHtml).toContain(
      "HSRP/VRRP transitions are qualified via syslog only",
    );
    expect(drawerHtml).toContain("ETHPORT-3-IF_DOWN_LINK_FAILURE");
    expect(drawerHtml).toContain("/app/splunk_adm/search?");
  });

  it("renders multi-vendor operational events on SwimlaneTimeline, HeatMatrix, and Detail Drawer", () => {
    const mvRows = readFileSync(
      "fixtures/protocols/state_events/multi_vendor_state_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const events = mvRows
      .map((r, i) => normalizeStateMultiVendorRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "cisco_dc" }));

    const initial = buildStateEventsAnalysis({
      events,
      thresholds: resolveStateEventsThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          profile: "state-events-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const overviewHtml = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(overviewHtml).toContain('data-testid="protocol-timeline"');
    expect(overviewHtml).toContain("eos-spine-01");
    expect(overviewHtml).toContain("pa-fw-01");
    expect(overviewHtml).toContain("bigip-01");

    const matrixHtml = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(matrixHtml).toContain('data-testid="protocol-heat-matrix"');
    expect(matrixHtml).toContain("eos-spine-01");
    expect(matrixHtml).toContain("BGP/OSPF/BFD");
    expect(matrixHtml).toContain("HSRP/VRRP");

    const drawerHtml = renderToStaticMarkup(
      <StateEventsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem="eos-spine-01"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(drawerHtml).toContain('data-testid="protocol-detail-drawer"');
    expect(drawerHtml).toContain("SC4S Arista EOS");
    expect(drawerHtml).toContain("BGP-3-ADJCHANGE");
  });

  it("renders redacted change-marker overlay on SwimlaneTimeline and device drawer without leaking sensitive text", () => {
    const mvRows = readFileSync(
      "fixtures/protocols/state_events/multi_vendor_state_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const overlayRows = readFileSync(
      "fixtures/protocols/state_events/change_overlay.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    const events = mvRows
      .filter((r) => r.sourcetype === "pan:system")
      .map((r, i) => normalizeStateMultiVendorRow(r, i))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "netops" }));

    const changeMarkers = overlayRows
      .map((r, i) =>
        normalizeChangeMarkerRow(
          {
            ...r,
            cmd: "LEAKED_CMD",
            user: "LEAKED_USER",
            short_description: "LEAKED_SNOW_DESC",
          },
          i,
          { earliest: EARLIEST, latest: NOW },
        ),
      )
      .filter((m): m is NonNullable<typeof m> => Boolean(m));

    const initial = buildStateEventsAnalysis({
      events,
      thresholds: resolveStateEventsThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        {
          source: "protocol_state_events",
          profile: "state-events-dc1",
          state: "complete",
        },
      ],
      capped: false,
      changeMarkers,
      includeChangeMarkers: true,
    });

    const overviewHtml = renderToStaticMarkup(
      <StateEventsLensPage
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
    expect(overviewHtml).toContain('data-testid="protocol-timeline"');
    expect(overviewHtml).toContain("pl-mark-info");
    expect(overviewHtml).toContain("pl-mark-neutral");
    expect(overviewHtml).toContain("Config commit (redacted)");
    expect(overviewHtml).toContain("Change window · CHG0030001 (Closed)");
    expect(overviewHtml).not.toContain("LEAKED_CMD");
    expect(overviewHtml).not.toContain("LEAKED_USER");
    expect(overviewHtml).not.toContain("LEAKED_SNOW_DESC");

    const drawerHtml = renderToStaticMarkup(
      <StateEventsLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem="pa-fw-01"
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(drawerHtml).toContain("Change context");
    expect(drawerHtml).toContain("pan_config");
    expect(drawerHtml).toContain("75230091");
    expect(drawerHtml).toContain("CHG0030001");
    expect(drawerHtml).not.toContain("LEAKED_CMD");
    expect(drawerHtml).not.toContain("LEAKED_USER");
    expect(drawerHtml).not.toContain("LEAKED_SNOW_DESC");
  });
});
