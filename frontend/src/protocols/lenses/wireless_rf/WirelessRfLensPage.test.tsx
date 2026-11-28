import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildWirelessRfAnalysis,
  normalizeWirelessRfRow,
  resolveWirelessRfThresholds,
  WirelessRfLensPage,
  type WirelessRfInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const PROFILE: BaseProtocolProfile = {
  id: "wrf-campus-1",
  source: "protocol_wireless_rf",
  lens: "wireless_rf",
  scope: "prod:campus",
  index: "wireless_idx",
  observer: "wlc-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-wrf-ui-test",
};

function loadFixtureEvents(
  relPath: string,
  hintKind: "meraki_wireless" | "dnac_client" | "wlc_syslog" | "aruba_rf",
  indexName: string,
) {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .map((row) => normalizeWirelessRfRow(row, hintKind))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleResult(capped = false): WirelessRfInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/wireless_rf/meraki_wireless.ndjson",
      "meraki_wireless",
      "cisco_meraki",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/wireless_rf/dnac_wireless.ndjson",
      "dnac_client",
      "cisco_catalyst",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/wireless_rf/wlc_syslog.ndjson",
      "wlc_syslog",
      "netops",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/wireless_rf/aruba_rf_unverified.ndjson",
      "aruba_rf",
      "aruba_idx",
    ),
  ];

  return buildWirelessRfAnalysis({
    events,
    thresholds: resolveWirelessRfThresholds(PROFILE),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_wireless_rf",
        profile: "wrf-campus-1",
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

describe("WirelessRfLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <WirelessRfLensPage
        client={client}
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Wireless RF");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:branch"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Not covered");
    expect(html).toContain("prod:branch");
  });

  it("renders <=4 KPIs with units, <=8 columns, timeline, Not covered for missing RF metrics, and stays under 60 chrome words", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);

    const chromeHtml = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(countVisibleTextWords(chromeHtml)).toBeLessThan(60);

    const html = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("APs down");
    expect(html).toContain("High loss");
    expect(html).toContain("Poor SNR");
    expect(html).toContain("Rogues");
    expect(html).toContain("RF event timeline");
    expect(html).toContain("Aruba RF (Unqualified)");
    expect(html).toContain("Not covered");
    expect(html).not.toContain("alice.corp");
    expect(html).not.toContain("vpnc-primary");

    const headerCount = (html.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={CONFIG}
        initialResult={sampleResult(false)}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(completeHtml).toContain("AP × RF issue");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={CONFIG}
        initialResult={sampleResult(true)}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(cappedHtml).toContain("Unknown");
  });

  it("renders detail drawer with Status first, Exceptions ul.pl-kv-list, CopyableIp for IP and AP, and literal raw-events link", () => {
    const res = sampleResult();
    const targetRow = res.rows.find(
      (r) => r.sourceKind === "wlc_syslog" && r.apIsDown,
    );
    expect(targetRow).toBeDefined();
    expect(targetRow?.neighborIp).toBe("10.20.30.45");

    const html = renderToStaticMarkup(
      <WirelessRfLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={targetRow!.id}
        configuration={CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("<dt>Status</dt>");
    expect(html).toContain("<dt>Exceptions</dt>");
    expect(html).toContain('class="pl-kv-list"');
    expect(html).toContain("Copy IP 10.20.30.45");
    expect(html).toContain("Copy AP ap-bldg2-fl1-09");
    expect(html).toContain("/app/splunk_adm/search?");
  });
});
