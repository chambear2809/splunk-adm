import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  OpticsHardwareLensPage,
  buildOpticsHardwareAnalysis,
  normalizeMerakiOpticsRows,
  normalizeSc4snmpOpticsRow,
  resolveOpticsHardwareThresholds,
  type NormalizedOpticsHardwareEvent,
  type OpticsHardwareInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const SC4SNMP_PROFILE: BaseProtocolProfile = {
  id: "optics-sc4snmp",
  source: "protocol_optics_hardware",
  lens: "optics_hardware",
  scope: "prod:dc1",
  index: "netmetrics",
  observer: "sc4snmp-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
  extra: { sourceKind: "sc4snmp_metrics" },
};

const MERAKI_PROFILE: BaseProtocolProfile = {
  id: "optics-meraki",
  source: "protocol_optics_hardware",
  lens: "optics_hardware",
  scope: "prod:dc1",
  index: "meraki_idx",
  observer: "meraki-api",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
  extra: { sourceKind: "meraki_optics" },
};

const AUTO_PROFILE: BaseProtocolProfile = {
  ...SC4SNMP_PROFILE,
  id: "optics-auto",
  extra: { sourceKind: "auto" },
};

const METRICS_ONLY_CONFIG: ProtocolConfiguration = {
  profiles: [SC4SNMP_PROFILE],
  fingerprint: "fp-optics-metrics",
};

const MIXED_CONFIG: ProtocolConfiguration = {
  profiles: [SC4SNMP_PROFILE, MERAKI_PROFILE],
  fingerprint: "fp-optics-mixed",
};

const AUTO_CONFIG: ProtocolConfiguration = {
  profiles: [AUTO_PROFILE],
  fingerprint: "fp-optics-auto",
};

function readNdjson(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function sampleResult(capped = false): OpticsHardwareInvestigationResult {
  const scThresholds = resolveOpticsHardwareThresholds(SC4SNMP_PROFILE);
  const merakiThresholds = resolveOpticsHardwareThresholds(MERAKI_PROFILE);

  const scEvents = readNdjson(
    "fixtures/protocols/optics_hardware/sc4snmp_optics.ndjson",
  )
    .map((r) => normalizeSc4snmpOpticsRow(r, scThresholds))
    .filter((e): e is NormalizedOpticsHardwareEvent => Boolean(e))
    .map((event) => ({ event, indexName: "netmetrics" }));

  const merakiEvents = readNdjson(
    "fixtures/protocols/optics_hardware/meraki_optics.ndjson",
  )
    .flatMap((r) => normalizeMerakiOpticsRows(r, merakiThresholds))
    .map((event) => ({ event, indexName: "meraki_idx" }));

  return buildOpticsHardwareAnalysis({
    events: [...scEvents, ...merakiEvents],
    thresholds: scThresholds,
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_optics_hardware",
        profile: "optics-sc4snmp",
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

describe("OpticsHardwareLensPage", () => {
  it("never auto-searches on mount and stays under 60 chrome words", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <OpticsHardwareLensPage
        client={client}
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={METRICS_ONLY_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Optics &amp; Hardware");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
    expect(countVisibleTextWords(html)).toBeLessThan(60);
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc2"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={METRICS_ONLY_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Not covered");
    expect(html).toContain("prod:dc2");
  });

  it("renders <=4 KPIs with units, <=8 columns, timeline, and uses >= symbol (never raw >=)", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);
    for (const kpi of res.kpis) {
      expect(kpi.hint ?? "").not.toContain(">=");
    }

    const html = renderToStaticMarkup(
      <OpticsHardwareLensPage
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
    expect(html).toContain("Degraded optics");
    expect(html).toContain("PSU faults");
    expect(html).toContain("CPU hot");
    expect(html).toContain("Not covered sensors");
    expect(html).toContain("Hardware &amp; DOM timeline");
    expect(html).not.toContain("&gt;=");

    const headerCount = (html.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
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
    expect(completeHtml).toContain("Device × transceiver / subsystem");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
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

  it("renders detail drawer with Status first, scale exponent, Not covered thresholds, PSU redundancy, ul.pl-kv-list, CopyableIp, and raw-events link", () => {
    const res = sampleResult();
    const opticRow = res.rows.find(
      (r) =>
        r.sourceKind === "sc4snmp_metrics" && r.isOpticalSensor && r.attention,
    );
    expect(opticRow).toBeDefined();

    const opticHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={opticRow!.id}
        configuration={MIXED_CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    const statusIdx = opticHtml.indexOf("<dt>Status</dt>");
    const deviceIdx = opticHtml.indexOf("<dt>Device</dt>");
    expect(statusIdx).toBeGreaterThan(-1);
    expect(statusIdx).toBeLessThan(deviceIdx);
    expect(opticHtml).toContain("<dt>Raw Sensor &amp; Scale</dt>");
    expect(opticHtml).toContain("scale=units(9, 10^0)");
    expect(opticHtml).toContain("<dt>DOM Thresholds</dt>");
    expect(opticHtml).toContain("Not covered");
    expect(opticHtml).toContain("<dt>Exceptions</dt>");
    expect(opticHtml).toContain('class="pl-kv-list"');
    expect(opticHtml).toContain("Copy device");
    expect(opticHtml).toContain("/app/splunk_adm/search?");

    const psuRow = res.rows.find(
      (r) => r.sourceKind === "meraki_optics" && r.psuFault,
    );
    expect(psuRow).toBeDefined();
    const psuHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={psuRow!.id}
        configuration={MIXED_CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(psuHtml).toContain("<dt>PSU Redundancy</dt>");
    expect(psuHtml).toContain("PSU redundancy lost");
  });

  it("enables metricsPresets (1d/7d) ONLY when every active scoped profile is sc4snmp_metrics", () => {
    const metricsOnlyHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={METRICS_ONLY_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(metricsOnlyHtml).toContain(">1d<");
    expect(metricsOnlyHtml).toContain(">7d<");

    const mixedHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={MIXED_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(mixedHtml).not.toContain(">1d<");
    expect(mixedHtml).not.toContain(">7d<");

    const autoHtml = renderToStaticMarkup(
      <OpticsHardwareLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={AUTO_CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(autoHtml).not.toContain(">1d<");
    expect(autoHtml).not.toContain(">7d<");
  });
});
