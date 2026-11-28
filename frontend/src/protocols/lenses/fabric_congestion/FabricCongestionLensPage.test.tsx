import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildFabricCongestionAnalysis,
  FabricCongestionLensPage,
  normalizeFabricCongestionRow,
  resolveFabricCongestionThresholds,
  type FabricCongestionInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const PROFILE: BaseProtocolProfile = {
  id: "fc-dc1",
  source: "protocol_fabric_congestion",
  lens: "fabric_congestion",
  scope: "prod:dc1",
  index: "cisco_dc",
  observer: "nd-dc1",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-fc-ui-test",
};

function loadFixtureEvents(relPath: string, indexName: string) {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .map((row) => normalizeFabricCongestionRow(row))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleResult(capped = false): FabricCongestionInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/fabric_congestion/nd_congestion.ndjson",
      "cisco_dc",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/fabric_congestion/hyperfabric_mds.ndjson",
      "cisco_hf",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/fabric_congestion/arista_lanz_unverified.ndjson",
      "arista_net",
    ),
  ];

  return buildFabricCongestionAnalysis({
    events,
    thresholds: resolveFabricCongestionThresholds(PROFILE),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_fabric_congestion",
        profile: "fc-dc1",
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

describe("FabricCongestionLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <FabricCongestionLensPage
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
    expect(html).toContain("Fabric Congestion &amp; PFC/ECN");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc2"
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
    expect(html).toContain("Not covered");
    expect(html).toContain("prod:dc2");
  });

  it("renders verdict, <=4 KPIs with units, <=8 columns, timeline, and stays under 60 chrome words", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);

    // Chrome word budget check on empty/initial chrome shell
    const chromeHtml = renderToStaticMarkup(
      <FabricCongestionLensPage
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
    // Exclude the dynamic verdict guidance sentence when measuring pure chrome tokens,
    // and ensure overall initial shell remains compact (< 60 words).
    expect(countVisibleTextWords(chromeHtml)).toBeLessThan(60);

    const html = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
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
    expect(html).toContain("PFC Frames");
    expect(html).toContain("ECN Marks");
    expect(html).toContain("MDS txWait");
    expect(html).toContain("Pause / Drops");
    expect(html).toContain("Congestion timeline");
    expect(html).toContain("Arista LANZ (Unqualified)");
    expect(html).toContain("Not covered");
    // Column count <= 8
    const headerCount = (html.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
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
    expect(completeHtml).toContain("Fabric / switch × subsystem");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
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

  it("renders detail drawer with StatusChip first, Exceptions ul.pl-kv-list, CopyableIp, and literal raw-events link", () => {
    const res = sampleResult();
    const targetRow = res.rows.find(
      (r) => r.sourceKind === "nd_congestion" && r.attention,
    );
    expect(targetRow).toBeDefined();

    const html = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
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
    expect(html).toContain("/app/splunk_adm/search?");
    expect(html).toContain("Copy switch");
  });

  it("labels LANZ queue and latency with units in the detail drawer", () => {
    const res = sampleResult();
    const lanzRow = res.rows.find(
      (r) => r.sourceKind === "arista_lanz" && r.lanzQueue !== undefined,
    );
    expect(lanzRow).toBeDefined();

    const html = renderToStaticMarkup(
      <FabricCongestionLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={lanzRow!.id}
        configuration={CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("queue: 640 entries");
    expect(html).toContain("latency: 1.3k ns");
    expect(html).toContain("lanz_queue: 640 entries");
    expect(html).toContain("lanz_latency: 1250 ns");
  });
});
