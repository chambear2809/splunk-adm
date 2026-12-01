import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildAiFabricAnalysis,
  AiFabricLensPage,
  normalizeAiFabricRow,
  resolveAiFabricThresholds,
  type AiFabricConcreteKind,
  type AiFabricInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const PROFILE: BaseProtocolProfile = {
  id: "ai-dc1",
  source: "protocol_ai_fabric",
  lens: "ai_fabric",
  scope: "prod:dc1",
  index: "cisco_dc",
  observer: "hf-collector-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-ai-ui-test",
};

function loadFixtureEvents(
  relPath: string,
  indexName: string,
  sourceKind: AiFabricConcreteKind,
) {
  const thresholds = resolveAiFabricThresholds(PROFILE);
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .map((row) => normalizeAiFabricRow(row, sourceKind, thresholds))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleResult(capped = false): AiFabricInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/ai_fabric/hyperfabric_pfcwd.ndjson",
      "cisco_hf",
      "cisco_ai_fabric",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/ai_fabric/nxos_pfcwd_syslog.ndjson",
      "cisco_dc",
      "cisco_ai_fabric",
    ),
  ];

  return buildAiFabricAnalysis({
    events,
    thresholds: resolveAiFabricThresholds(PROFILE),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_ai_fabric",
        profile: "ai-dc1",
        state: capped ? "partial" : "complete",
        ...(capped ? { capped: true } : {}),
      },
    ],
    capped,
    coveredSignals: {
      rdma: false,
      pfcWatchdog: true,
      fec: true,
      rail: false,
    },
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

describe("AiFabricLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(html).toContain("AI Fabric &amp; RDMA");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <AiFabricLensPage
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

    const chromeHtml = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(countVisibleTextWords(chromeHtml)).toBeLessThan(60);

    const html = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(html).toContain("RDMA Retransmits");
    expect(html).toContain("PFC Watchdogs");
    expect(html).toContain("Uncorrected FEC");
    expect(html).toContain("Rail Skew");
    expect(html).toContain("AI fabric timeline");
    expect(html).toContain("Not covered");
    const headerCount = (html.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(completeHtml).toContain("Node × rail");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <AiFabricLensPage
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
      (r) => r.device === "hf-leaf-01" && r.attention,
    );
    expect(targetRow).toBeDefined();

    const html = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(html).toContain("Copy node");
    expect(html).toContain("events");
    expect(html).toContain("PFC watchdog + Uncorrected FEC");
  });

  it("enables 1d/7d metricsPresets ONLY when every active scoped profile is mstats-only", () => {
    const metricsConfig: ProtocolConfiguration = {
      profiles: [
        {
          ...PROFILE,
          extra: { sourceKind: "gpu_nic_rdma" },
        },
      ],
      fingerprint: "fp-ai-metrics",
    };
    const metricsHtml = renderToStaticMarkup(
      <AiFabricLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={metricsConfig}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(metricsHtml).toContain(">1d<");
    expect(metricsHtml).toContain(">7d<");

    const ciscoHtml = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(ciscoHtml).not.toContain(">1d<");
    expect(ciscoHtml).not.toContain(">7d<");

    const emptyScopeHtml = renderToStaticMarkup(
      <AiFabricLensPage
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
    expect(emptyScopeHtml).not.toContain(">1d<");
    expect(emptyScopeHtml).not.toContain(">7d<");
  });

  it("keeps not_covered KPIs visible for unqualified-only results", () => {
    const result = buildAiFabricAnalysis({
      events: [],
      thresholds: resolveAiFabricThresholds({
        ...PROFILE,
        extra: { sourceKind: "gpu_nic_rdma" },
      }),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "complete",
          detail:
            "GPU NIC RDMA Prometheus metrics are unqualified until live readback — RDMA telemetry is not covered.",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: false,
        fec: false,
        rail: false,
      },
    });
    expect(result.bannerState).toBeUndefined();
    const html = renderToStaticMarkup(
      <AiFabricLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={{
          profiles: [{ ...PROFILE, extra: { sourceKind: "gpu_nic_rdma" } }],
          fingerprint: "fp-ai-unqual",
        }}
        initialResult={result}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("RDMA Retransmits");
    expect(html).toContain("Rail Skew");
    expect(html).toContain("Not covered");
  });

  it("renders rail skew in the drawer when a (sourceKind, device) pair is skewed", () => {
    const thresholds = resolveAiFabricThresholds({
      ...PROFILE,
      extra: { sourceKind: "sonic_gnmi", railSkewWarnPct: 20 },
    });
    const events = loadFixtureEvents(
      "fixtures/protocols/ai_fabric/sonic_gnmi_unverified.ndjson",
      "netmetrics",
      "sonic_gnmi",
    );
    const result = buildAiFabricAnalysis({
      events,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_ai_fabric",
          profile: "ai-dc1",
          state: "complete",
        },
      ],
      capped: false,
      coveredSignals: {
        rdma: false,
        pfcWatchdog: false,
        fec: true,
        rail: true,
      },
    });
    const target = result.rows.find((r) => r.railSkewPct !== undefined);
    expect(target).toBeDefined();
    const html = renderToStaticMarkup(
      <AiFabricLensPage
        live
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={target!.id}
        configuration={CONFIG}
        initialResult={result}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("<dt>Rail skew</dt>");
    expect(html).toContain("20%");
  });
});
