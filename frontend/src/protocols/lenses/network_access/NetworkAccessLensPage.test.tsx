import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildNetworkAccessAnalysis,
  NetworkAccessLensPage,
  normalizeNetworkAccessRow,
  resolveNetworkAccessThresholds,
  type NetworkAccessInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const PROFILE: BaseProtocolProfile = {
  id: "na-campus-1",
  source: "protocol_network_access",
  lens: "network_access",
  scope: "prod:campus",
  index: "netauth",
  observer: "sc4s-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-na-ui-test",
};

function loadFixtureEvents(relPath: string, indexName: string) {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .map((row) => normalizeNetworkAccessRow(row, "ise_syslog"))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleResult(capped = false): NetworkAccessInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/network_access/ise_syslog_auth.ndjson",
      "netauth",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/network_access/ise_privacy_leak_negative.ndjson",
      "netauth",
    ),
  ];

  return buildNetworkAccessAnalysis({
    events,
    thresholds: resolveNetworkAccessThresholds(PROFILE),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_network_access",
        profile: "na-campus-1",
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

describe("NetworkAccessLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <NetworkAccessLensPage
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
    expect(html).toContain("Network Access (ISE)");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <NetworkAccessLensPage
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

  it("renders <=4 KPIs with units, <=8 columns, <60 chrome words, and keeps identity out of Overview and Matrix DOM", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);

    const chromeHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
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

    const overviewHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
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
    expect(overviewHtml).toContain("Failed Auths");
    expect(overviewHtml).toContain("NAS w/ Failures");
    expect(overviewHtml).toContain("Top Failure");
    expect(overviewHtml).toContain("802.1X Share");
    expect(overviewHtml).toContain("EAP-TLS cert");

    const headerCount = (overviewHtml.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);

    const matrixHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="matrix"
        configuration={CONFIG}
        initialResult={res}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );

    for (const identityToken of [
      "alice.corp",
      "bob.corp",
      "carol.corp",
      "dave.corp",
      "aa:bb:cc:11:22:01",
      "secret_user_leak",
      "SecretUserNameLeak",
      "FORBIDDEN_SRC_USER_LEAK",
      "de:ad:be:ef:ca:fe",
      "198.51.100.77",
      "calling_station_id",
    ]) {
      expect(overviewHtml).not.toContain(identityToken);
      expect(matrixHtml).not.toContain(identityToken);
    }
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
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
    expect(completeHtml).toContain("Switch × failure reason / auth profile");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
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

  it("renders Detail Drawer with Status first, NAS IP CopyableIp, Exceptions ul.pl-kv-list, literal raw-events link, and opt-in identity expansion", () => {
    const res = sampleResult();
    const targetRow = res.rows.find(
      (r) =>
        r.nasSwitch === "access-sw-01" && r.nasPort === "GigabitEthernet1/0/12",
    );
    expect(targetRow).toBeDefined();

    // Unexpanded drawer: shows opt-in button, no identity values yet
    const unexpandedHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
        client={{ search: vi.fn() }}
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
    expect(unexpandedHtml).toContain("<dt>Status</dt>");
    expect(unexpandedHtml).toContain("<dt>Exceptions</dt>");
    expect(unexpandedHtml).toContain('class="pl-kv-list"');
    expect(unexpandedHtml).toContain("Copy NAS IP 10.10.1.11");
    expect(unexpandedHtml).toContain("/app/splunk_adm/search?");
    expect(unexpandedHtml).toContain("MESSAGE_CODE");
    expect(unexpandedHtml).toContain("Expand row identity");
    expect(unexpandedHtml).not.toContain("alice.corp");
    expect(unexpandedHtml).not.toContain("aa:bb:cc:11:22:01");

    // Expanded single-row drawer: shows user_name and src_mac for that selected row
    const expandedHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
        client={{ search: vi.fn() }}
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={targetRow!.id}
        configuration={CONFIG}
        initialResult={res}
        initialExpansion={{
          rowId: targetRow!.id,
          result: {
            rowId: targetRow!.id,
            entries: [
              {
                userName: "alice.corp",
                srcMac: "aa:bb:cc:11:22:01",
                authProtocol: "EAP-TLS",
              },
            ],
            capped: false,
            outcome: {
              source: "protocol_network_access",
              profile: "na-campus-1",
              state: "complete",
            },
          },
        }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(expandedHtml).toContain("Identity (expansion)");
    expect(expandedHtml).toContain("user_name: alice.corp");
    expect(expandedHtml).toContain("src_mac: aa:bb:cc:11:22:01");
    expect(expandedHtml).not.toContain("FORBIDDEN_SRC_USER_LEAK");

    // Blocked expansion renders Unknown, never None observed
    const blockedExpansionHtml = renderToStaticMarkup(
      <NetworkAccessLensPage
        client={{ search: vi.fn() }}
        live
        scope="prod:campus"
        scopes={["prod:campus"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        selectedItem={targetRow!.id}
        configuration={CONFIG}
        initialResult={res}
        initialExpansion={{
          rowId: targetRow!.id,
          result: {
            rowId: targetRow!.id,
            entries: [],
            capped: false,
            outcome: {
              source: "protocol_network_access",
              profile: "na-campus-1",
              state: "blocked",
              detail: "Caller lacks access to netauth.",
            },
          },
        }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(blockedExpansionHtml).toContain("Unknown");
    expect(blockedExpansionHtml).toContain("Caller lacks access to netauth.");
    expect(blockedExpansionHtml).not.toContain("None observed");
  });
});
