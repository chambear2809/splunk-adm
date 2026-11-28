import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  buildRemoteSaseAnalysis,
  normalizeRemoteSaseRow,
  RemoteSaseLensPage,
  resolveRemoteSaseThresholds,
  type RemoteSaseInvestigationResult,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;

const PROFILE: BaseProtocolProfile = {
  id: "rs-corp-1",
  source: "protocol_remote_sase",
  lens: "remote_sase",
  scope: "prod:remote",
  index: "sase_vpn",
  observer: "sase-collector-01",
  validFrom: EARLIEST - 3600,
  validUntil: LATEST + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-rs-ui-test",
};

function loadFixtureEvents(
  relPath: string,
  kind: "umbrella" | "zscaler" | "asa_vpn" | "globalprotect" | "nvm",
  indexName: string,
) {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>)
    .map((row) => normalizeRemoteSaseRow(row, kind))
    .filter((e): e is NonNullable<typeof e> => Boolean(e))
    .map((event) => ({ event, indexName }));
}

function sampleResult(capped = false): RemoteSaseInvestigationResult {
  const events = [
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/umbrella_unverified.ndjson",
      "umbrella",
      "sase_vpn",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/zscaler_unverified.ndjson",
      "zscaler",
      "sase_vpn",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/asa_vpn_unverified.ndjson",
      "asa_vpn",
      "sase_vpn",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/globalprotect_unverified.ndjson",
      "globalprotect",
      "sase_vpn",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/nvm_flowdata.ndjson",
      "nvm",
      "sase_vpn",
    ),
    ...loadFixtureEvents(
      "fixtures/protocols/remote_sase/remote_sase_privacy_leak_negative.ndjson",
      "umbrella",
      "sase_vpn",
    ),
  ];

  return buildRemoteSaseAnalysis({
    events,
    thresholds: resolveRemoteSaseThresholds(PROFILE),
    earliest: EARLIEST,
    latest: LATEST,
    outcomes: [
      {
        source: "protocol_remote_sase",
        profile: "rs-corp-1",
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

describe("RemoteSaseLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <RemoteSaseLensPage
        client={client}
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
        earliest={EARLIEST}
        latest={LATEST}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Remote &amp; SASE");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <RemoteSaseLensPage
        live
        scope="prod:emea"
        scopes={["prod:remote"]}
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
    expect(html).toContain("prod:emea");
  });

  it("renders <=4 KPIs with units, <=8 columns, <60 chrome words, Not covered for missing latency, and keeps identity out of Overview and Matrix DOM", () => {
    const res = sampleResult();
    expect(res.kpis.length).toBeLessThanOrEqual(4);

    const chromeHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
      <RemoteSaseLensPage
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
    expect(overviewHtml).toContain("Blocked Sessions");
    expect(overviewHtml).toContain("VPN Flaps");
    expect(overviewHtml).toContain("Gateways w/ Loss");
    expect(overviewHtml).toContain("NVM Flows");
    expect(overviewHtml).toContain("Not covered");

    const headerCount = (overviewHtml.match(/<th\b/g) ?? []).length;
    expect(headerCount).toBeGreaterThan(0);
    expect(headerCount).toBeLessThanOrEqual(8);

    const matrixHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
      "alice.remote",
      "bob.remote",
      "carol.remote",
      "dana.remote",
      "erik.remote",
      "frank.remote",
      "grace.remote",
      "henry.remote",
      "irene.remote",
      "jack.remote",
      "kate.nvm",
      "leo.nvm",
      "secret_sase_user",
      "secret_sase_user_name",
      "secret_sase_username",
      "secret_sase_src_user_name",
      "FORBIDDEN_SRC_USER_LEAK",
      "--secret-token=should-never-appear",
    ]) {
      expect(overviewHtml).not.toContain(identityToken);
      expect(matrixHtml).not.toContain(identityToken);
    }
  });

  it("renders HeatMatrix with missingStatus unknown when capped and none_observed when complete", () => {
    const completeHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
    expect(completeHtml).toContain("Gateway × action / reason");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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

  it("renders Detail Drawer with Status first, CopyableIp, Exceptions ul.pl-kv-list, literal raw-events link, and opt-in identity expansion", () => {
    const res = sampleResult();
    const targetRow = res.rows.find(
      (r) =>
        r.sourceKind === "asa_vpn" && r.gateway === "asa-vpn-gw01.corp.local",
    );
    expect(targetRow).toBeDefined();

    // Unexpanded drawer: shows opt-in button, Not covered latency, no identity values yet
    const unexpandedHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        client={{ search: vi.fn() }}
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
    expect(unexpandedHtml).toContain("Copy gateway asa-vpn-gw01.corp.local");
    expect(unexpandedHtml).toContain("Not covered");
    expect(unexpandedHtml).toContain("/app/splunk_adm/search?");
    expect(unexpandedHtml).toContain("Expand row identity");
    expect(unexpandedHtml).not.toContain("frank.remote");
    expect(unexpandedHtml).not.toContain("grace.remote");

    // Expanded single-row drawer: shows user_name after explicit expansion
    const expandedHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        client={{ search: vi.fn() }}
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
                userName: "frank.remote",
                privateIp: "10.90.1.44",
                action: "terminated",
              },
            ],
            capped: false,
            outcome: {
              source: "protocol_remote_sase",
              profile: "rs-corp-1",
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
    expect(expandedHtml).toContain("user_name: frank.remote");
    expect(expandedHtml).not.toContain("FORBIDDEN_SRC_USER_LEAK");

    // Blocked expansion renders Unknown, never None observed
    const blockedExpansionHtml = renderToStaticMarkup(
      <RemoteSaseLensPage
        client={{ search: vi.fn() }}
        live
        scope="prod:remote"
        scopes={["prod:remote"]}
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
              source: "protocol_remote_sase",
              profile: "rs-corp-1",
              state: "blocked",
              detail: "Caller lacks access to sase_vpn.",
            },
          },
        }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(blockedExpansionHtml).toContain("Unknown");
    expect(blockedExpansionHtml).toContain("Caller lacks access to sase_vpn.");
    expect(blockedExpansionHtml).not.toContain("None observed");
  });
});
