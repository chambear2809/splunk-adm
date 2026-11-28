import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
} from "../../shared/contract";
import {
  LbHealthLensPage,
  buildLbHealthAnalysis,
  normalizeLbHealthRow,
  resolveLbHealthThresholds,
  type LbHealthInvestigationResult,
} from "./index";

const EARLIEST = 1764246500;
const NOW = 1764247100;

const PROFILE: BaseProtocolProfile = {
  id: "lb-prod",
  source: "protocol_lb_health",
  lens: "lb_health",
  scope: "prod:us-east",
  index: "lb_logs",
  observer: "bigip-01",
  validFrom: EARLIEST - 3600,
  validUntil: NOW + 3600,
};

const CONFIG: ProtocolConfiguration = {
  profiles: [PROFILE],
  fingerprint: "fp-test",
};

function sampleLbHealthResult(): LbHealthInvestigationResult {
  const f5Lines = readFileSync(
    "fixtures/protocols/lb_health/f5_ltm_irule.ndjson",
    "utf8",
  )
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as Record<string, unknown>);
  const awsLines = readFileSync(
    "fixtures/protocols/lb_health/aws_alb_nlb.ndjson",
    "utf8",
  )
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as Record<string, unknown>);

  const events = [
    ...f5Lines.map((r) => ({
      event: normalizeLbHealthRow(r, "f5_ltm")!,
      indexName: "f5",
    })),
    ...awsLines.map((r) => ({
      event: normalizeLbHealthRow(r)!,
      indexName: "aws",
    })),
  ];

  return buildLbHealthAnalysis({
    events,
    thresholds: resolveLbHealthThresholds(PROFILE),
    earliest: EARLIEST,
    latest: NOW,
    outcomes: [
      { source: "protocol_lb_health", profile: "lb-prod", state: "complete" },
    ],
    capped: false,
  });
}

const noop = () => undefined;

describe("LbHealthLensPage", () => {
  it("never auto-searches on mount", () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const html = renderToStaticMarkup(
      <LbHealthLensPage
        client={client}
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("Load Balancer Pool Health");
    expect(html).toContain("Investigate");
    expect(html).toContain("Not checked");
    expect(search).not.toHaveBeenCalled();
  });

  it("renders unavailable banner when no profile covers the scope", () => {
    const html = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:eu-west"
        scopes={["prod:eu-west"]}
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

  it("renders Overview with verdict, 4 KPIs, DistributionBar, flagged-first 8-col table, Timeline, and <60 chrome words", () => {
    const initial = sampleLbHealthResult();
    const html = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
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
    expect(html).toContain("7 of 9 members need attention");
    expect(html.match(/data-testid="protocol-kpi-tile"/g)?.length).toBe(4);
    expect(html).toContain("Requests");
    expect(html).toContain("Balancer Errors");
    expect(html).toContain("Target Errors");
    expect(html).toContain("Latency p95");
    expect(html).toContain('data-testid="protocol-distribution-bar"');
    expect(html).toContain('data-testid="protocol-timeline"');
    expect(html).toContain("Show all (9)");
    expect(html).toContain("Balancer errors");
    expect(html).toContain("Target errors");

    // Healthy members sit behind "Show all (9)"
    const tablePart = html.split("Show all (9)")[0];
    expect(tablePart).toContain("10.40.1.15");
    expect(tablePart).not.toContain("10.40.1.16");

    // NLB listener row marks Target Errs as Not covered
    expect(tablePart).toContain("Not covered");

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

  it("renders Matrix view with None observed when complete and Unknown when capped or partial", () => {
    const initial = sampleLbHealthResult();
    const completeHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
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
    expect(completeHtml).toContain("203.0.113.80");
    expect(completeHtml).toContain("LB_FAILED (1)");
    expect(completeHtml).toContain("None observed");

    const cappedHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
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

    const partialHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="matrix"
        configuration={CONFIG}
        initialResult={{
          ...initial,
          bannerState: "partial",
          bannerReason: "Access denied for one source.",
        }}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(partialHtml).toContain("Unknown");
  });

  it("renders Detail Drawer with Status first, CopyableIp, error split, error_reason/TLS details, and literal raw link", () => {
    const initial = sampleLbHealthResult();
    const albTimeoutRow = initial.rows.find(
      (r) => r.family === "aws_alb" && r.memberIp === "10.40.1.21",
    )!;
    const albDrawer = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={albTimeoutRow.id}
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(albDrawer).toContain('data-testid="protocol-detail-drawer"');
    expect(albDrawer).toContain("<dt>Status</dt>");
    expect(albDrawer).toContain("Copy member 10.40.1.21");
    expect(albDrawer).toContain("Balancer errors:");
    expect(albDrawer).toContain("Target errors:");
    expect(albDrawer).toContain("error_reason: TargetTimeout");
    expect(albDrawer).toContain("TLSv1.2 · ECDHE-RSA-AES128-GCM-SHA256");
    expect(albDrawer).toContain("/app/splunk_adm/search?");

    const nlbRow = initial.rows.find((r) => r.family === "aws_nlb")!;
    const nlbDrawer = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={nlbRow.id}
        configuration={CONFIG}
        initialResult={initial}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(nlbDrawer).toContain("tls_alert: bad_certificate");
    expect(nlbDrawer).toContain("verify_status: Failed:CertExpired");
    expect(nlbDrawer).toContain("NLB TLS omits target status");
    expect(nlbDrawer).toContain("Not covered");
    expect(nlbDrawer).not.toContain("Target errors: 0");
  });

  it("renders Not covered (and NOT 0 target errors) in both table and drawer for NLB TLS rows with target_ip", () => {
    const nlbWithTargetEvent = normalizeLbHealthRow({
      _time: EARLIEST + 60,
      host: "aws-ta-hf",
      sourcetype: "aws:nlb:accesslogs",
      elb: "net/atlas-tls/c6e77e28c25b2234",
      listener: "g3d4b5e8bb8464cd",
      dest_ip: "203.0.113.90",
      target_ip: "10.40.3.10",
      target_port: 8443,
      handshake_time_ms: 4,
      tls_alert: "handshake_failure",
      verify_status: "Failed:Handshake",
    })!;

    const result = buildLbHealthAnalysis({
      events: [{ event: nlbWithTargetEvent, indexName: "aws" }],
      thresholds: resolveLbHealthThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        { source: "protocol_lb_health", profile: "lb-prod", state: "complete" },
      ],
      capped: false,
    });

    const html = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={result.rows[0].id}
        configuration={CONFIG}
        initialResult={result}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );

    expect(html).toContain("10.40.3.10");
    expect(html).not.toContain("Target errors: 0");
    const matches = html.match(/Not covered/g) ?? [];
    expect(matches.length).toBeGreaterThanOrEqual(3);
  });

  it("renders F5 syslog SNAT exhaustion/member mark-down drawer details and unqualified schema notice without auto-searching", () => {
    const search = vi.fn();
    const idleHtml = renderToStaticMarkup(
      <LbHealthLensPage
        client={{ search }}
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(search).not.toHaveBeenCalled();
    expect(idleHtml).toContain("Click Investigate");

    // Unavailable / not_covered result never renders None observed
    const unavailableResult: LbHealthInvestigationResult = {
      verdict:
        "F5 iControl REST (Splunkbase 2680 v7.0.1) is not covered — package archive is not extracted and field schema is unqualified.",
      verdictStatus: "not_covered",
      coverageStatus: "not_covered",
      coverageLabel: "Not covered",
      hasTargetTelemetry: false,
      kpis: [],
      distribution: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      timelineRowByEventId: {},
      outcomes: [
        {
          source: "protocol_lb_health",
          profile: "lb-prod",
          state: "unavailable",
          detail: "F5 iControl REST is unqualified.",
        },
      ],
      capped: false,
      bannerState: "unavailable",
      bannerReason: "F5 iControl REST is unqualified.",
      checkedAt: NOW,
    };
    const unavailableHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        initialResult={unavailableResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(unavailableHtml).not.toContain("None observed");
    expect(unavailableHtml).toContain("Not covered");

    // F5 syslog + HAProxy/NetScaler unqualified drawer rendering
    const f5SyslogLines = readFileSync(
      "fixtures/protocols/lb_health/f5_syslog.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => ({
        event: normalizeLbHealthRow(JSON.parse(l), "f5_syslog")!,
        indexName: "lb_logs",
      }));
    const haLines = readFileSync(
      "fixtures/protocols/lb_health/haproxy_http.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => ({
        event: normalizeLbHealthRow(JSON.parse(l), "haproxy")!,
        indexName: "lb_logs",
      }));
    const combined = buildLbHealthAnalysis({
      events: [...f5SyslogLines, ...haLines],
      thresholds: resolveLbHealthThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        { source: "protocol_lb_health", profile: "lb-prod", state: "complete" },
      ],
      capped: false,
    });

    const snatRow = combined.rows.find((r) => r.snatExhaustionCount > 0)!;
    const snatDrawerHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={snatRow.id}
        configuration={CONFIG}
        initialResult={combined}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(snatDrawerHtml).toContain("1 SNAT exhaust");
    expect(snatDrawerHtml).toContain("snat_pool: snat_web_egress");
    expect(snatDrawerHtml).toContain("Not covered");

    const haRow = combined.rows.find((r) => r.family === "haproxy")!;
    const haDrawerHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={haRow.id}
        configuration={CONFIG}
        initialResult={combined}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(haDrawerHtml).toContain("Unqualified");
  });

  it("labels edge NGINX, Cloudflare, and Multicloud Defense rows/drawers vs internal LBs and keeps blocked/unavailable distinct from none_observed", () => {
    const search = vi.fn();
    const idleHtml = renderToStaticMarkup(
      <LbHealthLensPage
        client={{ search }}
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(search).not.toHaveBeenCalled();
    expect(idleHtml).toContain("Click Investigate");

    const blockedResult: LbHealthInvestigationResult = {
      verdict: "Source evidence could not be read for this role.",
      verdictStatus: "unknown",
      coverageStatus: "unknown",
      coverageLabel: "Blocked",
      hasTargetTelemetry: false,
      kpis: [],
      distribution: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      timelineRowByEventId: {},
      outcomes: [
        {
          source: "protocol_lb_health",
          profile: "lb-prod",
          state: "blocked",
          detail: "Access denied for edge_logs.",
        },
      ],
      capped: false,
      bannerState: "blocked",
      bannerReason: "Access denied for edge_logs.",
      checkedAt: NOW,
    };
    const blockedHtml = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        configuration={CONFIG}
        initialResult={blockedResult}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(blockedHtml).toContain("Blocked");
    expect(blockedHtml).not.toContain("None observed");

    const nginxLines = readFileSync(
      "fixtures/protocols/lb_health/nginx_access.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => ({
        event: normalizeLbHealthRow(JSON.parse(l), "nginx")!,
        indexName: "edge_logs",
      }));
    const cfLines = readFileSync(
      "fixtures/protocols/lb_health/cloudflare_edge.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => ({
        event: normalizeLbHealthRow(JSON.parse(l), "cloudflare")!,
        indexName: "edge_logs",
      }));
    const mcdLines = readFileSync(
      "fixtures/protocols/lb_health/cisco_mcd.ndjson",
      "utf8",
    )
      .trim()
      .split("\n")
      .map((l) => ({
        event: normalizeLbHealthRow(JSON.parse(l), "cisco_mcd")!,
        indexName: "sec_logs",
      }));
    const mixed = buildLbHealthAnalysis({
      events: [...nginxLines, ...cfLines, ...mcdLines],
      thresholds: resolveLbHealthThresholds(PROFILE),
      earliest: EARLIEST,
      latest: NOW,
      outcomes: [
        { source: "protocol_lb_health", profile: "lb-prod", state: "complete" },
      ],
      capped: false,
    });

    const mcdBlockRow = mixed.rows.find(
      (r) => r.family === "cisco_mcd" && r.mcdBlockCount > 0,
    )!;
    const html = renderToStaticMarkup(
      <LbHealthLensPage
        live
        scope="prod:us-east"
        scopes={["prod:us-east"]}
        earliest={EARLIEST}
        latest={NOW}
        view="overview"
        selectedItem={mcdBlockRow.id}
        configuration={CONFIG}
        initialResult={mixed}
        onChangeParams={noop}
        onBackToHub={noop}
        onRefreshConfig={noop}
      />,
    );
    expect(html).toContain("NGINX");
    expect(html).toContain("Cloudflare");
    expect(html).toContain("Multicloud Defense");
    expect(html).toContain("Edge WAF / Gateway");
    expect(html).toContain("mcd_rule: 942100 SQL Injection");
    expect(html).not.toContain("F5 LB_FAILED");
  });
});
