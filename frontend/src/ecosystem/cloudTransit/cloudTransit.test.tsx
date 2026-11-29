import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { EvidenceSelection } from "../../data/evidence";
import type {
  EvidenceConfigClient,
  SupplementalSourceConfiguration,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
import type { Row } from "../../rows";
import {
  AWS_DX_CONTRACT,
  AWS_NATGW_CONTRACT,
  AWS_TGW_CONTRACT,
  AZURE_EXPRESSROUTE_CONTRACT,
  AZURE_VWAN_CONTRACT,
  CLOUD_TRANSIT_CONTRACTS,
  CLOUD_TRANSIT_SOURCES,
  CloudTransitEvidencePanel,
  CloudTransitResultView,
  GCP_CLOUD_ROUTER_CONTRACT,
  GCP_INTERCONNECT_CONTRACT,
  buildCloudTransitSearch,
  cloudTransitSearchWindow,
  investigateCloudTransit,
  loadCloudTransitEvidence,
  normalizeCloudTransitEvidence,
  summarizeTransitResult,
  type CloudTransitObserverMapping,
  type CloudTransitSource,
} from "./index";

interface Envelope {
  time: number;
  host: string;
  index: string;
  sourcetype: string;
  event: string;
}

function envelopes(name: string): Envelope[] {
  return readFileSync(
    new URL(`../../../../fixtures/cloud-transit/${name}`, import.meta.url),
    "utf8",
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Envelope);
}

type Json = Record<string, unknown>;

function spath(value: unknown, dotted: string): string | undefined {
  let current = value;
  for (const key of dotted.split(".")) {
    if (!current || typeof current !== "object") return undefined;
    current = (current as Json)[key];
  }
  if (current === undefined || current === null) return undefined;
  return typeof current === "object"
    ? JSON.stringify(current)
    : String(current);
}

function envelopeRow(envelope: Envelope, index: number): Row {
  return {
    host: envelope.host,
    index: envelope.index,
    sourcetype: envelope.sourcetype,
    event_fingerprint: ((Math.round(envelope.time * 1000) % 65536) + index)
      .toString(16)
      .padStart(64, "0"),
    event_time_epoch: String(envelope.time),
    _time: String(envelope.time),
    _indextime: String(Math.floor(envelope.time) + 5),
    kind: "supplemental_record",
  };
}

/** Emulate the SPL `spath` projection for a given CloudTransitSource. */
function projectFixtureRows(
  transitSource: CloudTransitSource,
  items: Envelope[],
): Row[] {
  const contract = CLOUD_TRANSIT_CONTRACTS[transitSource];
  return items
    .filter((item) => contract.sourcetypes.includes(item.sourcetype))
    .map((item, idx) => {
      const body = JSON.parse(item.event) as Json;
      const base = envelopeRow(item, idx);
      if (contract.provider === "aws") {
        const ebSource = spath(body, "source");
        const ebBgp = spath(body, "detail.bgpStatus");
        const shape =
          ebBgp && ebSource === "aws.directconnect"
            ? "aws_dx_event"
            : spath(body, "namespace") &&
                (spath(body, "metric_name") ?? spath(body, "MetricName"))
              ? "aws_cw_metric"
              : undefined;
        const namespace =
          spath(body, "namespace") ??
          (shape === "aws_dx_event" ? "AWS/DX" : undefined);
        const metricName =
          spath(body, "metric_name") ??
          spath(body, "MetricName") ??
          (shape === "aws_dx_event" ? "VirtualInterfaceBgpEvent" : undefined);
        const bgpState = ebBgp?.toLowerCase();
        const preferMinState =
          shape === "aws_cw_metric" &&
          (metricName === "ConnectionState" ||
            metricName === "VirtualInterfaceBgpStatus");
        const isActiveConn = metricName === "ActiveConnectionCount";
        const metricValue = preferMinState
          ? (spath(body, "Minimum") ??
            spath(body, "Average") ??
            spath(body, "Maximum") ??
            spath(body, "Sum") ??
            spath(body, "SampleCount"))
          : shape === "aws_cw_metric" && transitSource !== "aws_dx"
            ? isActiveConn
              ? (spath(body, "Maximum") ??
                spath(body, "Average") ??
                spath(body, "Sum") ??
                spath(body, "Minimum") ??
                spath(body, "SampleCount"))
              : (spath(body, "Sum") ??
                spath(body, "Maximum") ??
                spath(body, "Average") ??
                spath(body, "Minimum") ??
                spath(body, "SampleCount"))
            : (spath(body, "Average") ??
              spath(body, "Sum") ??
              spath(body, "Maximum") ??
              spath(body, "Minimum") ??
              spath(body, "SampleCount") ??
              (bgpState === "up"
                ? "1"
                : bgpState === "down"
                  ? "0"
                  : undefined));
        const metricUnit =
          spath(body, "unit") ??
          spath(body, "Unit") ??
          (shape === "aws_dx_event" ? "State" : undefined);
        const statistic = preferMinState
          ? spath(body, "Minimum") !== undefined
            ? "Minimum"
            : spath(body, "Average") !== undefined
              ? "Average"
              : spath(body, "Maximum") !== undefined
                ? "Maximum"
                : spath(body, "Sum") !== undefined
                  ? "Sum"
                  : spath(body, "SampleCount") !== undefined
                    ? "SampleCount"
                    : undefined
          : shape === "aws_cw_metric" && transitSource !== "aws_dx"
            ? isActiveConn
              ? spath(body, "Maximum") !== undefined
                ? "Maximum"
                : spath(body, "Average") !== undefined
                  ? "Average"
                  : spath(body, "Sum") !== undefined
                    ? "Sum"
                    : spath(body, "Minimum") !== undefined
                      ? "Minimum"
                      : spath(body, "SampleCount") !== undefined
                        ? "SampleCount"
                        : undefined
              : spath(body, "Sum") !== undefined
                ? "Sum"
                : spath(body, "Maximum") !== undefined
                  ? "Maximum"
                  : spath(body, "Average") !== undefined
                    ? "Average"
                    : spath(body, "Minimum") !== undefined
                      ? "Minimum"
                      : spath(body, "SampleCount") !== undefined
                        ? "SampleCount"
                        : undefined
            : spath(body, "Average") !== undefined
              ? "Average"
              : spath(body, "Sum") !== undefined
                ? "Sum"
                : spath(body, "Maximum") !== undefined
                  ? "Maximum"
                  : spath(body, "Minimum") !== undefined
                    ? "Minimum"
                    : spath(body, "SampleCount") !== undefined
                      ? "SampleCount"
                      : shape === "aws_dx_event"
                        ? "Event"
                        : undefined;
        const resourceId =
          transitSource === "aws_dx"
            ? (spath(body, "dimensions.VirtualInterfaceId") ??
              spath(body, "dimensions.ConnectionId") ??
              spath(body, "detail.virtualInterfaceId") ??
              spath(body, "detail.connectionId"))
            : transitSource === "aws_tgw"
              ? (spath(body, "dimensions.TransitGateway") ??
                spath(body, "dimensions.TransitGatewayAttachment"))
              : spath(body, "dimensions.NatGatewayId");
        const subResourceId =
          transitSource === "aws_dx"
            ? (spath(body, "dimensions.ConnectionId") ??
              spath(body, "detail.connectionId"))
            : transitSource === "aws_tgw"
              ? spath(body, "dimensions.TransitGatewayAttachment")
              : undefined;
        const timestampText =
          spath(body, "Timestamp") ??
          spath(body, "timestamp") ??
          spath(body, "time");
        const parseOk =
          shape && timestampText && metricName && metricValue && resourceId
            ? "1"
            : "0";
        const expectedNs =
          transitSource === "aws_dx"
            ? "AWS/DX"
            : transitSource === "aws_tgw"
              ? "AWS/TransitGateway"
              : "AWS/NATGateway";
        const sourceMatch = namespace === expectedNs ? "1" : "0";
        return {
          ...base,
          ct_shape: shape,
          ct_provider: "aws",
          ct_namespace: namespace,
          ct_metric_name: metricName,
          ct_metric_value: metricValue,
          ct_metric_unit: metricUnit,
          ct_statistic: statistic,
          ct_period_seconds: spath(body, "Period") ?? spath(body, "period"),
          ct_timestamp: timestampText,
          ct_resource_id: resourceId,
          ct_sub_resource_id: subResourceId,
          ct_account_id: spath(body, "account_id") ?? spath(body, "account"),
          ct_region: spath(body, "region"),
          ct_bgp_state: bgpState,
          ct_status_detail:
            spath(body, "detail.reason") ?? spath(body, "detail-type"),
          ct_parse_ok: parseOk,
          ct_source_match: sourceMatch,
        };
      }
      if (contract.provider === "azure") {
        const resourceId =
          spath(body, "resourceId") ?? spath(body, "resource_id");
        const metricName =
          spath(body, "metricName") ?? spath(body, "metric_name");
        const shape = resourceId && metricName ? "azure_metric" : undefined;
        const lowerRes = (resourceId ?? "").toLowerCase();
        const namespace = lowerRes.includes("expressroutecircuits")
          ? "Microsoft.Network/expressRouteCircuits"
          : /virtualhubs|vpngateways|expressroutegateways/.test(lowerRes)
            ? "Microsoft.Network/virtualHubs"
            : spath(body, "namespace");
        const metricValue =
          spath(body, "average") ??
          spath(body, "total") ??
          spath(body, "maximum") ??
          spath(body, "minimum") ??
          spath(body, "metric_value");
        const timeGrain = spath(body, "timeGrain");
        const periodSeconds =
          timeGrain === "PT1M"
            ? "60"
            : timeGrain === "PT5M"
              ? "300"
              : timeGrain === "PT15M"
                ? "900"
                : spath(body, "period_seconds");
        const timestampText = spath(body, "time") ?? spath(body, "timestamp");
        const parseOk =
          shape &&
          timestampText &&
          metricName &&
          metricValue &&
          resourceId &&
          namespace
            ? "1"
            : "0";
        const expectedNs =
          transitSource === "azure_expressroute"
            ? "Microsoft.Network/expressRouteCircuits"
            : "Microsoft.Network/virtualHubs";
        const sourceMatch = namespace === expectedNs ? "1" : "0";
        return {
          ...base,
          ct_shape: shape,
          ct_provider: "azure",
          ct_namespace: namespace,
          ct_metric_name: metricName,
          ct_metric_value: metricValue,
          ct_metric_unit: spath(body, "unit") ?? "Count",
          ct_statistic: spath(body, "aggregationType") ?? "Average",
          ct_period_seconds: periodSeconds,
          ct_timestamp: timestampText,
          ct_resource_id: resourceId,
          ct_sub_resource_id:
            spath(body, "dimensions.peeringName") ??
            spath(body, "dimensions.bgpPeerIp") ??
            spath(body, "dimensions.hubName"),
          ct_subscription_id:
            spath(body, "subscriptionId") ?? spath(body, "subscription_id"),
          ct_region: spath(body, "location") ?? spath(body, "region"),
          ct_bgp_state: spath(body, "dimensions.bgpState")?.toLowerCase(),
          ct_status_detail:
            spath(body, "dimensions.peeringName") ??
            spath(body, "dimensions.connectionName"),
          ct_parse_ok: parseOk,
          ct_source_match: sourceMatch,
        };
      }
      const metricName =
        spath(body, "metric.type") ?? spath(body, "metric_type");
      const namespace = metricName?.startsWith("router.googleapis.com/")
        ? "router.googleapis.com"
        : metricName?.startsWith("interconnect.googleapis.com/")
          ? "interconnect.googleapis.com"
          : undefined;
      const resourceId =
        spath(body, "resource.labels.router_name") ??
        spath(body, "resource.labels.interconnect_name") ??
        spath(body, "resource.labels.attachment_name") ??
        spath(body, "resource.labels.router_id");
      const shape = metricName && resourceId ? "gcp_metric" : undefined;
      const boolRaw = spath(body, "value.boolValue");
      const metricValue =
        spath(body, "value.doubleValue") ??
        spath(body, "value.int64Value") ??
        (boolRaw === "true" ? "1" : boolRaw === "false" ? "0" : undefined) ??
        spath(body, "metric_value");
      const timestampText =
        spath(body, "interval.endTime") ??
        spath(body, "interval.startTime") ??
        spath(body, "timestamp");
      const parseOk =
        shape &&
        timestampText &&
        metricName &&
        metricValue &&
        resourceId &&
        namespace
          ? "1"
          : "0";
      const expectedNs =
        transitSource === "gcp_cloud_router"
          ? "router.googleapis.com"
          : "interconnect.googleapis.com";
      const sourceMatch = namespace === expectedNs ? "1" : "0";
      return {
        ...base,
        ct_shape: shape,
        ct_provider: "gcp",
        ct_namespace: namespace,
        ct_metric_name: metricName,
        ct_metric_value: metricValue,
        ct_metric_unit:
          spath(body, "unit") ??
          (spath(body, "valueType") === "BOOL" ? "Boolean" : "Count"),
        ct_statistic: spath(body, "metricKind") ?? "GAUGE",
        ct_period_seconds: spath(body, "period_seconds"),
        ct_timestamp: timestampText,
        ct_resource_id: resourceId,
        ct_sub_resource_id:
          spath(body, "metric.labels.bgp_peer_ip") ??
          spath(body, "resource.labels.attachment_name") ??
          spath(body, "metric.labels.vlan_attachment") ??
          spath(body, "resource.labels.gateway_name") ??
          spath(body, "metric.labels.gateway_name"),
        ct_gcp_project_id:
          spath(body, "resource.labels.project_id") ??
          spath(body, "project_id"),
        ct_region:
          spath(body, "resource.labels.region") ?? spath(body, "region"),
        ct_bgp_state:
          metricName === "router.googleapis.com/bgp/session_up"
            ? metricValue === "1"
              ? "up"
              : metricValue === "0"
                ? "down"
                : undefined
            : undefined,
        ct_status_detail:
          spath(body, "metric.labels.reason") ??
          spath(body, "resource.type") ??
          spath(body, "metricKind"),
        ct_parse_ok: parseOk,
        ct_source_match: sourceMatch,
      };
    })
    .filter(
      (row) =>
        row.ct_source_match === "1" ||
        (row.ct_parse_ok === "0" &&
          (row.ct_namespace === contract.namespace ||
            row.ct_namespace === undefined)),
    );
}

const BASE = Date.UTC(2026, 10, 26, 15, 0, 0) / 1000;

const selection: EvidenceSelection = {
  schemaVersion: 1,
  workflow: "endpoint",
  selectionId: "transit-test",
  trafficContract: 1,
  window: { start: BASE, end: BASE + 300 },
  scope: "prod",
  addresses: ["10.40.1.15"],
  contexts: [],
  identityBasis: "scoped address",
  configurationFingerprint: "a".repeat(64),
};

const MAPPINGS: CloudTransitObserverMapping[] = [
  {
    observer_kind: "cloud_transit",
    observer: "aws-ta-hf",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
    account_id: "123456789012",
    region: "us-east-1",
    transit_resource_id: "tgw-0a1b2c3d4e5f60001",
  },
  {
    observer_kind: "cloud_transit",
    observer: "mscs-hf",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
    subscription_id: "00000000-0000-0000-0000-000000000000",
    region: "eastus2",
    transit_resource_id: "atlas-er-eastus2",
  },
  {
    observer_kind: "cloud_transit",
    observer: "gcp-ta-hf",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
    gcp_project_id: "atlas-demo-project",
    region: "us-central1",
    transit_resource_id: "atlas-cr-us-central1",
  },
];

function makeConfig(
  overrides: Partial<SupplementalSourceConfiguration> = {},
): SupplementalSourceConfiguration {
  return {
    source: "cloud_transit",
    state: "active",
    indexes: ["cloud_transit"],
    authorities: ["aws-ta-hf", "mscs-hf", "gcp-ta-hf"],
    schemaQualified: true,
    staleAfterSeconds: 1800,
    mappings: MAPPINGS,
    ...overrides,
  };
}

describe("cloud transit search contract and fail-closed gates", () => {
  it("puts | head 10001 before projection, computes input_count before where, pushes predicates before head, drops _raw, and isolates providers", () => {
    const config = makeConfig();
    const expectedBasePredicates: Record<CloudTransitSource, string[]> = {
      aws_dx: [
        '"AWS/DX"',
        '"VirtualInterfaceBgpStatus"',
        '"aws.directconnect"',
      ],
      aws_tgw: ['"AWS/TransitGateway"', '"PacketDropCountBlackhole"'],
      aws_natgw: ['"AWS/NATGateway"', '"ErrorPortAllocation"'],
      azure_expressroute: ['"expressRouteCircuits"', '"BgpAvailability"'],
      azure_vwan: ['"virtualHubs"', '"BgpPeerStatus"'],
      gcp_cloud_router: [
        '"router.googleapis.com/bgp/session_up"',
        '"router.googleapis.com/nat/port_usage"',
      ],
      gcp_interconnect: [
        '"interconnect.googleapis.com/network/attachment/operational_status"',
        '"interconnect.googleapis.com/network/interconnect/dropped_packets_count"',
      ],
    };
    for (const source of CLOUD_TRANSIT_SOURCES) {
      const spl = buildCloudTransitSearch(source, config, selection);
      const headIdx = spl.indexOf("| head 10001");
      const scanIdx = spl.indexOf("| eventstats count AS source_scan_count");
      const matchIdx = spl.indexOf("| eval adm_keep=if(ct_source_match=1");
      const inputIdx = spl.indexOf("| eventstats sum(adm_keep) AS input_count");
      const spathIdx = spl.indexOf("spath(_raw");
      const fieldsIdx = spl.indexOf("| fields ct_shape");
      expect(headIdx).toBeGreaterThan(0);
      expect(scanIdx).toBeGreaterThan(headIdx);
      expect(spathIdx).toBeGreaterThan(scanIdx);
      expect(matchIdx).toBeGreaterThan(spathIdx);
      expect(inputIdx).toBeGreaterThan(matchIdx);
      expect(fieldsIdx).toBeGreaterThan(inputIdx);
      expect(spl).toContain(
        "source_scan_capped=if(source_scan_count>10000,1,0)",
      );
      const beforeHead = spl.slice(0, headIdx);
      for (const token of expectedBasePredicates[source]) {
        expect(beforeHead).toContain(token);
      }
      expect(spl).toContain("| fields - _raw");
      expect(spl).not.toMatch(/\bjoin\b|\bappend\b|\bmultisearch\b/i);
      for (const sensitive of [
        "http_url",
        "src_user",
        "dest_user",
        "password",
        "cookie",
        "sql_statement",
      ]) {
        expect(spl).not.toContain(sensitive);
      }
    }
    const awsSpl = buildCloudTransitSearch("aws_dx", config, selection);
    expect(awsSpl).toContain(
      'sourcetype IN ("aws:cloudwatch","aws:cloudwatch:events")',
    );
    expect(awsSpl).not.toContain("mscs:");
    expect(awsSpl).not.toContain("google:gcp:");

    const azSpl = buildCloudTransitSearch(
      "azure_expressroute",
      config,
      selection,
    );
    expect(azSpl).toContain(
      'sourcetype IN ("mscs:azure:metrics","mscs:resource:expressroute")',
    );
    expect(azSpl).not.toContain("aws:cloudwatch");
    expect(azSpl).not.toContain("google:gcp:");

    const gcpSpl = buildCloudTransitSearch(
      "gcp_cloud_router",
      config,
      selection,
    );
    expect(gcpSpl).toContain(
      'sourcetype IN ("google:gcp:monitoring","google:gcp:compute:router")',
    );
    expect(gcpSpl).not.toContain("aws:cloudwatch");
    expect(gcpSpl).not.toContain("mscs:");
  });

  it("fails closed when schemaQualified=false, state!=active, or index=unconfigured_optional", () => {
    expect(() =>
      buildCloudTransitSearch(
        "aws_dx",
        makeConfig({ schemaQualified: false }),
        selection,
      ),
    ).toThrow(/active and schema-qualified/i);

    expect(() =>
      buildCloudTransitSearch(
        "aws_tgw",
        makeConfig({ state: "staged" }),
        selection,
      ),
    ).toThrow(/active and schema-qualified/i);

    expect(() =>
      buildCloudTransitSearch(
        "aws_natgw",
        makeConfig({ indexes: ["unconfigured_optional"] }),
        selection,
      ),
    ).toThrow(/index configuration/i);
  });

  it("extends search window for delayed cloud metrics", () => {
    expect(cloudTransitSearchWindow(selection)).toEqual({
      start: BASE,
      end: BASE + 300 + 3600,
    });
  });
});

describe("cloud transit normalization and honesty", () => {
  const config = makeConfig();
  const awsItems = envelopes("aws_transit.ndjson");
  const azureItems = envelopes("azure_transit.ndjson");
  const gcpItems = envelopes("gcp_transit.ndjson");
  const negItems = envelopes("negative_unqualified.ndjson");

  it("normalizes AWS Direct Connect BGP up/down honestly (BGP up != packet delivery)", () => {
    const rows = projectFixtureRows("aws_dx", awsItems);
    const { records, rejected } = normalizeCloudTransitEvidence(
      AWS_DX_CONTRACT,
      rows,
      selection,
      config,
    );
    expect(rejected).toBe(0);
    expect(records).toHaveLength(2);
    expect(records[0]).toMatchObject({
      transitSource: "aws_dx",
      provider: "aws",
      signalKind: "bgp_state",
      bgpState: "up",
      status: "ok",
      metricName: "VirtualInterfaceBgpStatus",
      metricUnit: "Count",
      resource: { id: "dxvif-0123abcd", subResourceId: "dxcon-0123abcd" },
    });
    expect(records[0].honestMeaning).toContain(
      "does NOT prove packet delivery",
    );
    expect(records[0].limitations).toContain("bgp_up_is_not_packet_delivery");
    expect(records[1]).toMatchObject({
      signalKind: "bgp_state",
      bgpState: "down",
      status: "attention",
      recordShape: "aws_dx_event",
    });
  });

  it("normalizes AWS TGW blackhole drops as that sensor's verdict only", () => {
    const rows = projectFixtureRows("aws_tgw", awsItems);
    const { records, rejected } = normalizeCloudTransitEvidence(
      AWS_TGW_CONTRACT,
      rows,
      selection,
      config,
    );
    expect(rejected).toBe(0);
    expect(records).toHaveLength(2);
    expect(records[0]).toMatchObject({
      transitSource: "aws_tgw",
      signalKind: "blackhole_drop",
      status: "attention",
      metricName: "PacketDropCountBlackhole",
      metricValue: 14,
      metricUnit: "Count",
    });
    expect(records[0].honestMeaning).toContain(
      "that sensor's drop verdict only",
    );
    expect(records[0].observerContext).toContainEqual({
      label: "Account ID",
      value: "123456789012",
    });
    expect(records[0].observerContext).toContainEqual({
      label: "Mapped transit resource",
      value: "tgw-0a1b2c3d4e5f60001",
    });
  });

  it("normalizes AWS NAT Gateway ErrorPortAllocation as exhaustion evidence, not identity", () => {
    const rows = projectFixtureRows("aws_natgw", awsItems);
    const { records, rejected } = normalizeCloudTransitEvidence(
      AWS_NATGW_CONTRACT,
      rows,
      selection,
      config,
    );
    expect(rejected).toBe(0);
    expect(records).toHaveLength(2);
    expect(records[0]).toMatchObject({
      transitSource: "aws_natgw",
      signalKind: "port_exhaustion",
      status: "attention",
      metricName: "ErrorPortAllocation",
      metricValue: 12,
      metricUnit: "Count",
    });
    expect(records[0].honestMeaning).toContain("port exhaustion evidence only");
    expect(records[0].limitations).toContain(
      "port_allocation_is_exhaustion_evidence_not_identity",
    );
  });

  it("normalizes Azure ExpressRoute and Virtual WAN with subscription_id context", () => {
    const erRows = projectFixtureRows("azure_expressroute", azureItems);
    const er = normalizeCloudTransitEvidence(
      AZURE_EXPRESSROUTE_CONTRACT,
      erRows,
      selection,
      config,
    );
    expect(er.rejected).toBe(0);
    expect(er.records[0]).toMatchObject({
      transitSource: "azure_expressroute",
      provider: "azure",
      bgpState: "up",
      metricValue: 100,
      metricUnit: "Percent",
    });
    expect(er.records[0].observerContext).toContainEqual({
      label: "Subscription ID",
      value: "00000000-0000-0000-0000-000000000000",
    });

    const vwanRows = projectFixtureRows("azure_vwan", azureItems);
    const vwan = normalizeCloudTransitEvidence(
      AZURE_VWAN_CONTRACT,
      vwanRows,
      selection,
      config,
    );
    expect(vwan.rejected).toBe(0);
    expect(vwan.records).toHaveLength(2);
    expect(vwan.records.map((r) => r.status)).toEqual([
      "attention",
      "attention",
    ]);
  });

  it("normalizes GCP Cloud Router and Interconnect with gcp_project_id context", () => {
    const crRows = projectFixtureRows("gcp_cloud_router", gcpItems);
    const cr = normalizeCloudTransitEvidence(
      GCP_CLOUD_ROUTER_CONTRACT,
      crRows,
      selection,
      config,
    );
    expect(cr.rejected).toBe(0);
    expect(cr.records).toHaveLength(4);
    expect(cr.records[0]).toMatchObject({
      transitSource: "gcp_cloud_router",
      provider: "gcp",
      bgpState: "up",
      metricUnit: "Boolean",
    });
    // F3: port_usage is per-VM max to one endpoint; never divided by allocated_ports -> always unknown
    expect(cr.records[2]).toMatchObject({
      signalKind: "port_exhaustion",
      status: "unknown",
      metricName: "router.googleapis.com/nat/port_usage",
      metricValue: 896,
      metricUnit: "Ports",
      resource: {
        id: "atlas-cr-us-central1",
        subResourceId: "atlas-nat-us-central1",
      },
    });
    expect(cr.records[2].limitations).toContain(
      "gcp_nat_port_usage_has_no_per_vm_denominator",
    );
    expect(cr.records[2].honestMeaning).toContain(
      "no per-VM port allocation denominator",
    );
    expect(cr.records[0].observerContext).toContainEqual({
      label: "GCP project ID",
      value: "atlas-demo-project",
    });

    // F3: dropped_sent_packets_count with reason=OUT_OF_RESOURCES is classified as port_exhaustion attention
    expect(cr.records[3]).toMatchObject({
      signalKind: "port_exhaustion",
      status: "attention",
      metricName: "router.googleapis.com/nat/dropped_sent_packets_count",
      metricValue: 14,
      metricUnit: "Count",
    });
    expect(cr.records[3].honestMeaning).toContain("OUT_OF_RESOURCES");

    // dropped_sent_packets_count without OUT_OF_RESOURCES stays blackhole_drop
    const nonOorDrop = normalizeCloudTransitEvidence(
      GCP_CLOUD_ROUTER_CONTRACT,
      [{ ...crRows[3], ct_status_detail: "nat_gateway" }],
      selection,
      config,
    );
    expect(nonOorDrop.records[0]).toMatchObject({
      signalKind: "blackhole_drop",
      status: "attention",
    });

    const icRows = projectFixtureRows("gcp_interconnect", gcpItems);
    const ic = normalizeCloudTransitEvidence(
      GCP_INTERCONNECT_CONTRACT,
      icRows,
      selection,
      config,
    );
    expect(ic.rejected).toBe(0);
    expect(ic.records).toHaveLength(2);
    expect(ic.records[1]).toMatchObject({
      signalKind: "blackhole_drop",
      status: "attention",
      metricValue: 3,
      metricUnit: "Count",
    });
  });

  it("rejects malformed/negative fixture rows and observer mismatches fail-closed", () => {
    const negAwsDx = projectFixtureRows("aws_dx", negItems);
    const negAwsTgw = projectFixtureRows("aws_tgw", negItems);
    const negAzEr = projectFixtureRows("azure_expressroute", negItems);

    expect(
      normalizeCloudTransitEvidence(
        AWS_DX_CONTRACT,
        negAwsDx,
        selection,
        config,
      ).rejected,
    ).toBe(negAwsDx.length);
    expect(
      normalizeCloudTransitEvidence(
        AWS_TGW_CONTRACT,
        negAwsTgw,
        selection,
        config,
      ).rejected,
    ).toBe(negAwsTgw.length);
    expect(
      normalizeCloudTransitEvidence(
        AZURE_EXPRESSROUTE_CONTRACT,
        negAzEr,
        selection,
        config,
      ).rejected,
    ).toBe(negAzEr.length);

    // Observer account_id mismatch is rejected
    const [validDx] = projectFixtureRows("aws_dx", awsItems);
    expect(
      normalizeCloudTransitEvidence(
        AWS_DX_CONTRACT,
        [{ ...validDx, ct_account_id: "999999999999" }],
        selection,
        config,
      ).rejected,
    ).toBe(1);
  });
});

describe("cloud transit loader, isolated investigation, and panel", () => {
  it("loads isolated results per sensor and distinguishes Not covered vs None observed vs Attention", async () => {
    const config = makeConfig();
    const allItems = [
      ...envelopes("aws_transit.ndjson"),
      ...envelopes("azure_transit.ndjson"),
      ...envelopes("gcp_transit.ndjson"),
    ];
    const client: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        let matched: Row[] = [];
        if (req.search.includes('ct_namespace="AWS/DX"'))
          matched = projectFixtureRows("aws_dx", allItems);
        else if (req.search.includes('ct_namespace="AWS/TransitGateway"'))
          matched = projectFixtureRows("aws_tgw", allItems);
        else if (req.search.includes('ct_namespace="AWS/NATGateway"'))
          matched = projectFixtureRows("aws_natgw", allItems);
        else if (
          req.search.includes(
            'ct_namespace="Microsoft.Network/expressRouteCircuits"',
          )
        )
          matched = projectFixtureRows("azure_expressroute", allItems);
        else if (
          req.search.includes('ct_namespace="Microsoft.Network/virtualHubs"')
        )
          matched = projectFixtureRows("azure_vwan", allItems);
        else if (req.search.includes('ct_namespace="router.googleapis.com"'))
          matched = projectFixtureRows("gcp_cloud_router", allItems);
        else if (
          req.search.includes('ct_namespace="interconnect.googleapis.com"')
        )
          matched = []; // exercise None observed
        return {
          rows: [
            ...matched,
            {
              kind: "supplemental_completion",
              schema_version: "1",
              input_count: String(matched.length),
              returned_count: String(matched.length),
              input_capped: "0",
              oversized: "0",
            },
          ],
          warnings: [],
          errors: [],
        };
      }),
    };

    const configurationClient: EvidenceConfigClient = {
      read: async () => ({
        fingerprint: "a".repeat(64),
        trafficContract: 1,
        summaryIndexes: ["adm_summary"],
        mappings: MAPPINGS,
        identities: [],
        identityAvailable: true,
        dns: [],
        supplemental: [structuredClone(config)],
        maxAgeSeconds: 3600,
      }),
    };

    const investigation = await investigateCloudTransit(
      client,
      selection,
      new AbortController().signal,
      { configurationClient },
    );
    expect(investigation.sources).toHaveLength(7);
    const bySource = Object.fromEntries(
      investigation.sources.map((s) => [s.transitSource, s]),
    );
    expect(bySource.aws_dx.status).toBe("attention");
    expect(bySource.aws_tgw.status).toBe("attention");
    expect(bySource.aws_natgw.status).toBe("attention");
    expect(bySource.azure_expressroute.status).toBe("ok");
    expect(bySource.gcp_interconnect.status).toBe("none_observed");

    const html = renderToStaticMarkup(
      <CloudTransitResultView investigation={investigation} />,
    );
    expect(html).toContain("AWS transit sensors (isolated)");
    expect(html).toContain("Azure transit sensors (isolated)");
    expect(html).toContain("GCP transit sensors (isolated)");
    expect(html).toContain("BGP up does not prove packet delivery");
    expect(html).toContain("exhaustion evidence, not identity");
    expect(html).toContain("None observed in this window");
    expect(html).toContain("14 Count");
    expect(html).toContain("100 Percent");
  });

  it("renders Not covered when schemaQualified=false and dispatches nothing on initial render", async () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    const stagedConfig = makeConfig({ schemaQualified: false });
    const configurationClient: EvidenceConfigClient = {
      read: async () => ({
        fingerprint: "a".repeat(64),
        trafficContract: 1,
        summaryIndexes: ["adm_summary"],
        mappings: MAPPINGS,
        identities: [],
        identityAvailable: true,
        dns: [],
        supplemental: [stagedConfig],
        maxAgeSeconds: 3600,
      }),
    };

    const panelHtml = renderToStaticMarkup(
      <CloudTransitEvidencePanel
        selection={selection}
        client={client}
        configurationClient={configurationClient}
      />,
    );
    expect(search).not.toHaveBeenCalled();
    expect(panelHtml).toContain("Not live-validated");

    const single = await loadCloudTransitEvidence(
      client,
      "aws_dx",
      selection,
      new AbortController().signal,
      configurationClient,
    );
    expect(search).not.toHaveBeenCalled();
    expect(summarizeTransitResult("aws_dx", single).status).toBe("not_covered");
  });

  it("downgrades lower-bound and unknown-observation transit results instead of returning ok/none_observed", () => {
    const config = makeConfig();
    const gcpItems = envelopes("gcp_transit.ndjson");
    const [bgpUp] = normalizeCloudTransitEvidence(
      GCP_CLOUD_ROUTER_CONTRACT,
      [projectFixtureRows("gcp_cloud_router", gcpItems)[0]],
      selection,
      config,
    ).records;
    const [usageOnly] = normalizeCloudTransitEvidence(
      GCP_CLOUD_ROUTER_CONTRACT,
      [projectFixtureRows("gcp_cloud_router", gcpItems)[2]],
      selection,
      config,
    ).records;

    const baseResult = {
      schemaVersion: 1 as const,
      source: "cloud_transit" as const,
      selection,
      capturedAt: BASE,
      inspectedWindow: selection.window,
      configurationFingerprint: "a".repeat(64),
      configurationChanged: false,
      state: "complete" as const,
      schemaQualified: true,
      inputCount: 1,
      inputCapped: false,
      outputCapped: false,
      rejected: 0,
      oversized: 0,
      records: [bgpUp],
      coverage: [],
    };

    expect(
      summarizeTransitResult("gcp_cloud_router", baseResult),
    ).toMatchObject({
      status: "ok",
      lowerBound: false,
    });

    // Lower-bound with ok records -> unknown (never ok)
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeTransitResult("gcp_cloud_router", {
        ...baseResult,
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.lowerBound).toBe(true);
    }

    // Lower-bound with 0 records -> unknown (never none_observed)
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeTransitResult("gcp_cloud_router", {
        ...baseResult,
        inputCount: 0,
        records: [],
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.lowerBound).toBe(true);
    }

    // Unknown observation (port_usage without allocated_ports) -> summary status unknown (not ok)
    const unknownObsSummary = summarizeTransitResult("gcp_cloud_router", {
      ...baseResult,
      records: [usageOnly],
    });
    expect(unknownObsSummary.status).toBe("unknown");

    // Attention stays attention even when outputCapped is true
    const attentionSummary = summarizeTransitResult("gcp_cloud_router", {
      ...baseResult,
      outputCapped: true,
      records: [{ ...bgpUp, status: "attention" }],
    });
    expect(attentionSummary.status).toBe("attention");
    expect(attentionSummary.lowerBound).toBe(true);

    const html = renderToStaticMarkup(
      <CloudTransitResultView
        investigation={{
          schemaVersion: 1,
          capturedAt: BASE,
          sources: [unknownObsSummary],
          coverage: [],
        }}
      />,
    );
    expect(html).toContain('data-status-chip="unknown"');
    expect(html).toContain("Unknown");
  });

  it("F5: Direct Connect ConnectionState prefers Minimum and marks fractional values attention/unknown, never ok", () => {
    const config = makeConfig();
    const dxSpl = buildCloudTransitSearch("aws_dx", config, selection);
    expect(dxSpl).toContain(
      'in(ct_metric_name,"ConnectionState","VirtualInterfaceBgpStatus"),coalesce(spath(_raw,"Minimum")',
    );

    const [baseDx] = projectFixtureRows(
      "aws_dx",
      envelopes("aws_transit.ndjson"),
    );
    const connStateRows = [
      {
        ...baseDx,
        ct_metric_name: "ConnectionState",
        ct_metric_value: "0.5",
        ct_statistic: "Average",
      },
      {
        ...baseDx,
        ct_metric_name: "ConnectionState",
        ct_metric_value: "1.5",
        ct_statistic: "Average",
      },
      {
        ...baseDx,
        ct_metric_name: "ConnectionState",
        ct_metric_value: "1",
        ct_statistic: "Minimum",
      },
    ];
    const normalized = normalizeCloudTransitEvidence(
      AWS_DX_CONTRACT,
      connStateRows,
      selection,
      config,
    );
    expect(normalized.rejected).toBe(0);
    expect(normalized.records[0]).toMatchObject({
      signalKind: "link_state",
      status: "attention",
    });
    expect(normalized.records[0].honestMeaning).toContain("flapped");
    expect(normalized.records[1]).toMatchObject({
      signalKind: "link_state",
      status: "unknown",
    });
    expect(normalized.records[2]).toMatchObject({
      signalKind: "link_state",
      status: "ok",
    });
  });

  it("exercises real generated SPL projection and filtering text across all 7 transit sources", () => {
    const config = makeConfig();

    const dxSpl = buildCloudTransitSearch("aws_dx", config, selection);
    expect(dxSpl).toContain('ct_eb_source=spath(_raw,"source")');
    expect(dxSpl).toContain('ct_eb_bgp=spath(_raw,"detail.bgpStatus")');
    expect(dxSpl).toContain(
      'ct_shape=case(isnotnull(ct_eb_bgp) AND ct_eb_source="aws.directconnect","aws_dx_event"',
    );
    expect(dxSpl).toContain("ct_bgp_state=lower(ct_eb_bgp)");
    expect(dxSpl).toContain(
      'ct_status_detail=coalesce(spath(_raw,"detail.reason"),spath(_raw,"detail-type"))',
    );
    expect(dxSpl).toContain(
      'in(ct_metric_name,"VirtualInterfaceBgpStatus","ConnectionState","ConnectionBpsIngress","ConnectionBpsEgress","ConnectionPpsIngress","ConnectionPpsEgress","VirtualInterfaceBgpEvent")',
    );
    expect(dxSpl).toContain("| fields - ct_eb_source ct_eb_bgp");

    const tgwSpl = buildCloudTransitSearch("aws_tgw", config, selection);
    expect(tgwSpl).toContain(
      'ct_metric_value=if(ct_metric_name="ActiveConnectionCount",coalesce(spath(_raw,"Maximum")',
    );
    expect(tgwSpl).toContain(
      'case(isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"Maximum")),"Maximum"',
    );
    expect(tgwSpl).toContain(
      'ct_resource_id=coalesce(spath(_raw,"dimensions.TransitGateway"),spath(_raw,"dimensions.TransitGatewayAttachment"))',
    );

    const natgwSpl = buildCloudTransitSearch("aws_natgw", config, selection);
    expect(natgwSpl).toContain(
      'ct_resource_id=spath(_raw,"dimensions.NatGatewayId"), ct_sub_resource_id=null()',
    );
    expect(natgwSpl).toContain(
      'ct_source_match=if(ct_namespace="AWS/NATGateway" AND in(ct_metric_name,"ErrorPortAllocation","PacketsDropCount","ConnectionAttemptCount","ConnectionEstablishedCount","ActiveConnectionCount","BytesInFromDestination","BytesOutToDestination","BytesInFromSource","BytesOutToSource"),1,0)',
    );

    const erSpl = buildCloudTransitSearch(
      "azure_expressroute",
      config,
      selection,
    );
    expect(erSpl).toContain(
      'ct_statistic=coalesce(spath(_raw,"aggregationType"),"Average")',
    );
    expect(erSpl).toContain(
      'ct_period_seconds=case(spath(_raw,"timeGrain")="PT1M","60",spath(_raw,"timeGrain")="PT5M","300",spath(_raw,"timeGrain")="PT15M","900"',
    );

    const vwanSpl = buildCloudTransitSearch("azure_vwan", config, selection);
    expect(vwanSpl).toContain(
      'ct_bgp_state=lower(spath(_raw,"dimensions.bgpState"))',
    );

    const crSpl = buildCloudTransitSearch(
      "gcp_cloud_router",
      config,
      selection,
    );
    expect(crSpl).toContain(
      'ct_bool_raw=spath(_raw,"value.boolValue"), ct_metric_value=coalesce(spath(_raw,"value.doubleValue"),spath(_raw,"value.int64Value"),case(ct_bool_raw="true","1",ct_bool_raw="false","0",true(),null())',
    );
    expect(crSpl).toContain(
      'ct_statistic=coalesce(spath(_raw,"metricKind"),"GAUGE")',
    );
    expect(crSpl).toContain(
      'ct_bgp_state=case(ct_metric_name="router.googleapis.com/bgp/session_up" AND ct_metric_value="1","up",ct_metric_name="router.googleapis.com/bgp/session_up" AND ct_metric_value="0","down",true(),null())',
    );
    expect(crSpl).toContain(
      'ct_status_detail=coalesce(spath(_raw,"metric.labels.reason"),spath(_raw,"resource.type"),spath(_raw,"metricKind"))',
    );

    const icSpl = buildCloudTransitSearch(
      "gcp_interconnect",
      config,
      selection,
    );
    expect(icSpl).toContain(
      'ct_namespace=case(match(ct_metric_name,"^router\\.googleapis\\.com/"),"router.googleapis.com",match(ct_metric_name,"^interconnect\\.googleapis\\.com/"),"interconnect.googleapis.com",true(),null())',
    );
    expect(icSpl).toContain("| fields - ct_bool_raw");
  });

  it("treats throughput and GCP allocated_ports as context-only and requires a decisive ok metric to summarize OK", () => {
    const config = makeConfig();
    const tgwRows = projectFixtureRows(
      "aws_tgw",
      envelopes("aws_transit.ndjson"),
    );
    const bytesInOnly = normalizeCloudTransitEvidence(
      AWS_TGW_CONTRACT,
      [tgwRows[1]],
      selection,
      config,
    );
    expect(bytesInOnly.rejected).toBe(0);
    expect(bytesInOnly.records[0]).toMatchObject({
      metricName: "BytesIn",
      signalKind: "throughput",
      status: "informational",
    });

    const baseResult = {
      schemaVersion: 1 as const,
      source: "cloud_transit" as const,
      selection,
      capturedAt: BASE,
      inspectedWindow: selection.window,
      configurationFingerprint: "a".repeat(64),
      configurationChanged: false,
      state: "complete" as const,
      schemaQualified: true,
      inputCount: 1,
      inputCapped: false,
      outputCapped: false,
      rejected: 0,
      oversized: 0,
      coverage: [],
    };

    // Feed with only BytesIn (throughput) -> must summarize unknown, never ok
    expect(
      summarizeTransitResult("aws_tgw", {
        ...baseResult,
        records: bytesInOnly.records,
      }).status,
    ).toBe("unknown");

    // Feed with only session_up + allocated_ports -> must summarize unknown (allocated_ports is context-only unknown)
    const crRows = projectFixtureRows(
      "gcp_cloud_router",
      envelopes("gcp_transit.ndjson"),
    );
    const sessionAndAlloc = normalizeCloudTransitEvidence(
      GCP_CLOUD_ROUTER_CONTRACT,
      [crRows[0], crRows[1]],
      selection,
      config,
    );
    expect(sessionAndAlloc.records[0].status).toBe("ok");
    expect(sessionAndAlloc.records[1]).toMatchObject({
      metricName: "router.googleapis.com/nat/allocated_ports",
      signalKind: "port_exhaustion",
      status: "unknown",
    });
    expect(
      summarizeTransitResult("gcp_cloud_router", {
        ...baseResult,
        inputCount: 2,
        records: sessionAndAlloc.records,
      }).status,
    ).toBe("unknown");
  });

  it("validates ct_statistic per metric: rejects Maximum/SampleCount on state metrics and Minimum/SampleCount on counters to unknown", () => {
    const config = makeConfig();
    const [baseDx] = projectFixtureRows(
      "aws_dx",
      envelopes("aws_transit.ndjson"),
    );
    const badState = normalizeCloudTransitEvidence(
      AWS_DX_CONTRACT,
      [
        {
          ...baseDx,
          ct_metric_name: "ConnectionState",
          ct_metric_value: "1",
          ct_statistic: "Maximum",
        },
        {
          ...baseDx,
          ct_metric_name: "ConnectionState",
          ct_metric_value: "1",
          ct_statistic: "SampleCount",
        },
        {
          ...baseDx,
          ct_metric_name: "VirtualInterfaceBgpStatus",
          ct_metric_value: "1",
          ct_statistic: "Maximum",
        },
        {
          ...baseDx,
          ct_metric_name: "VirtualInterfaceBgpStatus",
          ct_metric_value: "1",
          ct_statistic: "SampleCount",
        },
      ],
      selection,
      config,
    );
    expect(badState.rejected).toBe(0);
    for (const rec of badState.records) {
      expect(rec.status).toBe("unknown");
    }
    expect(badState.records[2].bgpState).toBe("unknown");
    expect(badState.records[3].bgpState).toBe("unknown");

    const [baseTgw] = projectFixtureRows(
      "aws_tgw",
      envelopes("aws_transit.ndjson"),
    );
    const badTgwCounters = normalizeCloudTransitEvidence(
      AWS_TGW_CONTRACT,
      [
        {
          ...baseTgw,
          ct_metric_name: "PacketDropCountBlackhole",
          ct_metric_value: "0",
          ct_statistic: "Minimum",
        },
        {
          ...baseTgw,
          ct_metric_name: "PacketDropCountBlackhole",
          ct_metric_value: "3",
          ct_statistic: "SampleCount",
        },
      ],
      selection,
      config,
    );
    expect(badTgwCounters.records.map((r) => r.status)).toEqual([
      "unknown",
      "unknown",
    ]);

    const [baseNatGw] = projectFixtureRows(
      "aws_natgw",
      envelopes("aws_transit.ndjson"),
    );
    const badNatGwCounters = normalizeCloudTransitEvidence(
      AWS_NATGW_CONTRACT,
      [
        {
          ...baseNatGw,
          ct_metric_name: "ErrorPortAllocation",
          ct_metric_value: "0",
          ct_statistic: "Minimum",
        },
        {
          ...baseNatGw,
          ct_metric_name: "ErrorPortAllocation",
          ct_metric_value: "2",
          ct_statistic: "SampleCount",
        },
      ],
      selection,
      config,
    );
    expect(badNatGwCounters.records.map((r) => r.status)).toEqual([
      "unknown",
      "unknown",
    ]);
  });
});
