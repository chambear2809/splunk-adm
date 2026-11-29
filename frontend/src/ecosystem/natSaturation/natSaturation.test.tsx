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
  ASA_NAT_CONTRACT,
  AWS_NATGW_CONTRACT,
  F5_SNAT_CONTRACT,
  FORTIGATE_SESSION_CONTRACT,
  NAT_METRIC_NAME_RE,
  NAT_SATURATION_EVENT_CONTRACTS,
  NAT_SATURATION_SOURCES,
  NatSaturationEvidencePanel,
  NatSaturationResultView,
  PAN_SESSION_CONTRACT,
  buildNatMstatsSearch,
  buildNatSaturationSearch,
  investigateNatSaturation,
  loadNatSaturationEvidence,
  natSaturationSearchWindow,
  normalizeNatSaturationEventEvidence,
  normalizeSc4snmpSessionEvidence,
  summarizeNatSaturationResult,
  type NatGatewayObserverMapping,
  type NatSaturationSource,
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
    new URL(`../../../../fixtures/nat-saturation/${name}`, import.meta.url),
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

function fortiKv(raw: string, key: string): string | undefined {
  const re = new RegExp(
    `(?:^|[ ,])${key}=\\"([^\\"]*)\\"|` + `(?:^|[ ,])${key}=([^\\" ,]+)`,
    "i",
  );
  const m = re.exec(raw);
  return m ? (m[1] ?? m[2]) : undefined;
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

/** Emulate the SPL projection for one of the 5 event NAT saturation sources. */
function projectFixtureRows(
  natSource: Exclude<NatSaturationSource, "sc4snmp_session">,
  items: Envelope[],
): Row[] {
  const contract = NAT_SATURATION_EVENT_CONTRACTS[natSource];
  return items
    .filter((item) => contract.sourcetypes.includes(item.sourcetype))
    .map((item, idx) => {
      const base = envelopeRow(item, idx);
      const iso = new Date(item.time * 1000)
        .toISOString()
        .replace(".000Z", "Z");
      if (natSource === "asa_nat") {
        const msgId = /%(?:ASA|FTD)-\d-(\d{6})/.exec(item.event)?.[1];
        const pool =
          /(?:PAT\s+pool|xlate\s+pool|pool)\s+([A-Za-z0-9._:/-]+)/i.exec(
            item.event,
          )?.[1];
        const ratio =
          /(?:connection|embryonic\s+connection|per-client\s+embryonic\s+connection)\s+limit\s+exceeded\s+(\d{1,12})\/(\d{1,12})/i.exec(
            item.event,
          );
        const limitIds = new Set(["201003", "201011", "201012", "202011"]);
        const activeCnt = msgId && limitIds.has(msgId) ? ratio?.[1] : undefined;
        const limitCnt = msgId && limitIds.has(msgId) ? ratio?.[2] : undefined;
        const hasUser = /\b(?:Username|src_user|dest_user)\s*=/i.test(
          item.event,
        );
        const allowed = new Set([
          "201002",
          "201003",
          "201011",
          "201012",
          "202010",
          "202011",
          "305006",
          "321001",
        ]);
        const sourceMatch = !hasUser && msgId && allowed.has(msgId) ? "1" : "0";
        const parseOk =
          sourceMatch === "1" && (pool || activeCnt || limitCnt) ? "1" : "0";
        return {
          ...base,
          nat_msg_id: msgId,
          nat_pool: pool,
          nat_device: item.host,
          nat_active_count: activeCnt,
          nat_limit: limitCnt,
          nat_timestamp: String(item.time),
          nat_source_match: sourceMatch,
          nat_parse_ok: parseOk,
        };
      }
      if (natSource === "pan_session") {
        const body = JSON.parse(item.event) as Json;
        const subtype = String(
          body.subtype ?? body.log_subtype ?? "",
        ).toLowerCase();
        const eventid = String(
          body.eventid ?? body.session_end_reason ?? "",
        ).toLowerCase();
        const isGeneral =
          item.sourcetype === "pan:system" && subtype === "general";
        const sysIds = new Set([
          "nat-pool-exhausted",
          "nat-oversubscription",
          "dp-session-table-full",
          "session-table-full",
          "session-table-utilization",
          "dataplane-session-limit",
          "ctd-session-exhausted",
        ]);
        const trIds = new Set(["resources-unavailable", "nat-failure"]);
        const sourceMatch =
          !isGeneral &&
          ((item.sourcetype === "pan:system" && sysIds.has(eventid)) ||
            (item.sourcetype === "pan:traffic" && trIds.has(eventid)))
            ? "1"
            : "0";
        const srcIp = body.src_ip ? String(body.src_ip) : undefined;
        const destIp = body.dest_ip ? String(body.dest_ip) : undefined;
        const pool = body.nat_pool ?? body.pool ?? body.rule;
        const parseOk =
          sourceMatch === "1" &&
          ((item.sourcetype === "pan:traffic" && srcIp && destIp) ||
            (item.sourcetype === "pan:system" &&
              (pool ||
                body.active_sessions !== undefined ||
                body.utilization_pct !== undefined ||
                body.error_count !== undefined)))
            ? "1"
            : "0";
        return {
          ...base,
          nat_subtype: subtype,
          nat_msg_id: eventid,
          nat_pool: pool ? String(pool) : undefined,
          nat_device: String(body.dvc_name ?? body.dvc ?? item.host),
          nat_virtual_context: body.vsys ? String(body.vsys) : undefined,
          nat_active_count:
            body.active_sessions !== undefined
              ? String(body.active_sessions)
              : undefined,
          nat_limit:
            body.max_sessions !== undefined
              ? String(body.max_sessions)
              : undefined,
          nat_utilization_pct:
            body.utilization_pct !== undefined
              ? String(body.utilization_pct)
              : undefined,
          nat_error_count:
            body.error_count !== undefined
              ? String(body.error_count)
              : undefined,
          nat_src_ip: srcIp,
          nat_dest_ip: destIp,
          nat_xlate_ip: body.src_translated_ip
            ? String(body.src_translated_ip)
            : undefined,
          nat_protocol: body.transport ? String(body.transport) : undefined,
          nat_timestamp: String(body.generated_time ?? iso),
          nat_source_match: sourceMatch,
          nat_parse_ok: parseOk,
        };
      }
      if (natSource === "fortigate_session") {
        const subtype = fortiKv(item.event, "subtype")?.toLowerCase();
        const logid = fortiKv(item.event, "logid");
        const logdesc = fortiKv(item.event, "logdesc");
        const pool = fortiKv(item.event, "poolname");
        const session = fortiKv(item.event, "session");
        const maxsession = fortiKv(item.event, "maxsession");
        const utilization = fortiKv(item.event, "utilization");
        const errorcount = fortiKv(item.event, "errorcount");
        const isAuth =
          subtype === "vpn" || logid === "0100032001" || logid === "0101039424";
        const allowedIds = new Set([
          "0100022800",
          "0100022801",
          "0100022921",
          "0100022922",
          "0100040704",
        ]);
        const sourceMatch =
          !isAuth &&
          ((logid && allowedIds.has(logid)) ||
            /(?:conserve mode|session table|nat port|ip pool exhausted)/i.test(
              logdesc ?? "",
            ))
            ? "1"
            : "0";
        const parseOk =
          sourceMatch === "1" &&
          logid &&
          (pool ||
            session ||
            maxsession ||
            utilization ||
            errorcount ||
            /conserve mode/i.test(logdesc ?? ""))
            ? "1"
            : "0";
        return {
          ...base,
          nat_subtype: subtype,
          nat_msg_id: logid,
          nat_logdesc: logdesc,
          nat_pool: pool,
          nat_device:
            fortiKv(item.event, "devname") ??
            fortiKv(item.event, "devid") ??
            item.host,
          nat_virtual_context: fortiKv(item.event, "vd"),
          nat_active_count: session,
          nat_limit: maxsession,
          nat_utilization_pct: utilization,
          nat_error_count: errorcount,
          nat_src_ip: fortiKv(item.event, "srcip"),
          nat_dest_ip: fortiKv(item.event, "dstip"),
          nat_xlate_ip: fortiKv(item.event, "transip"),
          nat_timestamp: fortiKv(item.event, "eventtime") ?? iso,
          nat_source_match: sourceMatch,
          nat_parse_ok: parseOk,
        };
      }
      if (natSource === "f5_snat") {
        const excluded = /(?:01070417|01220002|\bAUDIT\b)/.test(item.event);
        if (item.sourcetype === "f5:bigip:syslog") {
          const code = /(01010029)/.exec(item.event)?.[1];
          const pool = /SNAT\s+pool\s+([A-Za-z0-9._:/-]+)/i.exec(
            item.event,
          )?.[1];
          const sourceMatch = !excluded && code === "01010029" ? "1" : "0";
          return {
            ...base,
            nat_msg_id: code,
            nat_pool: pool,
            nat_device: item.host,
            nat_timestamp: iso,
            nat_source_match: sourceMatch,
            nat_parse_ok: sourceMatch,
          };
        }
        const body = JSON.parse(item.event) as Json;
        const pool = body.snat_pool ? String(body.snat_pool) : undefined;
        const cur =
          body.cur_conns !== undefined ? String(body.cur_conns) : undefined;
        const util =
          body.utilization_pct !== undefined
            ? String(body.utilization_pct)
            : undefined;
        const err =
          body.port_exhaustion_count !== undefined
            ? String(body.port_exhaustion_count)
            : undefined;
        const sourceMatch =
          !excluded && (pool || cur || util || err) ? "1" : "0";
        const parseOk =
          sourceMatch === "1" && pool && (cur || util || err) ? "1" : "0";
        return {
          ...base,
          nat_pool: pool,
          nat_device: String(body.device_name ?? item.host),
          nat_virtual_context: body.partition
            ? String(body.partition)
            : undefined,
          nat_active_count: cur,
          nat_limit:
            body.conn_limit !== undefined ? String(body.conn_limit) : undefined,
          nat_utilization_pct: util,
          nat_error_count: err,
          nat_timestamp: String(body.timestamp ?? iso),
          nat_source_match: sourceMatch,
          nat_parse_ok: parseOk,
        };
      }
      const body = JSON.parse(item.event) as Json;
      const ns = spath(body, "namespace");
      const metricName =
        spath(body, "metric_name") ?? spath(body, "MetricName");
      const pool = spath(body, "dimensions.NatGatewayId");
      const isActiveConn = metricName === "ActiveConnectionCount";
      const val = isActiveConn
        ? (spath(body, "Maximum") ??
          spath(body, "Average") ??
          spath(body, "Minimum") ??
          spath(body, "Sum") ??
          spath(body, "SampleCount"))
        : (spath(body, "Sum") ??
          spath(body, "Maximum") ??
          spath(body, "Average") ??
          spath(body, "Minimum") ??
          spath(body, "SampleCount"));
      const stat = isActiveConn
        ? spath(body, "Maximum") !== undefined
          ? "Maximum"
          : spath(body, "Average") !== undefined
            ? "Average"
            : spath(body, "Minimum") !== undefined
              ? "Minimum"
              : spath(body, "Sum") !== undefined
                ? "Sum"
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
                  : undefined;
      const unit = spath(body, "unit") ?? spath(body, "Unit");
      const sourceMatch =
        ns === "AWS/NATGateway" &&
        (metricName === "ErrorPortAllocation" ||
          metricName === "ActiveConnectionCount")
          ? "1"
          : "0";
      const parseOk = sourceMatch === "1" && pool && val && unit ? "1" : "0";
      return {
        ...base,
        nat_namespace: ns,
        nat_metric_name: metricName,
        nat_msg_id: metricName,
        nat_pool: pool,
        nat_device: pool,
        nat_metric_value: val,
        nat_metric_unit: unit,
        nat_statistic: stat,
        nat_period_seconds: spath(body, "Period") ?? spath(body, "period"),
        nat_active_count:
          metricName === "ActiveConnectionCount" ? val : undefined,
        nat_error_count: metricName === "ErrorPortAllocation" ? val : undefined,
        nat_timestamp: spath(body, "Timestamp") ?? spath(body, "timestamp"),
        nat_account_id: spath(body, "account_id") ?? spath(body, "account"),
        nat_region: spath(body, "region"),
        nat_source_match: sourceMatch,
        nat_parse_ok: parseOk,
      };
    })
    .filter((row) => row.nat_source_match === "1");
}

const BASE = Date.UTC(2026, 10, 26, 15, 0, 0) / 1000;

const selection: EvidenceSelection = {
  schemaVersion: 1,
  workflow: "endpoint",
  selectionId: "nat-sat-test",
  trafficContract: 1,
  window: { start: BASE, end: BASE + 300 },
  scope: "prod",
  addresses: ["10.40.1.15"],
  contexts: [],
  identityBasis: "scoped address",
  configurationFingerprint: "a".repeat(64),
};

const MAPPINGS: NatGatewayObserverMapping[] = [
  {
    observer_kind: "nat_gateway",
    observer: "asa-edge-01",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
  },
  {
    observer_kind: "nat_gateway",
    observer: "pan-fw-01",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
  },
  {
    observer_kind: "nat_gateway",
    observer: "fgt-fw-01",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
  },
  {
    observer_kind: "nat_gateway",
    observer: "bigip-01",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
  },
  {
    observer_kind: "nat_gateway",
    observer: "aws-ta-hf",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
    account_id: "123456789012",
    region: "us-east-1",
  },
  {
    observer_kind: "nat_gateway",
    observer: "sc4snmp-asa-01",
    scope: "prod",
    cluster: "",
    mapping_status: "verified",
    region: "dc1",
  },
];

function makeConfig(
  overrides: Partial<SupplementalSourceConfiguration> = {},
): SupplementalSourceConfiguration {
  return {
    source: "nat_saturation",
    state: "active",
    indexes: ["nat_saturation"],
    authorities: [
      "asa-edge-01",
      "pan-fw-01",
      "fgt-fw-01",
      "bigip-01",
      "aws-ta-hf",
      "sc4snmp-asa-01",
    ],
    schemaQualified: true,
    staleAfterSeconds: 1800,
    mappings: MAPPINGS,
    ...overrides,
  };
}

describe("nat_saturation SPL contracts, mstats builder, and fail-closed gates", () => {
  it("puts | head 10001 before projection, computes input_count before where, pushes predicates before head, drops _raw, forbids sensitive fields, and isolates vendors", () => {
    const config = makeConfig();
    const expectedBasePredicates: Record<
      Exclude<NatSaturationSource, "sc4snmp_session">,
      string[]
    > = {
      asa_nat: ['"202010"', '"305006"'],
      pan_session: ['"nat-pool-exhausted"', '"resources-unavailable"'],
      fortigate_session: ['"0100022800"', '"0100040704"'],
      f5_snat: ['"01010029"', '"snat_pool"'],
      aws_natgw: ['"AWS/NATGateway"', '"ErrorPortAllocation"'],
    };
    for (const source of NAT_SATURATION_SOURCES) {
      if (source === "sc4snmp_session") continue;
      const spl = buildNatSaturationSearch(source, config, selection);
      const headIdx = spl.indexOf("| head 10001");
      const scanIdx = spl.indexOf("| eventstats count AS source_scan_count");
      const matchIdx = spl.indexOf(
        "| eval adm_keep=if(nat_source_match=1,1,0)",
      );
      const inputIdx = spl.indexOf("| eventstats sum(adm_keep) AS input_count");
      const fieldsIdx = spl.indexOf("| fields nat_source_match");
      expect(headIdx).toBeGreaterThan(0);
      expect(scanIdx).toBeGreaterThan(headIdx);
      expect(matchIdx).toBeGreaterThan(scanIdx);
      expect(inputIdx).toBeGreaterThan(matchIdx);
      expect(fieldsIdx).toBeGreaterThan(inputIdx);
      expect(spl).toContain(
        "source_scan_capped=if(source_scan_count>10000,1,0)",
      );
      expect(spl).toContain('| where kind!="adm_scan_sentinel"');
      const beforeHead = spl.slice(0, headIdx);
      for (const token of expectedBasePredicates[source]) {
        expect(beforeHead).toContain(token);
      }
      expect(spl).toContain("| fields - _raw");
      expect(spl).not.toMatch(/\bjoin\b|\bappend\b|\bmultisearch\b/i);
      for (const sensitive of [
        "http_url",
        "cookie",
        "sql_statement",
        "password",
        "community",
      ]) {
        expect(spl).not.toContain(sensitive);
      }
    }

    const asaSpl = buildNatSaturationSearch("asa_nat", config, selection);
    expect(asaSpl).toContain(
      'sourcetype IN ("cisco:asa","cisco:ftd","cisco:ftd:syslog")',
    );
    expect(asaSpl).not.toContain("pan:system");

    const f5Spl = buildNatSaturationSearch("f5_snat", config, selection);
    expect(f5Spl).toContain("01010029");
    expect(f5Spl).toContain("01070417");
    expect(f5Spl).toContain("01220002");
  });

  it("builds a bounded lens-agnostic | mstats summary query without span or wildcards", () => {
    const config = makeConfig({ indexes: ["netmetrics"] });
    const mstatsSpl = buildNatMstatsSearch(config, selection);
    expect(mstatsSpl).toContain(
      'latest("sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue") AS cfw_connections',
    );
    expect(mstatsSpl).toContain(
      'avg("sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad") AS cpu_pct',
    );
    expect(mstatsSpl).toContain("WHERE index=netmetrics AND host IN (");
    expect(mstatsSpl).toContain("| sort 0 - cfw_connections | head 65");
    expect(mstatsSpl).not.toContain("span=");
    expect(mstatsSpl).not.toContain("*");
    for (const alias of [
      "sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue",
      "sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad",
      "sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed",
    ]) {
      expect(NAT_METRIC_NAME_RE.test(alias)).toBe(true);
    }
  });

  it("fails closed on schemaQualified=false, state!=active, or index=unconfigured_optional", () => {
    expect(() =>
      buildNatSaturationSearch(
        "asa_nat",
        makeConfig({ schemaQualified: false }),
        selection,
      ),
    ).toThrow(/active and schema-qualified/i);

    expect(() =>
      buildNatSaturationSearch(
        "sc4snmp_session",
        makeConfig({ state: "staged" }),
        selection,
      ),
    ).toThrow(/active and schema-qualified/i);

    expect(() =>
      buildNatSaturationSearch(
        "aws_natgw",
        makeConfig({ indexes: ["unconfigured_optional"] }),
        selection,
      ),
    ).toThrow(/index configuration/i);
  });

  it("extends search window for late-delivered telemetry", () => {
    expect(natSaturationSearchWindow(selection)).toEqual({
      start: BASE,
      end: BASE + 300 + 3600,
    });
  });
});

describe("nat_saturation normalization and honesty boundaries", () => {
  const config = makeConfig();
  const asaItems = envelopes("asa_nat.ndjson");
  const panItems = envelopes("pan_session.ndjson");
  const fgtItems = envelopes("fortigate_session.ndjson");
  const f5Items = envelopes("f5_snat.ndjson");
  const awsItems = envelopes("aws_natgw.ndjson");
  const negItems = envelopes("negative_unqualified.ndjson");

  it("normalizes ASA/FTD, PAN-OS, FortiGate, F5 SNAT, and AWS NATGW honestly", () => {
    const asa = normalizeNatSaturationEventEvidence(
      ASA_NAT_CONTRACT,
      projectFixtureRows("asa_nat", asaItems),
      selection,
      config,
    );
    expect(asa.rejected).toBe(0);
    expect(asa.records).toHaveLength(2);
    expect(asa.records[0]).toMatchObject({
      natSource: "asa_nat",
      signalKind: "nat_port_exhaustion",
      status: "attention",
      poolName: "pat_egress_public",
    });
    expect(asa.records[0].activeCount).toBeUndefined();
    expect(asa.records[0].limitCount).toBeUndefined();
    expect(asa.records[1]).toMatchObject({
      signalKind: "session_table_saturation",
      activeCount: 250000,
      limitCount: 250000,
      utilizationPct: 100,
      status: "attention",
    });

    const pan = normalizeNatSaturationEventEvidence(
      PAN_SESSION_CONTRACT,
      projectFixtureRows("pan_session", panItems),
      selection,
      config,
    );
    expect(pan.rejected).toBe(0);
    expect(pan.records).toHaveLength(3);
    expect(pan.records[1]).toMatchObject({
      signalKind: "session_table_saturation",
      utilizationPct: 92,
      metricUnit: "Percent",
      status: "attention",
    });
    expect(pan.records[2].matchedAddressFields).toEqual(["src_ip"]);

    const fgt = normalizeNatSaturationEventEvidence(
      FORTIGATE_SESSION_CONTRACT,
      projectFixtureRows("fortigate_session", fgtItems),
      selection,
      config,
    );
    expect(fgt.rejected).toBe(0);
    expect(fgt.records).toHaveLength(2);
    expect(fgt.records[0].signalKind).toBe("conserve_mode");
    expect(fgt.records[1].signalKind).toBe("nat_port_exhaustion");

    const f5 = normalizeNatSaturationEventEvidence(
      F5_SNAT_CONTRACT,
      projectFixtureRows("f5_snat", f5Items),
      selection,
      config,
    );
    expect(f5.rejected).toBe(0);
    expect(f5.records).toHaveLength(2);
    expect(f5.records[0].metricName).toBe("01010029");
    expect(f5.records[1].utilizationPct).toBe(87.5);

    const aws = normalizeNatSaturationEventEvidence(
      AWS_NATGW_CONTRACT,
      projectFixtureRows("aws_natgw", awsItems),
      selection,
      config,
    );
    expect(aws.rejected).toBe(0);
    expect(aws.records).toHaveLength(2);
    expect(aws.records[0]).toMatchObject({
      signalKind: "nat_port_exhaustion",
      status: "attention",
      metricName: "ErrorPortAllocation",
    });
    expect(aws.records[1]).toMatchObject({
      signalKind: "session_table_saturation",
      activeCount: 44000,
      statistic: "Maximum",
      status: "unknown",
    });
    expect(aws.records[1].utilizationPct).toBeUndefined();
    expect(aws.records[1].limitCount).toBeUndefined();
    expect(aws.records[0].limitations).toContain(
      "overlaps_cloud_transit_aws_natgw_avoid_double_count",
    );
  });

  it("normalizes SC4SNMP | mstats rows without fabricating connection limits", () => {
    const mstatsConfig = makeConfig({ indexes: ["netmetrics"] });
    const { records, rejected } = normalizeSc4snmpSessionEvidence(
      [
        {
          host: "sc4snmp-asa-01",
          cfw_connections: "185400",
          cfw_connections_peak: "210000",
          cpu_pct: "93",
          storage_used: "16777216",
        },
        {
          host: "unmapped-host",
          cfw_connections: "100",
        },
      ],
      selection,
      mstatsConfig,
    );
    expect(rejected).toBe(1);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      natSource: "sc4snmp_session",
      signalKind: "snmp_session_gauge",
      status: "attention",
      activeCount: 185400,
      peakCount: 210000,
      cpuPct: 93,
      storageUsed: 16777216,
      metricUnit: "Connections",
    });
    expect(records[0].utilizationPct).toBeUndefined();
    expect(records[0].limitations).toContain(
      "no_session_table_limit_mib_no_fabricated_pct",
    );
  });

  it("excludes auth/AUDIT leaks in SPL and rejects malformed negative fixture rows", () => {
    const negAsa = projectFixtureRows("asa_nat", negItems);
    expect(negAsa).toHaveLength(1); // 713228 Username=alice excluded at projection
    expect(
      normalizeNatSaturationEventEvidence(
        ASA_NAT_CONTRACT,
        negAsa,
        selection,
        config,
      ).rejected,
    ).toBe(1);

    expect(projectFixtureRows("pan_session", negItems)).toHaveLength(0);
    expect(projectFixtureRows("fortigate_session", negItems)).toHaveLength(0);
    expect(projectFixtureRows("f5_snat", negItems)).toHaveLength(0);

    const negAws = projectFixtureRows("aws_natgw", negItems);
    expect(
      normalizeNatSaturationEventEvidence(
        AWS_NATGW_CONTRACT,
        negAws,
        selection,
        config,
      ).rejected,
    ).toBe(negAws.length);
  });
});

describe("nat_saturation loader, isolated investigation, and panel", () => {
  it("runs isolated per-vendor searches and renders status chips & units without summing across sensors", async () => {
    const config = makeConfig();
    const allEvents = [
      ...envelopes("asa_nat.ndjson"),
      ...envelopes("pan_session.ndjson"),
      ...envelopes("fortigate_session.ndjson"),
      ...envelopes("f5_snat.ndjson"),
      ...envelopes("aws_natgw.ndjson"),
    ];
    const client: SearchClient = {
      search: vi.fn().mockImplementation(async (req: { search: string }) => {
        if (req.search.startsWith("| mstats")) {
          return {
            rows: [
              {
                host: "sc4snmp-asa-01",
                cfw_connections: "185400",
                cfw_connections_peak: "210000",
                cpu_pct: "74",
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        let matched: Row[] = [];
        if (req.search.includes("cisco:asa"))
          matched = projectFixtureRows("asa_nat", allEvents);
        else if (req.search.includes("pan:system"))
          matched = projectFixtureRows("pan_session", allEvents);
        else if (req.search.includes("fortigate_event"))
          matched = projectFixtureRows("fortigate_session", allEvents);
        else if (req.search.includes("f5:bigip:syslog"))
          matched = projectFixtureRows("f5_snat", allEvents);
        else if (req.search.includes("AWS/NATGateway")) matched = []; // exercise None observed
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

    const investigation = await investigateNatSaturation(
      client,
      selection,
      new AbortController().signal,
      { configurationClient },
    );
    expect(investigation.sources).toHaveLength(6);
    const bySource = Object.fromEntries(
      investigation.sources.map((s) => [s.natSource, s]),
    );
    expect(bySource.asa_nat.status).toBe("attention");
    expect(bySource.pan_session.status).toBe("attention");
    expect(bySource.fortigate_session.status).toBe("attention");
    expect(bySource.f5_snat.status).toBe("attention");
    expect(bySource.aws_natgw.status).toBe("none_observed");
    expect(bySource.sc4snmp_session.status).toBe("not_covered");
    expect(bySource.sc4snmp_session.result.error).toMatch(/metricsIndex/i);

    const html = renderToStaticMarkup(
      <NatSaturationResultView investigation={investigation} />,
    );
    expect(html).toContain('data-nat-source="asa_nat"');
    expect(html).toContain('data-nat-source="sc4snmp_session"');
    expect(html).toContain('data-status-chip="attention"');
    expect(html).toContain('data-status-chip="none_observed"');
    expect(html).toContain("Connections");
    expect(html).toContain("Percent");
    expect(html).toContain("no cross-device sums");

    // When metricsIndex IS provided, SC4SNMP | mstats queries netmetrics and returns unknown (no limit MIB)
    const withMetrics = await investigateNatSaturation(
      client,
      selection,
      new AbortController().signal,
      {
        sources: ["sc4snmp_session"],
        configurationClient,
        metricsIndex: "netmetrics",
      },
    );
    expect(withMetrics.sources[0].status).toBe("unknown");
    expect(withMetrics.sources[0].result.records[0].status).toBe("unknown");
    expect(withMetrics.sources[0].result.records[0].index).toBe("netmetrics");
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
      <NatSaturationEvidencePanel
        selection={selection}
        client={client}
        configurationClient={configurationClient}
      />,
    );
    expect(search).not.toHaveBeenCalled();
    expect(panelHtml).toContain("Not live-validated");

    const snmp = await loadNatSaturationEvidence(
      client,
      "sc4snmp_session",
      selection,
      new AbortController().signal,
      configurationClient,
    );
    expect(search).not.toHaveBeenCalled();
    expect(summarizeNatSaturationResult("sc4snmp_session", snmp).status).toBe(
      "not_covered",
    );
  });

  it("downgrades lower-bound results from ok/none_observed to unknown while preserving attention", () => {
    const config = makeConfig();
    const okPan = normalizeNatSaturationEventEvidence(
      PAN_SESSION_CONTRACT,
      [projectFixtureRows("pan_session", envelopes("pan_session.ndjson"))[1]],
      selection,
      config,
    ).records[0];
    okPan.status = "ok";

    const baseResult = {
      schemaVersion: 1 as const,
      source: "nat_saturation" as const,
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
      records: [okPan],
      coverage: [],
    };

    expect(
      summarizeNatSaturationResult("pan_session", baseResult),
    ).toMatchObject({
      status: "ok",
      lowerBound: false,
    });

    // Lower-bound with ok records must downgrade to unknown (never ok)
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeNatSaturationResult("pan_session", {
        ...baseResult,
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.lowerBound).toBe(true);
    }

    // Lower-bound with 0 records must downgrade to unknown (never none_observed)
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeNatSaturationResult("pan_session", {
        ...baseResult,
        inputCount: 0,
        records: [],
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.lowerBound).toBe(true);
    }

    // Visible attention stays attention even when lowerBound is true
    const attentionSummary = summarizeNatSaturationResult("pan_session", {
      ...baseResult,
      outputCapped: true,
      records: [{ ...okPan, status: "attention" }],
    });
    expect(attentionSummary.status).toBe("attention");
    expect(attentionSummary.lowerBound).toBe(true);

    const html = renderToStaticMarkup(
      <NatSaturationResultView
        investigation={{
          schemaVersion: 1,
          capturedAt: BASE,
          sources: [
            summarizeNatSaturationResult("pan_session", {
              ...baseResult,
              inputCount: 0,
              records: [],
              outputCapped: true,
            }),
          ],
          coverage: [],
        }}
      />,
    );
    expect(html).toContain('data-status-chip="unknown"');
    expect(html).toContain("(lower bound; partial result)");
    expect(html).toContain("Partial or incomplete result");
  });

  it("uses epoch fallback (no TZ-mislabeled strftime Z), anchors ASA regex, drops AWS invented limits, and requires SC4SNMP metricsIndex + limit", async () => {
    const config = makeConfig();
    // F2: no contract emits strftime(...Z); uses tostring(_time)
    for (const source of [
      "asa_nat",
      "pan_session",
      "fortigate_session",
      "f5_snat",
    ] as const) {
      const spl = buildNatSaturationSearch(source, config, selection);
      expect(spl).not.toContain('strftime(_time,"%Y-%m-%dT%H:%M:%SZ")');
      expect(spl).toContain("tostring(_time)");
    }

    // F2: epoch fallback (both integer and fractional tostring(_time)) normalizes cleanly
    const asaRows = projectFixtureRows("asa_nat", envelopes("asa_nat.ndjson"));
    const epochNormalized = normalizeNatSaturationEventEvidence(
      ASA_NAT_CONTRACT,
      [{ ...asaRows[0], nat_timestamp: `${BASE + 120}.250` }],
      selection,
      config,
    );
    expect(epochNormalized.rejected).toBe(0);
    expect(epochNormalized.records[0].eventTime).toBeCloseTo(BASE + 120.25);

    // F6: ASA 202010 with IP/port (10.40.1.15/51422) and no pool/limit phrase never extracts 15/51422;
    // ASA 305005 ("No translation group found") is excluded as a NAT config miss, not exhaustion.
    const asaSpl305005 = buildNatSaturationSearch("asa_nat", config, selection);
    expect(asaSpl305005).not.toContain('"305005"');
    expect(
      projectFixtureRows("asa_nat", [
        {
          time: BASE + 120,
          host: "asa-edge-01",
          index: "nat_saturation",
          sourcetype: "cisco:asa",
          event:
            "%ASA-3-305005: No translation group found for tcp src inside:10.40.1.15/51422 dst outside:198.51.100.20/443",
        },
      ]),
    ).toHaveLength(0);

    const bogusAsaRows = projectFixtureRows("asa_nat", [
      {
        time: BASE + 120,
        host: "asa-edge-01",
        index: "nat_saturation",
        sourcetype: "cisco:asa",
        event:
          "%ASA-3-202010: NAT failed for tcp src inside:10.40.1.15/51422 dst outside:198.51.100.20/443",
      },
    ]);
    expect(bogusAsaRows[0].nat_active_count).toBeUndefined();
    expect(bogusAsaRows[0].nat_limit).toBeUndefined();
    expect(bogusAsaRows[0].nat_parse_ok).toBe("0");
    expect(
      normalizeNatSaturationEventEvidence(
        ASA_NAT_CONTRACT,
        bogusAsaRows,
        selection,
        config,
      ).rejected,
    ).toBe(1);

    // Passing a forged 305005 row directly to normalizeNatSaturationEventEvidence is also rejected
    const [validAsaRow] = projectFixtureRows(
      "asa_nat",
      envelopes("asa_nat.ndjson"),
    );
    expect(
      normalizeNatSaturationEventEvidence(
        ASA_NAT_CONTRACT,
        [{ ...validAsaRow, nat_msg_id: "305005" }],
        selection,
        config,
      ).rejected,
    ).toBe(1);

    // AWS NATGW statistic validation: Minimum=0 or SampleCount=5 on ErrorPortAllocation -> unknown (never ok/attention)
    const awsValidRows = projectFixtureRows(
      "aws_natgw",
      envelopes("aws_natgw.ndjson"),
    );
    const awsBadStats = normalizeNatSaturationEventEvidence(
      AWS_NATGW_CONTRACT,
      [
        {
          ...awsValidRows[0],
          nat_metric_value: "0",
          nat_error_count: "0",
          nat_statistic: "Minimum",
        },
        {
          ...awsValidRows[0],
          nat_metric_value: "5",
          nat_error_count: "5",
          nat_statistic: "SampleCount",
        },
        {
          ...awsValidRows[1],
          nat_metric_value: "1",
          nat_active_count: "1",
          nat_limit: "55000",
          nat_statistic: "SampleCount",
        },
      ],
      selection,
      config,
    );
    expect(awsBadStats.rejected).toBe(0);
    expect(awsBadStats.records.map((r) => r.status)).toEqual([
      "unknown",
      "unknown",
      "unknown",
    ]);
    expect(awsBadStats.records[0].errorCount).toBeUndefined();
    expect(awsBadStats.records[1].errorCount).toBeUndefined();
    expect(awsBadStats.records[2].activeCount).toBeUndefined();

    // F4 & F11: AWS NATGW SPL prefers Maximum for ActiveConnectionCount, Sum for ErrorPortAllocation, and never projects connection_limit/port_limit
    const awsSpl = buildNatSaturationSearch("aws_natgw", config, selection);
    expect(awsSpl).toContain(
      'if(nat_metric_name="ActiveConnectionCount",coalesce(spath(_raw,"Maximum")',
    );
    expect(awsSpl).not.toContain("connection_limit");
    expect(awsSpl).not.toContain("port_limit");
    expect(awsSpl).toContain("nat_limit=null()");

    // F7: SC4SNMP returns unknown without CPU >= 90%, preserves stat dimensions, and filters/splits by statType when configured
    const mstatsConfig = makeConfig({ indexes: ["netmetrics"] });
    const snmpNormal = normalizeSc4snmpSessionEvidence(
      [
        {
          host: "sc4snmp-asa-01",
          cfw_connections: "185400",
          cfwConnectionStatService: "6",
          cfwConnectionStatType: "6",
          cpu_pct: "55",
        },
        {
          host: "sc4snmp-asa-01",
          cfw_connections: "210000",
          cfwConnectionStatType: "7",
          cpu_pct: "55",
        },
      ],
      selection,
      mstatsConfig,
      { statType: "6" },
    );
    expect(snmpNormal.rejected).toBe(1);
    expect(snmpNormal.records).toHaveLength(1);
    expect(snmpNormal.records[0].status).toBe("unknown");
    expect(snmpNormal.records[0].observerContext).toContainEqual({
      label: "Stat Type",
      value: "6",
    });

    const mstatsSplSplit = buildNatSaturationSearch(
      "sc4snmp_session",
      mstatsConfig,
      selection,
      {
        metricsIndex: "netmetrics",
        statType: "6",
        splitByStatDimensions: true,
      },
    );
    expect(mstatsSplSplit).toContain('cfwConnectionStatType="6"');
    expect(mstatsSplSplit).toContain(
      "BY host cfwConnectionStatService cfwConnectionStatType",
    );

    // F8: unconfigured / placeholder metricsIndex skips mstats without querying event index
    const searchSpy = vi.fn();
    const resPlaceholder = await loadNatSaturationEvidence(
      { search: searchSpy },
      "sc4snmp_session",
      selection,
      new AbortController().signal,
      {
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
      },
      { metricsIndex: "unconfigured_optional" },
    );
    expect(searchSpy).not.toHaveBeenCalled();
    expect(resPlaceholder.state).toBe("not_selected");
    expect(
      summarizeNatSaturationResult("sc4snmp_session", resPlaceholder).status,
    ).toBe("not_covered");

    // When source.metricsIndex is wired from adm_index_netmetrics, SC4SNMP uses it even without explicit option
    const wiredSearch = vi.fn().mockResolvedValue({
      rows: [
        {
          host: "sc4snmp-asa-01",
          cfw_connections: "145000",
          cfw_connections_peak: "180000",
          cpu_pct: "55",
        },
      ],
      warnings: [],
      errors: [],
    });
    const wiredConfig = {
      ...structuredClone(config),
      metricsIndex: "netmetrics",
    };
    const resWired = await loadNatSaturationEvidence(
      { search: wiredSearch },
      "sc4snmp_session",
      selection,
      new AbortController().signal,
      {
        read: async () => ({
          fingerprint: "a".repeat(64),
          trafficContract: 1,
          summaryIndexes: ["adm_summary"],
          mappings: MAPPINGS,
          identities: [],
          identityAvailable: true,
          dns: [],
          supplemental: [wiredConfig],
          maxAgeSeconds: 3600,
        }),
      },
    );
    expect(wiredSearch).toHaveBeenCalledTimes(1);
    expect(wiredSearch.mock.calls[0][0].search).toContain(
      "WHERE index=netmetrics AND host IN (",
    );
    expect(resWired.state).toBe("complete");
    expect(resWired.records[0]?.index).toBe("netmetrics");
  });
});
