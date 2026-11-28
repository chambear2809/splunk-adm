import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { EvidenceSelection } from "../../data/evidence";
import type {
  EvidenceConfigClient,
  SupplementalSourceConfiguration,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
import type { SupplementalResult } from "../../data/supplementalEvidence";
import type { Row } from "../../rows";
import {
  CHECKPOINT_TRAFFIC_CONTRACT,
  FORTIGATE_V16_SOURCETYPES,
  JUNIPER_TRAFFIC_CONTRACT,
  MULTI_VENDOR_CONTRACTS,
  MULTI_VENDOR_LATE_LOG_SECONDS,
  MULTI_VENDOR_SOURCES,
  MultiVendorFlowEvidencePanel,
  MultiVendorFlowResultView,
  NSX_DFW_TRAFFIC_CONTRACT,
  buildFortigateV16CompatSearch,
  buildMultiVendorSearch,
  buildPanV4CompatSearch,
  investigateMultiVendorFlows,
  loadMultiVendorFlowEvidence,
  multiVendorDecisionSummary,
  multiVendorSearchWindow,
  normalizeFortigateV16TrafficEvidence,
  normalizeFortigateV16TrafficRow,
  normalizeMultiVendorEvidence,
  normalizePanV4TrafficEvidence,
  normalizePanV4TrafficRow,
  projectFortigateV16ToFirewallColumns,
  projectPanV4ToFirewallColumns,
  summarizeMultiVendorResult,
  type MultiVendorContract,
  type MultiVendorFirewallSource,
  type MultiVendorTrafficObservation,
} from "./index";

interface Envelope {
  time: number;
  host: string;
  index: string;
  source: string;
  sourcetype: string;
  event: Record<string, string>;
}

function envelopes(name: string): Envelope[] {
  return readFileSync(
    new URL(`../../../../fixtures/multi-vendor-flows/${name}`, import.meta.url),
    "utf8",
  )
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Envelope);
}

/** Emulates the SPL CIM coalesce projection onto `fw_*` columns; excludes `_raw` & sensitive keys. */
function projectCimEnvelope(
  contract: MultiVendorContract,
  envelope: Envelope,
  overrides: Row = {},
): Row {
  const ev = envelope.event;
  const row: Row = {};
  const setIf = (col: string, val: string | undefined) => {
    if (val !== undefined && val !== "") row[col] = val;
  };
  setIf("fw_duration", ev.duration);
  setIf("fw_device_name", ev.dvc);
  setIf("fw_session_id", ev.session_id);
  setIf("fw_rule", ev.rule);
  setIf("fw_application", ev.app);
  setIf("fw_src_ip", ev.src_ip ?? ev.src);
  setIf("fw_src_port", ev.src_port);
  setIf("fw_dest_ip", ev.dest_ip ?? ev.dest);
  setIf("fw_dest_port", ev.dest_port);
  setIf("fw_nat_src_ip", ev.src_translated_ip);
  setIf("fw_nat_src_port", ev.src_translated_port);
  setIf("fw_nat_dest_ip", ev.dest_translated_ip);
  setIf("fw_nat_dest_port", ev.dest_translated_port);
  setIf("fw_protocol", ev.transport ?? ev.protocol);
  setIf("fw_action", ev.vendor_action ?? ev.action);
  setIf("fw_ingress_interface", ev.src_interface);
  setIf("fw_egress_interface", ev.dest_interface);
  setIf("fw_src_zone", ev.src_zone);
  setIf("fw_dest_zone", ev.dest_zone);
  setIf("fw_bytes", ev.bytes);
  setIf("fw_bytes_sent", ev.bytes_out);
  setIf("fw_bytes_received", ev.bytes_in);
  setIf("fw_packets", ev.packets);
  setIf("fw_packets_sent", ev.packets_out);
  setIf("fw_packets_received", ev.packets_in);

  const parseOk = contract.required.every((col) => row[col] !== undefined);
  return {
    ...row,
    fw_parse_ok: parseOk ? "1" : "0",
    host: envelope.host,
    index: envelope.index,
    sourcetype: envelope.sourcetype,
    event_fingerprint: ((envelope.time % 65536) + 1)
      .toString(16)
      .padStart(64, "0"),
    event_time_epoch: String(envelope.time),
    _time: String(envelope.time),
    _indextime: String(envelope.time + 2),
    kind: "supplemental_record",
    ...overrides,
  };
}

function envelopeMeta(envelope: Envelope): Row {
  return {
    host: envelope.host,
    index: envelope.index,
    sourcetype: envelope.sourcetype,
    event_fingerprint: ((envelope.time % 65536) + 7)
      .toString(16)
      .padStart(64, "0"),
    event_time_epoch: String(envelope.time),
    _time: String(envelope.time),
    _indextime: String(envelope.time + 2),
    kind: "supplemental_record",
  };
}

const BASE = Date.UTC(2026, 10, 26, 15, 0, 0) / 1000;

function makeSelection(addresses: string[]): EvidenceSelection {
  return {
    schemaVersion: 1,
    workflow: "endpoint",
    selectionId: "multi-vendor-test",
    trafficContract: 1,
    window: { start: BASE, end: BASE + 300 },
    scope: "prod",
    addresses,
    contexts: [],
    identityBasis: "scoped address",
    configurationFingerprint: "a".repeat(64),
  };
}

function makeConfig(
  source: SupplementalSourceConfiguration["source"],
  observerKind: string,
  host: string,
  index: string,
  overrides: Partial<SupplementalSourceConfiguration> = {},
): SupplementalSourceConfiguration {
  return {
    source,
    state: "active",
    indexes: [index],
    authorities: [host],
    schemaQualified: true,
    staleAfterSeconds: 1800,
    mappings: [
      {
        observer_kind: observerKind,
        observer: host,
        scope: "prod",
        cluster: "",
        mapping_status: "verified",
      },
    ],
    ...overrides,
  };
}

const JUNIPER_CONFIG = makeConfig(
  "juniper_traffic",
  "juniper_firewall",
  "srx-fw-01",
  "juniper",
);
const CHECKPOINT_CONFIG = makeConfig(
  "checkpoint_traffic",
  "checkpoint_firewall",
  "cp-gw-01",
  "checkpoint",
);
const NSX_CONFIG = makeConfig(
  "nsx_dfw_traffic",
  "nsx_dfw",
  "nsx-esxi-01",
  "nsx",
);
const PAN_CONFIG = makeConfig("pan_traffic", "pan_firewall", "pa-fw-01", "pan");
const FORTI_CONFIG = makeConfig(
  "fortigate_traffic",
  "fortigate_firewall",
  "fgt-edge-01",
  "fortigate",
);

const JUNIPER_SELECTION = makeSelection(["10.50.1.15"]);
const CHECKPOINT_SELECTION = makeSelection(["10.60.1.25"]);
const NSX_SELECTION = makeSelection(["10.70.1.15"]);
const PAN_SELECTION = makeSelection(["10.20.1.15"]);
const FORTI_SELECTION = makeSelection(["10.30.1.25"]);

describe("multi-vendor firewall search contract and fail-closed gates", () => {
  it("isolates vendor sourcetypes, excludes _raw and sensitive fields, and keeps fw_parse_ok=0", () => {
    const jSpl = buildMultiVendorSearch(
      JUNIPER_TRAFFIC_CONTRACT,
      JUNIPER_CONFIG,
      JUNIPER_SELECTION,
    );
    expect(jSpl).toContain(
      'search index=juniper sourcetype IN ("juniper:junos:firewall","juniper:junos:firewall:structured","netscreen:firewall") host IN ("srx-fw-01")',
    );
    expect(jSpl).not.toContain("cp_log");
    expect(jSpl).not.toContain("vmware:nsx:dfw");

    const cSpl = buildMultiVendorSearch(
      CHECKPOINT_TRAFFIC_CONTRACT,
      CHECKPOINT_CONFIG,
      CHECKPOINT_SELECTION,
    );
    expect(cSpl).toContain(
      'search index=checkpoint sourcetype IN ("cp_log") host IN ("cp-gw-01")',
    );
    expect(cSpl).not.toContain("checkpoint:firewall");
    expect(cSpl).not.toContain("juniper:");

    const nSpl = buildMultiVendorSearch(
      NSX_DFW_TRAFFIC_CONTRACT,
      NSX_CONFIG,
      NSX_SELECTION,
    );
    expect(nSpl).toContain(
      'search index=nsx sourcetype IN ("vmware:nsx:dfw") host IN ("nsx-esxi-01")',
    );
    expect(nSpl).not.toContain("cp_log");

    for (const spl of [jSpl, cSpl, nSpl]) {
      expect(spl).toContain("where fw_parse_ok=0 OR (");
      expect(spl).toContain("| head 10001");
      expect(spl).toContain("| head 64");
      expect(spl).toContain("| fields - _raw");
      expect(spl).toContain('kind="supplemental_completion"');
      expect(spl).not.toMatch(/\bjoin\b|\bappend\b|\bmultisearch\b/i);
      const fieldsLine = spl
        .split("\n")
        .find((line) => line.startsWith("| fields fw_"))!;
      expect(fieldsLine).not.toMatch(
        /\b_raw\b|src_user|dest_user|http_url|cookie|sql_statement|snmp_community/,
      );
    }
  });

  it("fails closed on inactive, unqualified, unconfigured_optional, or unverified observer mappings", () => {
    for (const bad of [
      { state: "staged" as const },
      { state: "not_selected" as const },
      { schemaQualified: false },
      { error: "unavailable" },
      { indexes: ["unconfigured_optional"] },
      {
        mappings: [
          { ...JUNIPER_CONFIG.mappings[0], mapping_status: "proposed" },
        ],
      },
      { mappings: [{ ...JUNIPER_CONFIG.mappings[0], scope: "lab" }] },
      {
        mappings: [
          { ...JUNIPER_CONFIG.mappings[0], observer_kind: "pan_firewall" },
        ],
      },
      { authorities: ["SRX-FW-01"] },
    ]) {
      expect(() =>
        buildMultiVendorSearch(
          JUNIPER_TRAFFIC_CONTRACT,
          { ...JUNIPER_CONFIG, ...bad },
          JUNIPER_SELECTION,
        ),
      ).toThrow();
    }
  });

  it("extends search dispatch by late-log tolerance", () => {
    expect(multiVendorSearchWindow(JUNIPER_SELECTION)).toEqual({
      start: BASE,
      end: BASE + 300 + MULTI_VENDOR_LATE_LOG_SECONDS,
    });
  });
});

describe("Juniper 2847, Check Point 5402, and NSX DFW 6805 normalization", () => {
  it("normalizes Juniper SRX and NetScreen allow/deny + same-event SNAT/DNAT honestly", () => {
    const rows = envelopes("juniper_traffic.ndjson").map((env) =>
      projectCimEnvelope(JUNIPER_TRAFFIC_CONTRACT, env),
    );
    const result = normalizeMultiVendorEvidence(
      JUNIPER_TRAFFIC_CONTRACT,
      rows,
      JUNIPER_SELECTION,
      JUNIPER_CONFIG,
    );
    expect(result.rejected).toBe(0);
    expect(result.records).toHaveLength(3);
    expect(result.records.map((r) => r.policyDecision)).toEqual([
      "allow",
      "deny",
      "allow",
    ]);
    expect(result.records.map((r) => r.sourcetype)).toEqual([
      "juniper:junos:firewall",
      "juniper:junos:firewall:structured",
      "netscreen:firewall",
    ]);
    const [snat, deny, dnat] = result.records;
    expect(snat.translated).toEqual({
      source: { ip: "203.0.113.15", port: 41002 },
    });
    expect(deny.translated).toBeUndefined();
    expect(dnat.matchedAddressFields).toEqual(["translated_destination"]);
    expect(dnat.translated).toEqual({
      destination: { ip: "10.50.1.15", port: 8443 },
    });
    expect(dnat.limitations).toContain(
      "selected_address_matched_translated_field",
    );
    expect(result.records.every((r) => r.attribution === "context_only")).toBe(
      true,
    );
  });

  it("normalizes Check Point cp_log accept/drop/allowed and same-event NAT", () => {
    const rows = envelopes("checkpoint_traffic.ndjson").map((env) =>
      projectCimEnvelope(CHECKPOINT_TRAFFIC_CONTRACT, env),
    );
    const result = normalizeMultiVendorEvidence(
      CHECKPOINT_TRAFFIC_CONTRACT,
      rows,
      CHECKPOINT_SELECTION,
      CHECKPOINT_CONFIG,
    );
    expect(result.rejected).toBe(0);
    expect(result.records.map((r) => r.policyDecision)).toEqual([
      "allow",
      "deny",
      "allow",
    ]);
    expect(result.records[0].translated).toEqual({
      source: { ip: "203.0.113.25", port: 42010 },
    });
    expect(result.records[2].matchedAddressFields).toEqual([
      "translated_destination",
    ]);
  });

  it("normalizes NSX DFW PASS/DROP as context-only single-enforcer verdicts", () => {
    const rows = envelopes("nsx_dfw_traffic.ndjson").map((env) =>
      projectCimEnvelope(NSX_DFW_TRAFFIC_CONTRACT, env),
    );
    const result = normalizeMultiVendorEvidence(
      NSX_DFW_TRAFFIC_CONTRACT,
      rows,
      NSX_SELECTION,
      NSX_CONFIG,
    );
    expect(result.rejected).toBe(0);
    expect(
      result.records.map((r) => [r.vendorAction, r.policyDecision]),
    ).toEqual([
      ["PASS", "allow"],
      ["DROP", "deny"],
    ]);
    expect(result.records[0].translated).toBeUndefined();
    expect(result.records[0].attribution).toBe("context_only");
  });

  it("rejects negative fixture rows and strips forbidden fields from projected output", () => {
    const neg = envelopes("negative_unqualified.ndjson");
    const jNeg = projectCimEnvelope(JUNIPER_TRAFFIC_CONTRACT, neg[0]);
    expect(
      normalizeMultiVendorEvidence(
        JUNIPER_TRAFFIC_CONTRACT,
        [jNeg],
        JUNIPER_SELECTION,
        JUNIPER_CONFIG,
      ).rejected,
    ).toBe(1);

    const cpBadAction = projectCimEnvelope(CHECKPOINT_TRAFFIC_CONTRACT, neg[1]);
    const cpBadSourcetype = projectCimEnvelope(
      CHECKPOINT_TRAFFIC_CONTRACT,
      neg[2],
    );
    expect(
      normalizeMultiVendorEvidence(
        CHECKPOINT_TRAFFIC_CONTRACT,
        [cpBadAction, cpBadSourcetype],
        CHECKPOINT_SELECTION,
        CHECKPOINT_CONFIG,
      ).rejected,
    ).toBe(2);

    // Even if raw event had src_user/http_url, projection drops them and record retains none
    const nsxWithSensitive = projectCimEnvelope(
      NSX_DFW_TRAFFIC_CONTRACT,
      neg[3],
    );
    expect(nsxWithSensitive).not.toHaveProperty("src_user");
    expect(nsxWithSensitive).not.toHaveProperty("http_url");
    const nsxOut = normalizeMultiVendorEvidence(
      NSX_DFW_TRAFFIC_CONTRACT,
      [nsxWithSensitive],
      NSX_SELECTION,
      NSX_CONFIG,
    );
    expect(nsxOut.records).toHaveLength(1);
    expect(JSON.stringify(nsxOut.records[0])).not.toContain("forbidden_user");
    expect(JSON.stringify(nsxOut.records[0])).not.toContain(
      "forbidden.example",
    );

    // Multivalue, oversized, wrong host, out-of-window are all rejected
    const [valid] = envelopes("juniper_traffic.ndjson").map((e) =>
      projectCimEnvelope(JUNIPER_TRAFFIC_CONTRACT, e),
    );
    expect(
      normalizeMultiVendorEvidence(
        JUNIPER_TRAFFIC_CONTRACT,
        [
          { ...valid, fw_src_ip: ["10.50.1.15", "10.50.1.16"] },
          { ...valid, oversized: "1" },
          { ...valid, host: "srx-fw-99" },
          { ...valid, event_time_epoch: String(BASE - 100) },
        ],
        JUNIPER_SELECTION,
        JUNIPER_CONFIG,
      ).rejected,
    ).toBe(4);
  });
});

describe("PAN-OS 7523 v4.0 and FortiGate 2846 v1.6.10 compatibility helpers", () => {
  it("projects and normalizes PAN-OS 7523 v4.0 CIM traffic rows onto fw_* columns", () => {
    const spl = buildPanV4CompatSearch(PAN_CONFIG, PAN_SELECTION);
    expect(spl).toContain('sourcetype IN ("pan:traffic")');
    expect(spl).toContain("fw_src_ip=coalesce(src_ip,src)");
    expect(spl).toContain("fw_action=coalesce(vendor_action,action)");
    expect(spl).toContain("| fields - _raw");
    expect(spl).not.toContain("src_user");

    const items = envelopes("pan_v4_compat.ndjson");
    const rows = items.map((env) => ({ ...env.event, ...envelopeMeta(env) }));

    const projected = projectPanV4ToFirewallColumns(rows[0]);
    expect(projected.fw_src_ip).toBe("10.20.1.15");
    expect(projected.fw_dest_ip).toBe("198.51.100.20");
    expect(projected.fw_action).toBe("allowed");
    expect(projected.fw_device_name).toBe("pa-fw-01");

    const single = normalizePanV4TrafficRow(rows[0], PAN_SELECTION, PAN_CONFIG);
    expect(single.compatProfile).toBe("pan_traffic_v4");
    expect(single.policyDecision).toBe("allow");
    expect(single.translated).toEqual({
      source: { ip: "203.0.113.5", port: 40123 },
      destination: { ip: "198.51.100.20", port: 443 },
      natFlag: true,
    });
    expect(single.limitations).toContain("pan_ta_7523_v4_compat_unqualified");

    const batch = normalizePanV4TrafficEvidence(
      rows,
      PAN_SELECTION,
      PAN_CONFIG,
    );
    expect(batch.rejected).toBe(0);
    expect(batch.records.map((r) => r.policyDecision)).toEqual([
      "allow",
      "deny",
    ]);
    expect(batch.records[1].translated).toEqual({ natFlag: false });

    // Rejects THREAT type, unknown action, and schemaQualified=false
    expect(() =>
      normalizePanV4TrafficRow(
        { ...rows[0], type: "THREAT" },
        PAN_SELECTION,
        PAN_CONFIG,
      ),
    ).toThrow();
    expect(() =>
      normalizePanV4TrafficRow(
        { ...rows[0], action: "alert" },
        PAN_SELECTION,
        PAN_CONFIG,
      ),
    ).toThrow();
    expect(() =>
      normalizePanV4TrafficRow(rows[0], PAN_SELECTION, {
        ...PAN_CONFIG,
        schemaQualified: false,
      }),
    ).toThrow();
  });

  it("projects and normalizes FortiGate 2846 v1.6.10 (fortigate_traffic) and 1.5 (fgt_traffic)", () => {
    expect(FORTIGATE_V16_SOURCETYPES).toEqual([
      "fortigate_traffic",
      "fgt_traffic",
    ]);
    const spl = buildFortigateV16CompatSearch(FORTI_CONFIG, FORTI_SELECTION);
    expect(spl).toContain('sourcetype IN ("fortigate_traffic","fgt_traffic")');
    expect(spl).toContain("fw_nat_src_port=coalesce(src_translated_port");
    expect(spl).toContain("fw_protocol=coalesce(protocol,proto");
    expect(spl).toContain("| fields - _raw");

    const items = envelopes("fortigate_v16_compat.ndjson");
    const rows = items.map((env) => ({ ...env.event, ...envelopeMeta(env) }));

    // Disambiguates FortiOS raw `transport` (SNAT port) vs CIM `transport` (protocol)
    const projV16 = projectFortigateV16ToFirewallColumns(rows[0]);
    expect(projV16.fw_protocol).toBe("tcp");
    expect(projV16.fw_nat_src_port).toBe("40772");

    const projRawTransportPort = projectFortigateV16ToFirewallColumns({
      ...rows[1],
      transip: "203.0.113.6",
      transport: "40773",
      proto: "6",
    });
    expect(projRawTransportPort.fw_nat_src_port).toBe("40773");
    expect(projRawTransportPort.fw_protocol).toBe("6");

    const single = normalizeFortigateV16TrafficRow(
      rows[0],
      FORTI_SELECTION,
      FORTI_CONFIG,
    );
    expect(single.compatProfile).toBe("fortigate_traffic_v16");
    expect(single.sourcetype).toBe("fortigate_traffic");
    expect(single.policyDecision).toBe("allow");
    expect(single.translated).toEqual({
      source: { ip: "203.0.113.6", port: 40772 },
      disposition: "snat",
    });

    const batch = normalizeFortigateV16TrafficEvidence(
      rows,
      FORTI_SELECTION,
      FORTI_CONFIG,
    );
    expect(batch.rejected).toBe(0);
    expect(
      batch.records.map((r) => [
        r.sourcetype,
        r.vendorAction,
        r.policyDecision,
      ]),
    ).toEqual([
      ["fortigate_traffic", "allowed", "allow"],
      ["fgt_traffic", "accept", "allow"],
      ["fgt_traffic", "client-rst", "not_reported"],
    ]);
    expect(batch.records[1].matchedAddressFields).toEqual([
      "translated_destination",
    ]);
    expect(batch.records[0].limitations).toContain(
      "fortigate_2846_v1_6_10_compat_unqualified",
    );
  });
});

describe("multi-vendor isolated loader, summaries, and UI panel", () => {
  it("loads isolated results per vendor, renders status chips and NAT translation, and dispatches nothing on render", async () => {
    const configs: Record<
      MultiVendorFirewallSource,
      SupplementalSourceConfiguration
    > = {
      juniper_traffic: JUNIPER_CONFIG,
      checkpoint_traffic: CHECKPOINT_CONFIG,
      nsx_dfw_traffic: { ...NSX_CONFIG, schemaQualified: false },
    };

    const jRows = envelopes("juniper_traffic.ndjson").map((e) =>
      projectCimEnvelope(JUNIPER_TRAFFIC_CONTRACT, e),
    );
    const client: SearchClient = {
      search: vi
        .fn()
        .mockImplementation(async (req: { optionalSource?: string }) => {
          if (req.optionalSource === "juniper_traffic") {
            return {
              rows: [
                ...jRows,
                {
                  kind: "supplemental_completion",
                  schema_version: "1",
                  input_count: String(jRows.length),
                  returned_count: String(jRows.length),
                  input_capped: "0",
                  oversized: "0",
                },
              ],
              warnings: [],
              errors: [],
            };
          }
          return {
            rows: [
              {
                kind: "supplemental_completion",
                schema_version: "1",
                input_count: "0",
                returned_count: "0",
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
        mappings: [
          ...JUNIPER_CONFIG.mappings,
          ...CHECKPOINT_CONFIG.mappings,
          ...NSX_CONFIG.mappings,
        ],
        identities: [],
        identityAvailable: true,
        dns: [],
        supplemental: Object.values(configs),
        maxAgeSeconds: 3600,
      }),
    };

    const combinedSelection = makeSelection([
      "10.50.1.15",
      "10.60.1.25",
      "10.70.1.15",
    ]);

    // Panel renders without dispatching any search
    const panelHtml = renderToStaticMarkup(
      <MultiVendorFlowEvidencePanel
        selection={combinedSelection}
        client={client}
        configurationClient={configurationClient}
      />,
    );
    expect(client.search).not.toHaveBeenCalled();
    expect(panelHtml).toContain("Not live-validated");

    const investigation = await investigateMultiVendorFlows(
      client,
      combinedSelection,
      new AbortController().signal,
      { configurationClient },
    );
    // nsx_dfw_traffic has schemaQualified=false so only juniper and checkpoint queried
    expect(client.search).toHaveBeenCalledTimes(2);
    expect(investigation.sources).toHaveLength(3);
    const bySource = Object.fromEntries(
      investigation.sources.map((s) => [s.source, s]),
    );
    expect(bySource.juniper_traffic.status).toBe("attention");
    expect(bySource.juniper_traffic.decisions).toEqual({
      allow: 2,
      deny: 1,
      notReported: 0,
      lowerBound: false,
    });
    expect(bySource.checkpoint_traffic.status).toBe("none_observed");
    expect(bySource.nsx_dfw_traffic.status).toBe("not_covered");

    const html = renderToStaticMarkup(
      <MultiVendorFlowResultView investigation={investigation} />,
    );
    expect(html).toContain("Juniper SRX firewall traffic");
    expect(html).toContain("Check Point firewall traffic");
    expect(html).toContain("VMware NSX DFW traffic");
    expect(html).toContain('data-status-chip="attention"');
    expect(html).toContain('data-status-chip="none_observed"');
    expect(html).toContain('data-status-chip="not_covered"');
    expect(html).toContain("203.0.113.15:41002");
    expect(html).toContain(
      "Translation evidence, not endpoint identity or a separate hop",
    );
    expect(html).toContain("None observed in this window");
    expect(html).toContain("schema qualification flag is 0");

    // Verify loadMultiVendorFlowEvidence + summarizeMultiVendorResult helper
    const singleResult = await loadMultiVendorFlowEvidence(
      client,
      "juniper_traffic",
      JUNIPER_SELECTION,
      new AbortController().signal,
      configurationClient,
    );
    expect(multiVendorDecisionSummary(singleResult)).toEqual({
      allow: 2,
      deny: 1,
      notReported: 0,
      lowerBound: false,
    });
    expect(
      summarizeMultiVendorResult("juniper_traffic", singleResult).status,
    ).toBe("attention");
    expect(MULTI_VENDOR_SOURCES).toHaveLength(3);
    expect(Object.keys(MULTI_VENDOR_CONTRACTS)).toEqual([
      "juniper_traffic",
      "checkpoint_traffic",
      "nsx_dfw_traffic",
    ]);
  });

  it("never returns ok on lower-bound/capped/rejected results or all not_reported rows", () => {
    const juniperRows = envelopes("juniper_traffic.ndjson").map((e) =>
      projectCimEnvelope(JUNIPER_TRAFFIC_CONTRACT, e),
    );
    const normalized = normalizeMultiVendorEvidence(
      MULTI_VENDOR_CONTRACTS.juniper_traffic,
      juniperRows,
      JUNIPER_SELECTION,
      JUNIPER_CONFIG,
    );
    const allowRecord = normalized.records.find(
      (r) => r.policyDecision === "allow",
    )!;
    const denyRecord = normalized.records.find(
      (r) => r.policyDecision === "deny",
    )!;

    const baseResult: SupplementalResult<MultiVendorTrafficObservation> = {
      schemaVersion: 1,
      source: "juniper_traffic",
      selection: JUNIPER_SELECTION,
      capturedAt: 1764246900,
      inspectedWindow: JUNIPER_SELECTION.window,
      configurationFingerprint: "a".repeat(64),
      configurationChanged: false,
      state: "complete",
      schemaQualified: true,
      inputCount: 1,
      inputCapped: false,
      outputCapped: false,
      rejected: 0,
      oversized: 0,
      records: [allowRecord],
      coverage: [],
    };

    expect(
      summarizeMultiVendorResult("juniper_traffic", baseResult).status,
    ).toBe("ok");

    // Lower-bound (inputCapped / outputCapped / rejected > 0 / oversized > 0) with allow-only must downgrade to unknown
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeMultiVendorResult("juniper_traffic", {
        ...baseResult,
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.decisions.lowerBound).toBe(true);
    }

    // Lower-bound with 0 records must downgrade to unknown (never none_observed)
    for (const override of [
      { inputCapped: true },
      { outputCapped: true },
      { rejected: 1 },
      { oversized: 1 },
    ]) {
      const summary = summarizeMultiVendorResult("juniper_traffic", {
        ...baseResult,
        inputCount: 0,
        records: [],
        ...override,
      });
      expect(summary.status).toBe("unknown");
      expect(summary.decisions.lowerBound).toBe(true);
    }

    // Visible deny stays attention even when lowerBound is true
    expect(
      summarizeMultiVendorResult("juniper_traffic", {
        ...baseResult,
        inputCapped: true,
        records: [denyRecord],
      }).status,
    ).toBe("attention");

    // All not_reported rows (allow === 0 && deny === 0) must return unknown, never ok
    expect(
      summarizeMultiVendorResult("juniper_traffic", {
        ...baseResult,
        records: [{ ...allowRecord, policyDecision: "not_reported" }],
      }).status,
    ).toBe("unknown");
  });
});
