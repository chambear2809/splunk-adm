import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARISTA_1918_SCHEMA_QUALIFIED,
  EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS,
  NSX_6805_SCHEMA_QUALIFIED,
  NSX_IPFIX_PROFILE_ID,
  SFLOW_BGP_MPLS_FIELDS,
  SFLOW_PROFILE_ID,
  buildNsxIpfixBoundedSearch,
  buildSflowBoundedSearch,
  groupSflowObservationsBySensor,
  normalizeNsxIpfixObservation,
  normalizeSflowObservation,
  planNsxIpfixBoundedSearch,
  planSflowBoundedSearch,
  resolveProjectedSflowFields,
} from "./sflowProfile";

const REPO_ROOT = path.resolve(__dirname, "../../..");
const STREAM_SFLOW_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/sflow/stream_sflow.ndjson",
);
const NSX_IPFIX_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/sflow/nsx_ipfix.ndjson",
);
const STREAM_SFLOW_SCHEMA_PATH = path.join(
  REPO_ROOT,
  "research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow",
);
const STREAM_SFLOW_SCHEMA_FIXTURE_PATH = path.join(
  REPO_ROOT,
  "fixtures/sflow/stream_sflow_schema_fields.json",
);

const SENSITIVE_FIELDS = ["http_url", "src_user", "dest_user"] as const;

function readNdjson(filePath: string): Array<Record<string, unknown>> {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  return raw
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("sflowProfile", () => {
  it("exports required profile IDs and unqualified flags for unextracted TAs", () => {
    expect(SFLOW_PROFILE_ID).toBe("sflow_switch");
    expect(NSX_IPFIX_PROFILE_ID).toBe("vmware_nsx_ipfix");
    expect(ARISTA_1918_SCHEMA_QUALIFIED).toBe(false);
    expect(NSX_6805_SCHEMA_QUALIFIED).toBe(false);
  });

  it("1. labels normalized observations as sampled estimates and never claims packet-accurate bytes", () => {
    const fixtures = readNdjson(STREAM_SFLOW_FIXTURE);
    const first = normalizeSflowObservation(fixtures[0], {
      inputCapped: false,
      maxRows: 100,
    });
    expect(first.status).toBe("ok");
    if (first.status !== "ok") return;

    expect(first.profileId).toBe("sflow_switch");
    expect(first.samplingBasis).toBe("sampled_estimate");
    expect(first.packetAccurateBytes).toBe(false);
    expect(first.metricsAuthoritative).toBe(false);
    expect(first.mergeableWithNetflowOrHubble).toBe(false);
    expect(first.sflowSamplingRate).toBe(1024);
    expect(first.countLabel).toContain("Sampled estimate");
    expect(first.countLabel).toContain("1-in-1024");
    expect(first.coverage.samplingRateReported).toBe(true);
    expect(first.coverage.crossSensorSummed).toBe(false);

    expect(first.nextHopAddress).toBe("192.0.2.1");
    expect(first.destPathAsNums).toBe("65200");
    expect(first.gatewayCommunities).toBe("65101");
    expect(first.routeLocalPref).toBe(200);
    expect(first.mplsInLabel).toBe("24001");
    expect(first.mplsOutLabel).toBe("24002");
    expect(first.dot3StatsFcsErrs).toBe(0);
    expect(first.dot3StatsSymbolErrors).toBe(0);

    const noRate = normalizeSflowObservation({
      ...fixtures[0],
      sflow_sampling_rate: undefined,
    });
    expect(noRate.status).toBe("ok");
    if (noRate.status !== "ok") return;
    expect(noRate.samplingBasis).toBe("sampled_estimate");
    expect(noRate.packetAccurateBytes).toBe(false);
    expect(noRate.sflowSamplingRate).toBeNull();
    expect(noRate.coverage.samplingRateReported).toBe(false);
    expect(noRate.countLabel).toContain("sampling rate unreported");
  });

  it("2a. projects only fields present in the extracted stream:sflow schema", () => {
    const schemaPath = fs.existsSync(STREAM_SFLOW_SCHEMA_PATH)
      ? STREAM_SFLOW_SCHEMA_PATH
      : STREAM_SFLOW_SCHEMA_FIXTURE_PATH;
    const schemaJson = JSON.parse(fs.readFileSync(schemaPath, "utf8")) as {
      fields?: Array<{ name?: string; enabled?: boolean }>;
    };
    const enabledStreamFields = new Set(
      (schemaJson.fields ?? [])
        .filter((f) => f.enabled !== false && typeof f.name === "string")
        .map((f) => f.name as string),
    );
    const splunkAndWireDataFields = new Set([
      "_time",
      "host",
      "sourcetype",
      "timestamp",
      "endtime",
    ]);

    for (const field of EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS) {
      expect(
        enabledStreamFields.has(field) || splunkAndWireDataFields.has(field),
      ).toBe(true);
    }
    expect(enabledStreamFields.has("vlan_tags")).toBe(false);
  });

  it("2. excludes http_url/src_user/dest_user from SPL and fixtures", () => {
    const projected = resolveProjectedSflowFields([
      ...EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS,
      ...SENSITIVE_FIELDS,
      "_raw",
    ]);
    for (const excluded of [...SENSITIVE_FIELDS, "_raw"]) {
      expect(projected).not.toContain(excluded);
    }

    const spl = buildSflowBoundedSearch({
      index: "net_sflow",
      maxRows: 50,
      schemaFields: [
        ...EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS,
        ...SENSITIVE_FIELDS,
      ],
    });
    expect(spl).toContain('index="net_sflow"');
    expect(spl).toContain('sourcetype="stream:sflow"');
    expect(spl).not.toContain("_raw");
    for (const excluded of SENSITIVE_FIELDS) {
      expect(spl).not.toContain(excluded);
    }

    for (const fixturePath of [STREAM_SFLOW_FIXTURE, NSX_IPFIX_FIXTURE]) {
      const content = fs.readFileSync(fixturePath, "utf8");
      for (const excluded of SENSITIVE_FIELDS) {
        expect(content).not.toContain(excluded);
      }
    }

    expect(() =>
      buildSflowBoundedSearch({ index: "unconfigured_optional" }),
    ).toThrow(/unconfigured/i);
  });

  it("3. projects BGP AS-path and MPLS fields only when present in the schema", () => {
    const minimalSchema = [
      "timestamp",
      "endtime",
      "exporter_ip",
      "src_ip",
      "dest_ip",
      "src_port",
      "dest_port",
      "protoid",
      "packets",
      "orig_frame_len",
      "sflow_sampling_rate",
    ];
    const withoutBgpMpls = resolveProjectedSflowFields(minimalSchema);
    for (const field of SFLOW_BGP_MPLS_FIELDS) {
      expect(withoutBgpMpls).not.toContain(field);
    }

    const splWithoutBgpMpls = buildSflowBoundedSearch({
      index: "net_sflow",
      schemaFields: minimalSchema,
    });
    for (const field of SFLOW_BGP_MPLS_FIELDS) {
      expect(splWithoutBgpMpls).not.toContain(field);
    }

    const withBgpMpls = resolveProjectedSflowFields([
      ...minimalSchema,
      "next_hop_address",
      "router_as_num",
      "peer_as_num",
      "dest_path_as_nums",
      "gateway_communities",
      "route_local_pref",
      "mpls_in_label",
      "mpls_out_label",
      "dot3_stats_fcs_errs",
      "dot3_stats_symbol_errors",
    ]);
    for (const field of SFLOW_BGP_MPLS_FIELDS) {
      expect(withBgpMpls).toContain(field);
    }
    expect(withBgpMpls).toContain("dot3_stats_fcs_errs");
    expect(withBgpMpls).toContain("dot3_stats_symbol_errors");
  });

  it("4. keeps distinct sensors separate for identical 5-tuples and never merges with NetFlow or Hubble", () => {
    const fixtures = readNdjson(STREAM_SFLOW_FIXTURE);
    const obsA = normalizeSflowObservation(fixtures[0]);
    const obsB = normalizeSflowObservation(fixtures[1]);
    expect(obsA.status).toBe("ok");
    expect(obsB.status).toBe("ok");
    if (obsA.status !== "ok" || obsB.status !== "ok") return;

    // Fixtures 0 and 1 share the same 5-tuple (10.42.0.20:51234 -> 10.42.0.50:443, proto 6)
    expect(obsA.srcIp).toBe(obsB.srcIp);
    expect(obsA.destIp).toBe(obsB.destIp);
    expect(obsA.srcPort).toBe(obsB.srcPort);
    expect(obsA.destPort).toBe(obsB.destPort);
    expect(obsA.exporterIp).not.toBe(obsB.exporterIp);

    const grouped = groupSflowObservationsBySensor([obsA, obsB]);
    expect(grouped).toHaveLength(2);
    expect(grouped[0].crossSensorSummed).toBe(false);
    expect(grouped[1].crossSensorSummed).toBe(false);
    expect(grouped[0].exporterIp).toBe("192.0.2.21");
    expect(grouped[0].estimatedPacketsTotal).toBe(1024);
    expect(grouped[1].exporterIp).toBe("192.0.2.22");
    expect(grouped[1].estimatedPacketsTotal).toBe(2048);

    const rejectedNetflow = normalizeSflowObservation({
      ...fixtures[0],
      sourcetype: "stream:netflow",
    });
    expect(rejectedNetflow.status).toBe("rejected");

    const rejectedHubble = normalizeSflowObservation({
      ...fixtures[0],
      sourcetype: "cilium:hubble:flow",
    });
    expect(rejectedHubble.status).toBe("rejected");
  });

  it("5. refuses to invent unqualified Arista 1918 fields and returns not_covered", () => {
    const plan = planSflowBoundedSearch({
      index: "net_arista",
      sourceKind: "arista_1918",
    });
    expect(plan.status).toBe("not_covered");
    if (plan.status !== "not_covered") return;
    expect(plan.reason.toLowerCase()).toContain("unqualified");
    expect(plan.limitations.join(" ")).toContain("1918");

    expect(() =>
      buildSflowBoundedSearch({
        index: "net_arista",
        sourceKind: "arista_1918",
      }),
    ).toThrow(/unqualified/i);

    const normalized = normalizeSflowObservation(
      {
        exporter_ip: "192.0.2.21",
        src_ip: "10.42.0.20",
        dest_ip: "10.42.0.50",
      },
      { sourceKind: "arista_1918" },
    );
    expect(normalized.status).toBe("not_covered");
  });

  it("6. supports vmware_nsx_ipfix bounded search and rejects unqualified NSX 6805 fields", () => {
    const plan = planNsxIpfixBoundedSearch({
      index: "net_nsx",
      maxRows: 40,
    });
    expect(plan.status).toBe("ok");
    if (plan.status !== "ok") return;
    expect(plan.profileId).toBe(NSX_IPFIX_PROFILE_ID);
    expect(plan.spl).toContain('index="net_nsx"');
    expect(plan.spl).toContain('sourcetype="stream:netflow"');
    expect(plan.spl).toContain("netflow_version=10");
    expect(plan.spl).toContain("layer2_segment_id");
    expect(plan.spl).toContain("virtual_station_uuid");
    expect(plan.spl).not.toContain("_raw");
    for (const excluded of SENSITIVE_FIELDS) {
      expect(plan.spl).not.toContain(excluded);
    }

    const nsx6805Plan = planNsxIpfixBoundedSearch({
      index: "net_nsx",
      sourceKind: "nsx_6805",
    });
    expect(nsx6805Plan.status).toBe("not_covered");
    expect(() =>
      buildNsxIpfixBoundedSearch({
        index: "net_nsx",
        sourceKind: "nsx_6805",
      }),
    ).toThrow(/unqualified/i);

    const nsxFixtures = readNdjson(NSX_IPFIX_FIXTURE);
    const sampledNsx = normalizeNsxIpfixObservation(nsxFixtures[1], {
      maxRows: 40,
    });
    expect(sampledNsx.status).toBe("ok");
    if (sampledNsx.status !== "ok") return;
    expect(sampledNsx.profileId).toBe("vmware_nsx_ipfix");
    expect(sampledNsx.samplingInterval).toBe(100);
    expect(sampledNsx.samplingBasis).toBe("sampled_estimate");
    expect(sampledNsx.packetAccurateBytes).toBe(false);
    expect(sampledNsx.mergeableWithSflowOrHubble).toBe(false);
  });

  it("7. always places | head (maxRows + 1) strictly before | table", () => {
    const sflowSpl = buildSflowBoundedSearch({
      index: "net_sflow",
      maxRows: 25,
    });
    const sflowHeadIdx = sflowSpl.indexOf("| head 26");
    const sflowTableIdx = sflowSpl.indexOf("| table ");
    expect(sflowHeadIdx).toBeGreaterThan(-1);
    expect(sflowTableIdx).toBeGreaterThan(sflowHeadIdx);

    const nsxSpl = buildNsxIpfixBoundedSearch({
      index: "net_nsx",
      maxRows: 30,
    });
    const nsxHeadIdx = nsxSpl.indexOf("| head 31");
    const nsxTableIdx = nsxSpl.indexOf("| table ");
    expect(nsxHeadIdx).toBeGreaterThan(-1);
    expect(nsxTableIdx).toBeGreaterThan(nsxHeadIdx);
  });

  it("8. uses cidrmatch with ::ffff: mapped IPv4 and canonical /128 IPv6 in | where before | head", () => {
    const sflowV4 = buildSflowBoundedSearch({
      index: "net_sflow",
      srcIp: "10.42.0.20",
      destIp: "10.42.0.50",
      exporterIp: "192.0.2.10",
    });
    expect(sflowV4).toContain(
      '| where (cidrmatch("192.0.2.10/32",exporter_ip) OR cidrmatch("::ffff:192.0.2.10/128",exporter_ip)) AND (cidrmatch("10.42.0.20/32",src_ip) OR cidrmatch("::ffff:10.42.0.20/128",src_ip)) AND (cidrmatch("10.42.0.50/32",dest_ip) OR cidrmatch("::ffff:10.42.0.50/128",dest_ip))',
    );
    expect(sflowV4).not.toMatch(/\bsrc_ip="/);
    expect(sflowV4).not.toMatch(/\bdest_ip="/);
    expect(sflowV4).not.toMatch(/\bexporter_ip="/);
    expect(sflowV4.indexOf("| where ")).toBeLessThan(
      sflowV4.indexOf("| head "),
    );

    const sflowV6 = buildSflowBoundedSearch({
      index: "net_sflow",
      srcIp: "2001:0db8:0000:0000::1",
    });
    expect(sflowV6).toContain('| where (cidrmatch("2001:db8::1/128",src_ip))');

    const nsxV4 = buildNsxIpfixBoundedSearch({
      index: "net_nsx",
      srcIp: "10.42.0.20",
      destIp: "10.42.0.50",
      exporterIp: "192.0.2.30",
    });
    expect(nsxV4).toContain(
      '(cidrmatch("10.42.0.20/32",src_ip) OR cidrmatch("::ffff:10.42.0.20/128",src_ip))',
    );
    expect(nsxV4).toContain(
      '(cidrmatch("10.42.0.50/32",dest_ip) OR cidrmatch("::ffff:10.42.0.50/128",dest_ip))',
    );
    expect(nsxV4).not.toMatch(/\bsrc_ip="/);
    expect(nsxV4.indexOf("| where ")).toBeLessThan(nsxV4.indexOf("| head "));
  });
});
