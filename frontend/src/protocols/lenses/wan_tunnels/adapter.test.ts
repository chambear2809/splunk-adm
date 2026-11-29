import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { protocolConfigClient } from "../../../data/evidenceConfig";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import {
  assertNoForbiddenFieldsInSpl,
  LENS_FIELD_ALLOWLISTS,
  projectRowToLensAllowlist,
} from "../../shared/fields";
import {
  ARUBA_EDGECONNECT_PROJECTED_FIELDS,
  ARUBA_WAN_PROJECTED_FIELDS,
  buildArubaEdgeconnectSearch,
  buildArubaWanSearch,
  buildCatalystSdwanSearch,
  buildFortigateSdwanSearch,
  buildMerakiWanSearch,
  buildPanVpnSearch,
  buildWanTunnelsAnalysis,
  buildWanTunnelsRawEventsUrl,
  investigateWanTunnels,
  makeWanTunnelRowId,
  normalizeWanTunnelsRow,
  resolveWanTunnelsThresholds,
  shortenDeviceLabel,
  summarizeWanTunnels,
  validateWanTunnelsExtra,
} from "./index";

const EARLIEST = 1791373700;
const LATEST = 1791374500;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "wan-sdwan-dc1",
    source: "protocol_wan_tunnels",
    lens: "wan_tunnels",
    scope: "prod:dc1",
    index: "cisco_sdwan",
    observer: "vmanage-01",
    validFrom: EARLIEST - 3600,
    validUntil: LATEST + 3600,
    ...overrides,
  };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "wan_tunnels",
    scope: "prod:dc1",
    earliest: EARLIEST,
    latest: LATEST,
    ...overrides,
  };
}

function loadNdjsonEvents(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => {
      const env = JSON.parse(line) as {
        time: number;
        host: string;
        sourcetype: string;
        event: Record<string, unknown>;
      };
      return {
        _time: env.time,
        host: env.host,
        sourcetype: env.sourcetype,
        ...env.event,
      };
    });
}

describe("validateWanTunnelsExtra", () => {
  it("accepts valid configuration and fails closed on unknown keys, out-of-range thresholds, or bad sourceKind", () => {
    expect(validateWanTunnelsExtra(undefined)).toBeUndefined();
    expect(
      validateWanTunnelsExtra({
        sourceKind: "catalyst_sdwan",
        lossWarnPct: 1.5,
        latencyWarnMs: 80,
        jitterWarnMs: 25,
        flapWarnCount: 2,
      }),
    ).toEqual({
      sourceKind: "catalyst_sdwan",
      lossWarnPct: 1.5,
      latencyWarnMs: 80,
      jitterWarnMs: 25,
      flapWarnCount: 2,
    });

    for (const sk of [
      "auto",
      "catalyst_sdwan",
      "meraki",
      "pan_vpn",
      "fortigate_sdwan",
      "aruba_edgeconnect",
      "aruba_wan",
    ] as const) {
      expect(validateWanTunnelsExtra({ sourceKind: sk })).toEqual({
        sourceKind: sk,
      });
    }

    expect(() => validateWanTunnelsExtra({ unknownKey: true })).toThrow(
      /Unsupported wan_tunnels profile extra configuration key/,
    );
    expect(() =>
      validateWanTunnelsExtra({ sourceKind: "tloc_magic" as never }),
    ).toThrow(/wan_tunnels extra\.sourceKind/);
    expect(() => validateWanTunnelsExtra({ lossWarnPct: 0 })).toThrow(
      /wan_tunnels extra\.lossWarnPct/,
    );
    expect(() => validateWanTunnelsExtra({ lossWarnPct: 101 })).toThrow(
      /wan_tunnels extra\.lossWarnPct/,
    );
    expect(() => validateWanTunnelsExtra({ latencyWarnMs: -5 })).toThrow(
      /wan_tunnels extra\.latencyWarnMs/,
    );
    expect(() => validateWanTunnelsExtra({ jitterWarnMs: 0 })).toThrow(
      /wan_tunnels extra\.jitterWarnMs/,
    );
    expect(() => validateWanTunnelsExtra({ flapWarnCount: 0 })).toThrow(
      /wan_tunnels extra\.flapWarnCount/,
    );
    expect(() => validateWanTunnelsExtra({ flapWarnCount: 1.5 })).toThrow(
      /wan_tunnels extra\.flapWarnCount/,
    );
  });
});

describe("wan_tunnels SPL builders and allowlist safety", () => {
  it("emits | head before | table, avoids forbidden fields, and never selects TLOC option fields", () => {
    const sdwanSpl = buildCatalystSdwanSearch({
      index: "cisco_sdwan",
      filter: {
        src: "10.255.1.11",
        dst: "10.255.0.1",
        device: "edge-branch-01",
        iface: "biz-internet",
      },
      maxRows: 256,
    });
    const merakiSpl = buildMerakiWanSearch({
      index: "meraki",
      filter: { device: "N_branch_west", iface: "wan1" },
      maxRows: 256,
    });
    const panSpl = buildPanVpnSearch({
      index: "pan",
      filter: { device: "pa-branch-01" },
      maxRows: 256,
    });
    const fgtSpl = buildFortigateSdwanSearch({
      index: "fortigate",
      filter: { device: "fgt-branch-01" },
      maxRows: 256,
    });
    const arubaEcSpl = buildArubaEdgeconnectSearch({
      index: "aruba_sdwan",
      filter: {
        src: "10.255.20.11",
        dst: "10.255.0.10",
        device: "ec-branch-01",
        iface: "mpls",
      },
      maxRows: 256,
    });
    const arubaWanSpl = buildArubaWanSearch({
      index: "aruba_campus",
      filter: { device: "aruba-gw-01", iface: "wan1" },
      maxRows: 256,
    });

    for (const spl of [
      sdwanSpl,
      merakiSpl,
      panSpl,
      fgtSpl,
      arubaEcSpl,
      arubaWanSpl,
    ]) {
      assertNoForbiddenFieldsInSpl("wan_tunnels", spl);
      const headIdx = spl.indexOf("| head 257");
      const tableIdx = spl.indexOf("| table ");
      expect(headIdx).toBeGreaterThan(0);
      expect(tableIdx).toBeGreaterThan(headIdx);
      expect(spl).not.toContain("_raw");
      expect(spl.toLowerCase()).not.toMatch(/\btloc/);
      expect(spl).not.toMatch(/\|\s*(?:join|append|union|multisearch)\b/i);
    }

    // Aruba EdgeConnect SPL stays strictly isolated from other vendor sourcetypes
    expect(arubaEcSpl).toContain('sourcetype="aruba:sdwan:tunnel"');
    expect(arubaEcSpl).not.toContain("cisco:sdwan:");
    expect(arubaEcSpl).not.toContain("meraki:");
    expect(arubaEcSpl).not.toContain("pan:");
    expect(arubaEcSpl).not.toContain("fortigate_");

    // Aruba WAN opt-in SPL excludes Wi-Fi RF and stays isolated
    expect(arubaWanSpl).toContain('sourcetype="aruba:syslog"');
    expect(arubaWanSpl).toContain(
      "isnull(rssi) AND isnull(snr) AND isnull(ssid)",
    );
    expect(arubaWanSpl).not.toContain("cisco:sdwan:");
    expect(arubaWanSpl).not.toContain("meraki:");
    expect(arubaWanSpl).not.toContain("pan:");
    expect(arubaWanSpl).not.toContain("fortigate_");

    for (const field of [
      ...ARUBA_EDGECONNECT_PROJECTED_FIELDS,
      ...ARUBA_WAN_PROJECTED_FIELDS,
    ]) {
      expect(LENS_FIELD_ALLOWLISTS.wan_tunnels.includes(field)).toBe(true);
    }

    // Raw events URL for Aruba EdgeConnect quotes with literal() and avoids FortiGate logids
    const arubaRawUrl = buildWanTunnelsRawEventsUrl({
      index: "aruba_sdwan",
      sourceFamily: "aruba_edgeconnect",
      sourcetypes: ["aruba:sdwan:tunnel"],
      site: "site-ec-101",
      transport: "mpls",
      localSystemIp: "10.255.20.11",
      remoteSystemIp: "10.255.0.10",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const decodedArubaUrl = decodeURIComponent(arubaRawUrl);
    expect(decodedArubaUrl).toContain('sourcetype="aruba:sdwan:tunnel"');
    expect(decodedArubaUrl).toContain('local_system_ip="10.255.20.11"');
    expect(decodedArubaUrl).not.toContain("01010371");

    // FortiGate SPL must restrict to IPsec (01010371) and SD-WAN SLA (01130229) and never project msg
    expect(fgtSpl).toContain('like(logid, "01010371%")');
    expect(fgtSpl).toContain('like(logid, "01130229%")');
    expect(fgtSpl).not.toContain('like(logid, "01000200%")');
    expect(fgtSpl).not.toMatch(/\bmsg\b/);

    // PAN SPL must restrict to operational subtype vpn only (never routing/ha/general)
    expect(panSpl).toContain('subtype="vpn"');
    expect(panSpl).toContain('lower(subtype) IN ("vpn")');
    expect(panSpl).not.toContain('"routing"');
    expect(panSpl).not.toContain('"ha"');

    // H4: PAN and FortiGate raw-events URLs use search-time predicates (no lower() or like() in search)
    const panRawUrl = buildWanTunnelsRawEventsUrl({
      index: "pan",
      sourceFamily: "pan_vpn",
      sourcetypes: ["pan:system"],
      site: "vr-wan",
      transport: "ipsec-vpn",
      device: "pa-branch-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const panQuery =
      new URL(panRawUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(panQuery).toContain('subtype IN ("vpn")');
    expect(panQuery).toContain('host="pa-branch-01"');
    expect(panQuery).not.toContain("lower(");
    expect(panQuery).not.toContain('"routing"');
    expect(panQuery).not.toContain('"ha"');

    const fgtRawUrl = buildWanTunnelsRawEventsUrl({
      index: "fortigate",
      sourceFamily: "fortigate_sdwan",
      sourcetypes: ["fortigate_event"],
      site: "root",
      transport: "sdwan-sla",
      device: "fgt-branch-01",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const fgtQuery =
      new URL(fgtRawUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(fgtQuery).toContain('(logid="01010371*" OR logid="01130229*")');
    expect(fgtQuery).toContain('host="fgt-branch-01"');
    expect(fgtQuery).not.toContain("like(");

    // Raw events URL quotes values with literal()
    const rawUrl = buildWanTunnelsRawEventsUrl({
      index: "cisco_sdwan",
      sourceFamily: "catalyst_sdwan",
      sourcetypes: ["cisco:sdwan:tunnelhealth"],
      site: "site-101",
      transport: "biz-internet",
      localSystemIp: "10.255.1.11",
      remoteSystemIp: "10.255.0.1",
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(rawUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    const decoded = decodeURIComponent(rawUrl);
    expect(decoded).toContain("index=cisco_sdwan");
    expect(decoded).toContain('local_system_ip="10.255.1.11"');
  });

  it("strips forbidden sensitive fields and unexpected keys via projectRowToLensAllowlist", () => {
    const projected = projectRowToLensAllowlist("wan_tunnels", {
      _time: EARLIEST + 10,
      host: "edge-branch-01",
      sourcetype: "cisco:sdwan:tunnelhealth",
      site_id: "site-101",
      loss_percentage: 3.4,
      latency: 145,
      jitter: 38,
      msg: "username=alice",
      cookie: "secret-cookie",
      password: "secret",
      src_user: "alice",
      _raw: "raw-event",
    });
    expect(projected).not.toHaveProperty("msg");
    expect(projected).not.toHaveProperty("cookie");
    expect(projected).not.toHaveProperty("password");
    expect(projected).not.toHaveProperty("src_user");
    expect(projected).not.toHaveProperty("_raw");
    expect(
      Object.keys(projected).every((k) =>
        LENS_FIELD_ALLOWLISTS.wan_tunnels.includes(k),
      ),
    ).toBe(true);
  });
});

describe("wan_tunnels normalizers and threshold analysis", () => {
  it("maps Catalyst SD-WAN tunnelhealth to attention when loss/latency/jitter exceed thresholds", () => {
    const rawEvents = loadNdjsonEvents(
      "fixtures/protocols/wan_tunnels/catalyst_sdwan.ndjson",
    );
    const normalized = rawEvents
      .map((r) => normalizeWanTunnelsRow(r, "catalyst_sdwan"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    expect(normalized).toHaveLength(3);
    expect(normalized[0].lossPct).toBe(3.4);
    expect(normalized[0].latencyMs).toBe(145);
    expect(normalized[0].jitterMs).toBe(38);
    expect(normalized[2].lossPct).toBeUndefined();
    expect(normalized[2].latencyMs).toBeUndefined();

    const analysis = buildWanTunnelsAnalysis({
      events: normalized.map((event) => ({ event, indexName: "cisco_sdwan" })),
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(analysis.rows).toHaveLength(3);
    // Breached tunnel sorts first
    expect(analysis.rows[0].status).toBe("attention");
    expect(analysis.rows[0].attention).toBe(true);
    expect(analysis.rows[0].reasons.join(" ")).toContain("Loss 3.4%");
    expect(analysis.rows[0].reasons.join(" ")).toContain("Latency 145 ms");
    expect(analysis.rows[0].reasons.join(" ")).toContain("Jitter 38 ms");

    // Linkhealth fallback without SLA metrics -> not_covered, never synthetic 0%
    const linkRow = analysis.rows.find((r) => r.site === "site-102")!;
    expect(linkRow.status).toBe("not_covered");
    expect(linkRow.lossPct).toBeUndefined();
    expect(linkRow.latencyMs).toBeUndefined();

    // Healthy tunnel -> ok
    const okRow = analysis.rows.find((r) => r.transport === "mpls")!;
    expect(okRow.status).toBe("ok");
  });

  it("maps Meraki uplink lossPercent/latencyMs honestly and marks status-only rows not_covered", () => {
    const rawEvents = loadNdjsonEvents(
      "fixtures/protocols/wan_tunnels/meraki_wan.ndjson",
    );
    const normalized = rawEvents
      .map((r) => normalizeWanTunnelsRow(r, "meraki"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    expect(normalized).toHaveLength(3);
    expect(normalized[0].lossPct).toBe(4.5);
    expect(normalized[0].latencyMs).toBe(120);
    expect(normalized[0].jitterMs).toBeUndefined();

    const analysis = buildWanTunnelsAnalysis({
      events: normalized.map((event) => ({ event, indexName: "meraki" })),
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-meraki-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const breached = analysis.rows.find(
      (r) => r.site === "N_branch_west" && r.transport === "wan1",
    )!;
    expect(breached.status).toBe("attention");
    expect(breached.lossPct).toBe(4.5);
    expect(breached.latencyMs).toBe(120);
    expect(breached.jitterMs).toBeUndefined();

    const okRow = analysis.rows.find(
      (r) => r.site === "N_branch_west" && r.transport === "wan2",
    )!;
    expect(okRow.status).toBe("ok");

    const statusOnlyRow = analysis.rows.find((r) => r.site === "branch-east")!;
    expect(statusOnlyRow.status).toBe("not_covered");
    expect(statusOnlyRow.lossPct).toBeUndefined();
    expect(statusOnlyRow.latencyMs).toBeUndefined();

    // Also supports raw Meraki timeSeries[] array payload
    const nested = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "meraki-ta-hf",
        sourcetype: "meraki:devicesuplinkslossandlatency",
        networkId: "N_nested",
        serial: "Q2QN-CCCC-0003",
        uplink: "wan1",
        ip: "198.51.100.88",
        timeSeries: [
          { ts: "2026-10-06T09:00:00Z", lossPercent: 0.5, latencyMs: 40 },
          { ts: "2026-10-06T09:05:00Z", lossPercent: 3.1, latencyMs: 115 },
        ],
      },
      "meraki",
    );
    expect(nested?.lossPct).toBe(3.1);
    expect(nested?.latencyMs).toBe(115);
  });

  it("normalizes PAN VPN and FortiGate operational events via multiVendorSyslog with zero username leak", () => {
    const rawEvents = loadNdjsonEvents(
      "fixtures/protocols/wan_tunnels/pan_fortigate_wan.ndjson",
    );
    const normalized = rawEvents
      .map((r) => normalizeWanTunnelsRow(r))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    // Excludes pan:system subtype=general AND fortigate_event logid=0100032001 (admin login)
    expect(normalized).toHaveLength(3);
    const serialized = JSON.stringify(normalized);
    expect(serialized).not.toContain("alice");
    expect(serialized).not.toContain("Admin login");
    expect(serialized).not.toContain("User admin");

    expect(normalized[0].sourceFamily).toBe("pan_vpn");
    expect(normalized[0].flaps).toBe(1);
    expect(normalized[1].sourceFamily).toBe("fortigate_sdwan");
    expect(normalized[1].nativeReason).toBe("IPsec phase-2 tunnel down");
    expect(normalized[2].sourceFamily).toBe("fortigate_sdwan");
    expect(normalized[2].nativeReason).toBe("SD-WAN health-check SLA failed");
    expect(normalized[2].state).toBe("down");
    expect(normalized[2].flaps).toBe(1);

    // M1: PAN-OS routing and ha subtypes must be excluded from WAN tunnel normalization
    expect(
      normalizeWanTunnelsRow({
        _time: EARLIEST + 15,
        host: "pa-branch-01",
        sourcetype: "pan:system",
        subtype: "routing",
        eventid: "bgp-peer-down",
        opaque: "BGP peer down",
      }),
    ).toBeUndefined();
    expect(
      normalizeWanTunnelsRow({
        _time: EARLIEST + 16,
        host: "pa-branch-01",
        sourcetype: "pan:system",
        subtype: "ha",
        eventid: "ha-failover",
        opaque: "HA peer state failed",
      }),
    ).toBeUndefined();
  });

  it("does not count FortiGate SD-WAN SLA recovery as a flap", () => {
    const recovered = normalizeWanTunnelsRow({
      _time: EARLIEST + 20,
      host: "fgt-branch-01",
      sourcetype: "fortigate_event",
      subtype: "sdwan",
      logid: "0113022921",
      logdesc: "SD-WAN health-check SLA passed",
      interface: "wan2",
      vd: "root",
      tunnelip: "203.0.113.40",
    });
    expect(recovered?.sourceFamily).toBe("fortigate_sdwan");
    expect(recovered?.state).toBe("up");
    expect(recovered?.flaps).toBe(0);
    expect(recovered?.stateChangeKind).toBe("ok");

    const informational = normalizeWanTunnelsRow({
      _time: EARLIEST + 21,
      host: "fgt-branch-01",
      sourcetype: "fortigate_event",
      subtype: "sdwan",
      logid: "0113022921",
      logdesc: "SD-WAN health-check SLA status",
      interface: "wan2",
      vd: "root",
    });
    expect(informational?.state).toBe("sla-event");
    expect(informational?.flaps).toBe(0);
    expect(informational?.stateChangeKind).toBe("info");
  });

  it("marks missing SLA metrics as not_covered (never synthetic 0%) and emits valid ITEM_ID row IDs without ->", () => {
    const fallbackOnly = buildWanTunnelsAnalysis({
      events: [
        {
          event: normalizeWanTunnelsRow(
            {
              _time: EARLIEST + 15,
              host: "edge-branch-03",
              sourcetype: "cisco:sdwan:sitehealth",
              site_id: "site-103",
              state: "up",
            },
            "catalyst_sdwan",
          )!,
          indexName: "cisco_sdwan",
        },
      ],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    expect(fallbackOnly.rows).toHaveLength(1);
    expect(fallbackOnly.rows[0].status).toBe("not_covered");
    expect(fallbackOnly.rows[0].lossPct).toBeUndefined();
    expect(fallbackOnly.rows[0].latencyMs).toBeUndefined();
    expect(fallbackOnly.verdictStatus).toBe("not_covered");
    expect(fallbackOnly.kpis.find((k) => k.id === "peak-loss")?.value).toBe(
      "Not covered",
    );

    const id = makeWanTunnelRowId(
      "site-101/west",
      "biz-internet",
      "0:0:0:0:0:FFFF:0A2A:0014 -> hub",
      "catalyst_sdwan",
    );
    expect(id).toMatch(/^[A-Za-z0-9._:/-]{1,128}$/);
    expect(id).not.toContain("->");
    expect(id).toContain("__");
    expect(shortenDeviceLabel("192.0.2.60")).toBe("192.0.2.60");
    expect(shortenDeviceLabel("edge-01.corp.example")).toBe("edge-01");
  });

  it("normalizes Aruba EdgeConnect (6302) with missing SLA as not_covered and isolates Aruba WAN (4668) from Wi-Fi RF", () => {
    const ecEvents = loadNdjsonEvents(
      "fixtures/protocols/wan_tunnels/aruba_edgeconnect_unverified.ndjson",
    );
    const ecNormalized = ecEvents
      .map((r) => normalizeWanTunnelsRow(r, "aruba_edgeconnect"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    expect(ecNormalized).toHaveLength(3);
    expect(ecNormalized[0].sourceFamily).toBe("aruba_edgeconnect");
    expect(ecNormalized[0].sourceLabel).toBe("Aruba EdgeConnect (Unqualified)");
    expect(ecNormalized[0].lossPct).toBe(3.8);
    expect(ecNormalized[0].latencyMs).toBe(132);
    expect(ecNormalized[0].jitterMs).toBe(35);
    expect(ecNormalized[2].lossPct).toBeUndefined();
    expect(ecNormalized[2].latencyMs).toBeUndefined();

    const ecAnalysis = buildWanTunnelsAnalysis({
      events: ecNormalized.map((event) => ({
        event,
        indexName: "aruba_sdwan",
      })),
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-aruba-ec",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(ecAnalysis.rows[0].status).toBe("attention");
    expect(ecAnalysis.rows[0].sourceFamily).toBe("aruba_edgeconnect");
    const lteRow = ecAnalysis.rows.find((r) => r.transport === "lte")!;
    expect(lteRow.status).toBe("not_covered");
    expect(lteRow.lossPct).toBeUndefined();
    expect(lteRow.reasons[0]).toContain("state is up");

    const wanEvents = loadNdjsonEvents(
      "fixtures/protocols/wan_tunnels/aruba_wan_unverified.ndjson",
    );
    const wanNormalized = wanEvents
      .map((r) => normalizeWanTunnelsRow(r, "aruba_wan"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    // Wi-Fi RSSI/SNR event must be excluded
    expect(wanNormalized).toHaveLength(2);
    expect(wanNormalized.every((e) => e.sourceFamily === "aruba_wan")).toBe(
      true,
    );
    const wanAnalysis = buildWanTunnelsAnalysis({
      events: wanNormalized.map((event) => ({
        event,
        indexName: "aruba_campus",
      })),
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-aruba-wan",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(wanAnalysis.rows.find((r) => r.site === "campus-west")?.status).toBe(
      "attention",
    );
    expect(wanAnalysis.rows.find((r) => r.site === "campus-east")?.status).toBe(
      "not_covered",
    );
  });

  it("auto mode excludes unqualified aruba_edgeconnect and aruba_wan, and keeps opt-in Aruba rows isolated from Catalyst IDs", async () => {
    const seenSpls: string[] = [];
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        seenSpls.push(opts.search);
        if (opts.search.includes('sourcetype="cisco:sdwan:tunnelhealth"')) {
          return {
            rows: [
              {
                _time: EARLIEST + 10,
                host: "edge-branch-01",
                sourcetype: "cisco:sdwan:tunnelhealth",
                site_id: "site-shared",
                local_system_ip: "10.255.1.11",
                remote_system_ip: "10.255.0.1",
                color: "mpls",
                tunnel_name: "shared-mpls",
                state: "up",
                loss_percentage: 0.1,
                latency: 20,
                jitter: 3,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        if (opts.search.includes('sourcetype="aruba:sdwan:tunnel"')) {
          return {
            rows: [
              {
                _time: EARLIEST + 20,
                host: "ec-branch-01",
                sourcetype: "aruba:sdwan:tunnel",
                site: "site-shared",
                device: "ec-branch-01",
                local_system_ip: "10.255.20.11",
                remote_system_ip: "10.255.0.10",
                transport: "mpls",
                tunnel_name: "shared-mpls",
                state: "up",
                loss_pct: 4.9,
                latency_ms: 150,
                jitter_ms: 40,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };

    const autoConfig: ProtocolConfiguration = {
      profiles: [makeProfile({ index: "wan_all" })],
      fingerprint: "fp-wan-auto-no-aruba",
    };

    const autoRes = await investigateWanTunnels(
      client,
      makeRequest(),
      autoConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(seenSpls).toHaveLength(4);
    expect(
      seenSpls.some((s) => s.includes('sourcetype="aruba:sdwan:tunnel"')),
    ).toBe(false);
    expect(seenSpls.some((s) => s.includes('sourcetype="aruba:syslog"'))).toBe(
      false,
    );
    expect(autoRes.rows).toHaveLength(1);
    expect(autoRes.rows[0].sourceFamily).toBe("catalyst_sdwan");

    // When Aruba EdgeConnect is explicitly opted in alongside Catalyst, IDs remain strictly separate
    const mixedConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          id: "wan-cat",
          index: "wan_all",
          extra: { sourceKind: "catalyst_sdwan" },
        }),
        makeProfile({
          id: "wan-ec",
          index: "aruba_sdwan",
          extra: { sourceKind: "aruba_edgeconnect" },
        }),
      ],
      fingerprint: "fp-wan-optin-aruba",
    };

    const res = await investigateWanTunnels(
      client,
      makeRequest(),
      mixedConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    // Catalyst row remains ok (0.1% loss) and strictly separate from Aruba EdgeConnect (4.9% loss)
    expect(res.rows).toHaveLength(2);
    const catRow = res.rows.find((r) => r.sourceFamily === "catalyst_sdwan")!;
    const ecRow = res.rows.find((r) => r.sourceFamily === "aruba_edgeconnect")!;
    expect(catRow.id).not.toBe(ecRow.id);
    expect(catRow.id).toMatch(/^[A-Za-z0-9._:/-]{1,128}$/);
    expect(ecRow.id).toMatch(/^[A-Za-z0-9._:/-]{1,128}$/);
    expect(catRow.lossPct).toBe(0.1);
    expect(catRow.status).toBe("ok");
    expect(ecRow.lossPct).toBe(4.9);
    expect(ecRow.status).toBe("attention");
  });

  it("M15: counts up->down transitions per tunnel and uses max-min delta for cumulative flap counters across multi-poll fixtures", () => {
    // 1) Repeated down polls without flap_count must NOT inflate flaps (0 transitions, still attention for down state)
    const steadyDownPolls = [0, 60, 120, 180].map((offset) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-01",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-down",
          color: "mpls",
          tunnel_name: "steady-down-mpls",
          state: "down",
          loss_percentage: 0,
          latency: 0,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));

    // 2) Up -> down -> up -> down polls (passed newest-first like Splunk!) -> 2 transitions
    const flappingPolls = [
      { offset: 180, state: "down" },
      { offset: 120, state: "up" },
      { offset: 60, state: "down" },
      { offset: 0, state: "up" },
    ].map(({ offset, state }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "meraki-hf",
          sourcetype: "meraki:devicesuplinkslossandlatency",
          networkId: "N_flap",
          uplink: "wan1",
          status: state,
          lossPercent: state === "down" ? 10 : 0.1,
          latencyMs: 30,
        },
        "meraki",
      )!,
      indexName: "meraki",
    }));

    // 3) Cumulative flap_count [10, 10, 12] across polls -> max-min delta = 2 (NOT 32)
    const counterPolls = [
      { offset: 0, flap_count: 10 },
      { offset: 60, flap_count: 10 },
      { offset: 120, flap_count: 12 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-02",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-counter",
          color: "biz-internet",
          tunnel_name: "counter-biz",
          state: "up",
          loss_percentage: 0.2,
          latency: 25,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));

    const analysis = buildWanTunnelsAnalysis({
      events: [...steadyDownPolls, ...flappingPolls, ...counterPolls],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const steadyRow = analysis.rows.find((r) => r.site === "site-down")!;
    expect(steadyRow.flapCount).toBe(0);
    expect(steadyRow.status).toBe("attention");
    expect(steadyRow.reasons.join(" ")).toContain("Tunnel state down");

    const flapRow = analysis.rows.find((r) => r.site === "N_flap")!;
    expect(flapRow.flapCount).toBe(2);
    expect(flapRow.status).toBe("attention");

    const counterRow = analysis.rows.find((r) => r.site === "site-counter")!;
    expect(counterRow.flapCount).toBe(2);
    expect(counterRow.status).toBe("attention");
    expect(counterRow.reasons.join(" ")).toContain("2 flaps");

    expect(analysis.kpis.find((k) => k.id === "tunnel-flaps")?.value).toBe("4");
  });

  it("M2: preserves SPL-matched Meraki serial/networkId and Catalyst site_id/interface rows during client-side re-filtering", async () => {
    const client: SearchClient = {
      search: vi.fn(async (opts: { search: string }) => {
        if (opts.search.includes("meraki:devicesuplinkslossandlatency")) {
          return {
            rows: [
              {
                _time: EARLIEST + 10,
                host: "meraki-ta-hf",
                sourcetype: "meraki:devicesuplinkslossandlatency",
                networkId: "N_branch_west",
                site: "Branch West",
                serial: "Q2QN-AAAA-0001",
                device: "mx-west-01",
                uplink: "wan1",
                ip: "198.51.100.14",
                lossPercent: 3.5,
                latencyMs: 110,
              },
            ],
            warnings: [],
            errors: [],
          };
        }
        return { rows: [], warnings: [], errors: [] };
      }),
    };

    const config: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          id: "wan-meraki-serial",
          index: "meraki",
          extra: { sourceKind: "meraki" },
        }),
      ],
      fingerprint: "fp-wan-m2",
    };

    const bySerial = await investigateWanTunnels(
      client,
      makeRequest({ filter: { device: "Q2QN-AAAA-0001" } }),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(bySerial.rows).toHaveLength(1);
    expect(bySerial.rows[0].site).toBe("Branch West");

    const byNetworkId = await investigateWanTunnels(
      client,
      makeRequest({ filter: { device: "N_branch_west" } }),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(byNetworkId.rows).toHaveLength(1);

    // Catalyst SD-WAN site_id + interface when site/color differ
    const catClient: SearchClient = {
      search: vi.fn(async () => ({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "edge-01",
            sourcetype: "cisco:sdwan:tunnelhealth",
            site: "HQ-West",
            site_id: "site-101",
            color: "biz-internet",
            interface: "GigabitEthernet0/0/1",
            tunnel_name: "hq-dc1",
            local_system_ip: "10.255.1.11",
            remote_system_ip: "10.255.0.1",
            state: "up",
            loss_percentage: 0.2,
            latency: 20,
          },
        ],
        warnings: [],
        errors: [],
      })),
    };
    const catConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          id: "wan-cat",
          extra: { sourceKind: "catalyst_sdwan" },
        }),
      ],
      fingerprint: "fp-wan-m2-cat",
    };
    const bySiteAndIface = await investigateWanTunnels(
      catClient,
      makeRequest({
        filter: { device: "site-101", iface: "GigabitEthernet0/0/1" },
      }),
      catConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(bySiteAndIface.rows).toHaveLength(1);
  });

  it("M3: marks PAN, FortiGate, and Aruba WAN not searched / not covered for src filters instead of burning head on unfiltered events", async () => {
    const searchFn = vi.fn(async (opts: { search: string }) => {
      if (opts.search.includes("cisco:sdwan:tunnelhealth")) {
        return {
          rows: [
            {
              _time: EARLIEST + 10,
              host: "edge-branch-01",
              sourcetype: "cisco:sdwan:tunnelhealth",
              site_id: "site-101",
              local_system_ip: "10.255.1.11",
              remote_system_ip: "10.255.0.1",
              color: "mpls",
              tunnel_name: "dc1-mpls",
              state: "up",
              loss_percentage: 0.1,
              latency: 20,
              jitter: 2,
            },
          ],
          warnings: [],
          errors: [],
        };
      }
      return { rows: [], warnings: [], errors: [] };
    });
    const client: SearchClient = { search: searchFn };

    // Single unsupported family (pan_vpn) with src filter -> 0 searches run, verdictStatus is not_covered (non-OK)
    const panOnlyConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          id: "wan-pan",
          index: "pan",
          extra: { sourceKind: "pan_vpn" },
        }),
      ],
      fingerprint: "fp-wan-m3-pan",
    };
    const panRes = await investigateWanTunnels(
      client,
      makeRequest({ filter: { src: "10.255.1.11" } }),
      panOnlyConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(searchFn).not.toHaveBeenCalled();
    expect(panRes.verdictStatus).toBe("not_covered");
    expect(panRes.verdictStatus).not.toBe("ok");
    expect(panRes.verdictStatus).not.toBe("none_observed");
    expect(panRes.coverageStatus).toBe("not_covered");
    expect(panRes.verdict).toContain("PAN-OS VPN");
    expect(panRes.verdict).toContain("not covered");

    // Auto mode with src filter -> skips pan_vpn & fortigate_sdwan, downgrades healthy Catalyst row from ok to attention
    searchFn.mockClear();
    const autoConfig: ProtocolConfiguration = {
      profiles: [makeProfile({ index: "wan_all" })],
      fingerprint: "fp-wan-m3-auto",
    };
    const autoRes = await investigateWanTunnels(
      client,
      makeRequest({ filter: { src: "10.255.1.11" } }),
      autoConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(searchFn).toHaveBeenCalledTimes(2);
    const issuedSpls = searchFn.mock.calls.map((c) => c[0].search);
    expect(issuedSpls.some((s) => s.includes("pan:system"))).toBe(false);
    expect(issuedSpls.some((s) => s.includes("fortigate_event"))).toBe(false);
    expect(autoRes.rows).toHaveLength(1);
    expect(autoRes.verdictStatus).not.toBe("ok");
    expect(autoRes.verdictStatus).toBe("attention");
    expect(autoRes.verdict).toContain("PAN-OS VPN");
    expect(autoRes.verdict).toContain("FortiGate SD-WAN");
    expect(autoRes.verdict).toContain("not searched");
  });

  it("Low: accepts and normalizes ::ffff:a.b.c.d IPv4-mapped IPv6 literals", () => {
    const ev = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "edge-branch-01",
        sourcetype: "cisco:sdwan:tunnelhealth",
        site_id: "site-v6map",
        local_system_ip: "::ffff:10.255.1.11",
        remote_system_ip: "::ffff:10.255.0.1",
        color: "mpls",
        state: "up",
        loss_percentage: 0.1,
        latency: 20,
      },
      "catalyst_sdwan",
    );
    expect(ev?.localSystemIp).toBe("10.255.1.11");
    expect(ev?.remoteSystemIp).toBe("10.255.0.1");

    const merakiEv = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "meraki-ta",
        sourcetype: "meraki:devicesuplinkslossandlatency",
        networkId: "N_v6map",
        uplink: "wan1",
        ip: "::ffff:198.51.100.14",
        uplinks: [{ interface: "wan1", publicIp: "::ffff:192.0.2.55" }],
        lossPercent: 0.5,
        latencyMs: 30,
      },
      "meraki",
    );
    expect(merakiEv?.localSystemIp).toBe("192.0.2.55");
    expect(merakiEv?.remoteSystemIp).toBe("198.51.100.14");
  });
});

describe("degraded coverage, blocked/unavailable, and config recheck", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("never reports none_observed when blocked, unavailable, or capped with 0 events", async () => {
    const blockedRes = buildWanTunnelsAnalysis({
      events: [],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "blocked",
          detail: "Access denied",
        },
      ],
      capped: false,
    });
    expect(blockedRes.verdictStatus).toBe("unknown");
    expect(blockedRes.bannerState).toBe("blocked");
    expect(blockedRes.verdictStatus).not.toBe("none_observed");

    const unavailRes = buildWanTunnelsAnalysis({
      events: [],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-sdwan-dc1",
          state: "unavailable",
          detail: "Timed out",
        },
      ],
      capped: false,
    });
    expect(unavailRes.verdictStatus).toBe("unknown");
    expect(unavailRes.bannerState).toBe("unavailable");
    expect(unavailRes.verdictStatus).not.toBe("none_observed");

    // Multi-profile: one blocked + one complete-empty -> summarizeWanTunnels must return unknown
    const multiConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({ id: "p1", extra: { sourceKind: "catalyst_sdwan" } }),
        makeProfile({
          id: "p2",
          index: "meraki",
          extra: { sourceKind: "meraki" },
        }),
      ],
      fingerprint: "fp-wan-1",
    };
    const client: SearchClient = {
      search: vi
        .fn()
        .mockRejectedValueOnce(new SearchAccessDeniedError())
        .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
    };
    const sum = await summarizeWanTunnels(
      client,
      makeRequest(),
      multiConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(sum.status).toBe("unknown");
  });

  it("downgrades ok verdict to attention when another source is blocked or capped", async () => {
    const config: ProtocolConfiguration = {
      profiles: [
        makeProfile({ id: "p1", extra: { sourceKind: "catalyst_sdwan" } }),
        makeProfile({
          id: "p2",
          index: "meraki",
          extra: { sourceKind: "meraki" },
        }),
      ],
      fingerprint: "fp-wan-2",
    };
    const client: SearchClient = {
      search: vi
        .fn()
        .mockResolvedValueOnce({
          rows: [
            {
              _time: EARLIEST + 10,
              host: "edge-branch-01",
              sourcetype: "cisco:sdwan:tunnelhealth",
              site_id: "site-101",
              local_system_ip: "10.255.1.11",
              remote_system_ip: "10.255.0.1",
              color: "mpls",
              tunnel_name: "dc1-mpls",
              state: "up",
              loss_percentage: 0.1,
              latency: 20,
              jitter: 3,
            },
          ],
          warnings: [],
          errors: [],
        })
        .mockRejectedValueOnce(new SearchAccessDeniedError()),
    };

    const result = await investigateWanTunnels(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.verdictStatus).toBe("attention");
    expect(result.bannerState).toBe("partial");
    expect(result.verdict).toContain("capped, blocked, or unavailable");

    // Also verify rows exist + another source is unavailable -> verdictStatus must not be ok
    const makeUnavailClient = (): SearchClient => ({
      search: vi
        .fn()
        .mockResolvedValueOnce({
          rows: [
            {
              _time: EARLIEST + 10,
              host: "edge-branch-01",
              sourcetype: "cisco:sdwan:tunnelhealth",
              site_id: "site-101",
              local_system_ip: "10.255.1.11",
              remote_system_ip: "10.255.0.1",
              color: "mpls",
              tunnel_name: "dc1-mpls",
              state: "up",
              loss_percentage: 0.1,
              latency: 20,
              jitter: 3,
            },
          ],
          warnings: [],
          errors: [],
        })
        .mockRejectedValueOnce(new Error("Splunk search timeout")),
    });
    const unavailResult = await investigateWanTunnels(
      makeUnavailClient(),
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(unavailResult.rows.length).toBeGreaterThan(0);
    expect(unavailResult.verdictStatus).not.toBe("ok");
    expect(unavailResult.verdictStatus).toBe("attention");
    expect(unavailResult.bannerState).toBe("partial");

    const unavailSummary = await summarizeWanTunnels(
      makeUnavailClient(),
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(unavailSummary.status).not.toBe("ok");
    expect(unavailSummary.status).toBe("attention");
  });

  it("discards results when adm_protocol_profiles fingerprint changes during investigation", async () => {
    vi.spyOn(
      protocolConfigClient,
      "readProtocolProfileDocument",
    ).mockResolvedValue({
      version: 1,
      profiles: [
        makeProfile({
          id: "wan-sdwan-dc1-updated",
          extra: { sourceKind: "catalyst_sdwan", lossWarnPct: 1 },
        }),
      ],
    });

    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "catalyst_sdwan" } })],
      fingerprint: "stale-wan-fingerprint",
    };
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "edge-branch-01",
            sourcetype: "cisco:sdwan:tunnelhealth",
            site_id: "site-101",
            color: "biz-internet",
            loss_percentage: 3.4,
            latency: 145,
          },
        ],
        warnings: [],
        errors: [],
      }),
    };

    const result = await investigateWanTunnels(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
    );
    expect(result.bannerState).toBe("stale_config");
    expect(result.coverageLabel).toBe("Stale config");
    expect(result.rows).toHaveLength(0);
  });

  it("documents Splunkbase 6302 and 4668 as UNQUALIFIED in FIELDS.md and operator guide", () => {
    const fieldsDoc = readFileSync(
      "fixtures/protocols/wan_tunnels/FIELDS.md",
      "utf8",
    );
    expect(fieldsDoc).toContain("6302");
    expect(fieldsDoc).toContain("4668");
    expect(fieldsDoc.toLowerCase()).toContain("unqualified");

    const operatorDoc = readFileSync(
      "docs/operators/protocol-wan-tunnels.md",
      "utf8",
    );
    expect(operatorDoc).toContain("6302");
    expect(operatorDoc).toContain("4668");
    expect(operatorDoc.toLowerCase()).toContain("unqualified");
  });
});

describe("reviewer fixes: per-device flap delta with resets, Meraki raw filters & ip dst, unqualified verdict cap, capped KPIs", () => {
  it("groups flap counter deltas per device and treats decreases as counter resets (adding post-reset count)", () => {
    // Device A: 10 -> 12 (+2) -> reset to 2 (+2) -> 5 (+3) => +7
    // Device B: 100 -> 102 (+2) => +2
    // Total across both devices = 9
    const devAEvents = [
      { offset: 0, flap_count: 10 },
      { offset: 60, flap_count: 12 },
      { offset: 120, flap_count: 2 },
      { offset: 180, flap_count: 5 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-01",
          local_system_ip: "10.255.1.1",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-ha",
          color: "mpls",
          tunnel_name: "ha-mpls",
          state: "up",
          loss_percentage: 0.1,
          latency: 20,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));

    const devBEvents = [
      { offset: 30, flap_count: 100 },
      { offset: 90, flap_count: 102 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-02",
          local_system_ip: "10.255.1.2",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-ha",
          color: "mpls",
          tunnel_name: "ha-mpls",
          state: "up",
          loss_percentage: 0.1,
          latency: 20,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));

    const analysis = buildWanTunnelsAnalysis({
      events: [...devAEvents, ...devBEvents],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-ha",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.rows).toHaveLength(1);
    expect(analysis.rows[0].flapCount).toBe(9);
    expect(analysis.kpis.find((k) => k.id === "tunnel-flaps")?.value).toBe("9");
  });

  it("keys WAN counter series by remoteSystemIp and sourcetype and preserves first-sample and reset-to-zero behavior", () => {
    const thresholds = resolveWanTunnelsThresholds();
    // Interleaved peers on same device+localSystemIp must not cross-reset
    const peerA = [
      { offset: 0, flap_count: 10 },
      { offset: 40, flap_count: 11 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-01",
          local_system_ip: "10.255.1.1",
          remote_system_ip: "10.255.0.10",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-peer-split",
          color: "mpls",
          tunnel_name: "shared-tunnel",
          state: "up",
          loss_percentage: 0.1,
          latency: 15,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));
    const peerB = [
      { offset: 20, flap_count: 50 },
      { offset: 60, flap_count: 51 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-branch-01",
          local_system_ip: "10.255.1.1",
          remote_system_ip: "10.255.0.20",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-peer-split",
          color: "mpls",
          tunnel_name: "shared-tunnel",
          state: "up",
          loss_percentage: 0.1,
          latency: 15,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));

    const peerAnalysis = buildWanTunnelsAnalysis({
      events: [...peerA, ...peerB],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-cat",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(peerAnalysis.rows[0].flapCount).toBe(2);

    // Single non-zero sample keeps first-sample indeterminate behavior (undefined, not 4);
    // reset-to-zero + subsequent increase (10 -> 0 -> 3) yields 0 + 3 = 3
    const singleSample = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "edge-single",
        local_system_ip: "10.255.2.1",
        remote_system_ip: "10.255.0.30",
        sourcetype: "cisco:sdwan:tunnelhealth",
        site_id: "site-single",
        color: "biz-internet",
        tunnel_name: "single-tun",
        state: "up",
        loss_percentage: 0.1,
        latency: 15,
        flap_count: 4,
      },
      "catalyst_sdwan",
    )!;
    const singleAnalysis = buildWanTunnelsAnalysis({
      events: [{ event: singleSample, indexName: "cisco_sdwan" }],
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-cat",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(singleAnalysis.rows[0].flapCount).toBeUndefined();

    const resetToZeroEvents = [
      { offset: 0, flap_count: 10 },
      { offset: 60, flap_count: 0 },
      { offset: 120, flap_count: 3 },
    ].map(({ offset, flap_count }) => ({
      event: normalizeWanTunnelsRow(
        {
          _time: EARLIEST + offset,
          host: "edge-reset-zero",
          local_system_ip: "10.255.3.1",
          remote_system_ip: "10.255.0.40",
          sourcetype: "cisco:sdwan:tunnelhealth",
          site_id: "site-reset-zero",
          color: "mpls",
          tunnel_name: "reset-zero-tun",
          state: "up",
          loss_percentage: 0.1,
          latency: 15,
          flap_count,
        },
        "catalyst_sdwan",
      )!,
      indexName: "cisco_sdwan",
    }));
    const resetToZeroAnalysis = buildWanTunnelsAnalysis({
      events: resetToZeroEvents,
      thresholds,
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-cat",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(resetToZeroAnalysis.rows[0].flapCount).toBe(3);
  });

  it("filters Meraki SPL on raw field names with double-quoted brace paths and maps ip as destination", () => {
    const merakiSpl = buildMerakiWanSearch({
      index: "meraki",
      filter: {
        src: "192.0.2.55",
        dst: "198.51.100.14",
        iface: "wan1",
      },
      maxRows: 256,
    });
    const headIdx = merakiSpl.indexOf("| head ");
    const searchPart = merakiSpl.slice(0, headIdx);
    expect(searchPart).not.toContain('peer="198.51.100.14"');
    expect(searchPart).toContain('ip="198.51.100.14"');
    expect(searchPart).toContain(
      '"merakiVpnPeers{}.networkName"="198.51.100.14"',
    );
    expect(searchPart).toContain('"uplinks{}.publicIp"="192.0.2.55"');
    expect(searchPart).toContain('"uplinks{}.interface"="wan1"');
    expect(searchPart).not.toContain("'uplinks{}.interface'");
  });

  it("caps verdict at unknown for healthy unqualified-only Aruba results and labels capped KPIs as lower bounds", () => {
    const healthyAruba = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "ec-branch-01",
        sourcetype: "aruba:sdwan:tunnel",
        site: "site-ec-ok",
        device: "ec-branch-01",
        transport: "mpls",
        tunnel_name: "ec-mpls",
        state: "up",
        loss_pct: 0.1,
        latency_ms: 15,
        jitter_ms: 2,
      },
      "aruba_edgeconnect",
    )!;

    const unqualifiedOk = buildWanTunnelsAnalysis({
      events: [{ event: healthyAruba, indexName: "aruba_sdwan" }],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-ec",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(unqualifiedOk.verdictStatus).toBe("unknown");
    expect(unqualifiedOk.verdict.toLowerCase()).toContain("unqualified");

    const healthyCatalyst = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "edge-01",
        sourcetype: "cisco:sdwan:tunnelhealth",
        site_id: "site-ok",
        color: "mpls",
        tunnel_name: "ok-mpls",
        state: "up",
        loss_percentage: 0.2,
        latency: 20,
      },
      "catalyst_sdwan",
    )!;
    const cappedAnalysis = buildWanTunnelsAnalysis({
      events: [{ event: healthyCatalyst, indexName: "cisco_sdwan" }],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_wan_tunnels",
          profile: "wan-cat",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    const breachKpi = cappedAnalysis.kpis.find(
      (k) => k.id === "breached-tunnels",
    )!;
    expect(breachKpi.value).toBe("≥ 0");
    expect(breachKpi.status).toBe("unknown");
    expect(breachKpi.hint).toContain("lower bound");

    // Unqualified-only Aruba and capped healthy rows/cells/KPIs/coverage never show ok
    for (const kpi of unqualifiedOk.kpis) {
      expect(kpi.status).not.toBe("ok");
    }
    expect(unqualifiedOk.coverageStatus).toBe("unknown");
    expect(unqualifiedOk.rows[0].status).toBe("unknown");
    expect(unqualifiedOk.matrixCells[0].status).toBe("unknown");

    for (const kpi of cappedAnalysis.kpis) {
      expect(kpi.status).not.toBe("ok");
    }
    expect(cappedAnalysis.rows[0].status).toBe("unknown");
    expect(cappedAnalysis.matrixCells[0].status).toBe("unknown");
  });

  it("includes indexName in WAN row IDs and uses originating raw fields for Meraki and Catalyst raw-events URLs", () => {
    const catIpFallback = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "edge-ip-fallback",
        ip: "10.255.9.9",
        sourcetype: "cisco:sdwan:tunnelhealth",
        site_id: "site-ip",
        color: "mpls",
        tunnel_name: "tun-ip",
        state: "up",
        loss_percentage: 0.1,
        latency: 15,
      },
      "catalyst_sdwan",
    )!;
    expect(catIpFallback.localIpFields).toEqual(["ip", "ip-address"]);

    const idxAnalysis = buildWanTunnelsAnalysis({
      events: [
        { event: catIpFallback, indexName: "sdwan_east" },
        { event: catIpFallback, indexName: "sdwan_west" },
      ],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wan_tunnels", profile: "p1", state: "complete" },
        { source: "protocol_wan_tunnels", profile: "p2", state: "complete" },
      ],
      capped: false,
    });
    expect(idxAnalysis.rows).toHaveLength(2);
    expect(idxAnalysis.rows[0].id).not.toBe(idxAnalysis.rows[1].id);

    const catRow = idxAnalysis.rows[0];
    const catUrl = buildWanTunnelsRawEventsUrl({
      index: catRow.indexName,
      sourceFamily: catRow.sourceFamily,
      sourcetypes: catRow.sourcetypes,
      site: catRow.site,
      transport: catRow.transport,
      localSystemIp: catRow.localSystemIps[0],
      siteFields: catRow.siteFields,
      transportFields: catRow.transportFields,
      localIpFields: catRow.localIpFields,
      earliest: EARLIEST,
      latest: LATEST,
    });
    const catQ =
      new URL(catUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(catQ).toContain('(ip="10.255.9.9" OR "ip-address"="10.255.9.9")');
    expect(catQ).not.toContain('local_system_ip="10.255.9.9"');

    // Meraki site fell back to host and transport fell back to default "wan"
    const merakiDefault = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 10,
        host: "mx-branch-host",
        sourcetype: "meraki:applianceuplinksstatuses",
        deviceSerial: "Q2QN-1234",
        lossPercent: 0.2,
        latencyMs: 12,
      },
      "meraki",
    )!;
    const merakiAnalysis = buildWanTunnelsAnalysis({
      events: [{ event: merakiDefault, indexName: "meraki_idx" }],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wan_tunnels", profile: "p-m", state: "complete" },
      ],
      capped: false,
    });
    const merakiRow = merakiAnalysis.rows[0];
    const merakiUrl = buildWanTunnelsRawEventsUrl({
      index: merakiRow.indexName,
      sourceFamily: merakiRow.sourceFamily,
      sourcetypes: merakiRow.sourcetypes,
      site: merakiRow.site,
      transport: merakiRow.transport,
      siteFields: merakiRow.siteFields,
      transportFields: merakiRow.transportFields,
      earliest: EARLIEST,
      latest: LATEST,
    });
    const merakiQ =
      new URL(merakiUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(merakiQ).toContain('host="mx-branch-host"');
    expect(merakiQ).not.toContain('networkName="mx-branch-host"');
    expect(merakiQ).not.toContain('uplink="wan"');

    // Meraki transport derived from senderUplink uses senderUplink, not uplink=
    const merakiSenderUplink = normalizeWanTunnelsRow(
      {
        _time: EARLIEST + 20,
        host: "mx-vpn-host",
        sourcetype: "meraki:appliancesdwanstatistics",
        networkName: "hq-branch",
        merakiVpnPeers: [
          {
            networkName: "hub-01",
            jitterSummaries: [{ avgJitter: 2, senderUplink: "wan2" }],
            lossPercentageSummaries: [{ avgLossPercentage: 0.5 }],
          },
        ],
      },
      "meraki",
    )!;
    const senderAnalysis = buildWanTunnelsAnalysis({
      events: [{ event: merakiSenderUplink, indexName: "meraki_idx" }],
      thresholds: resolveWanTunnelsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_wan_tunnels", profile: "p-m2", state: "complete" },
      ],
      capped: false,
    });
    const senderRow = senderAnalysis.rows[0];
    const senderUrl = buildWanTunnelsRawEventsUrl({
      index: senderRow.indexName,
      sourceFamily: senderRow.sourceFamily,
      sourcetypes: senderRow.sourcetypes,
      site: senderRow.site,
      transport: senderRow.transport,
      siteFields: senderRow.siteFields,
      transportFields: senderRow.transportFields,
      earliest: EARLIEST,
      latest: LATEST,
    });
    const senderQ =
      new URL(senderUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(senderQ).toContain(
      '"merakiVpnPeers{}.jitterSummaries{}.senderUplink"="wan2"',
    );
    expect(senderQ).not.toContain('uplink="wan2"');
  });
});
