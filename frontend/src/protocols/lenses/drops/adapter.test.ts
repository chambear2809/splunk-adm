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
  buildDropsAciSearch,
  buildDropsAnalysis,
  buildDropsCheckpointSearch,
  buildDropsCloudflareWafSearch,
  buildDropsFirewallSearch,
  buildDropsFortigateSearch,
  buildDropsFtdSearch,
  buildDropsHubbleSearch,
  buildDropsJuniperSrxSearch,
  buildDropsMcdSearch,
  buildDropsNdSearch,
  buildDropsNsxDfwSearch,
  buildDropsPanosSearch,
  buildDropsRawEventsUrl,
  CHECKPOINT_SOURCETYPES,
  CLOUDFLARE_WAF_SOURCETYPES,
  ENFORCER_LABELS,
  FORTIGATE_SOURCETYPES,
  investigateDrops,
  JUNIPER_SRX_SOURCETYPES,
  makeDropRowId,
  MCD_SOURCETYPES,
  normalizeDropsRow,
  NSX_DFW_SOURCETYPES,
  PANOS_SOURCETYPES,
  resolveDropsThresholds,
  shortenDeviceLabel,
  summarizeDrops,
  validateDropsExtra,
  type DropsEnforcerKind,
  type DropsSourceKind,
} from "./index";

const EARLIEST = 1791373700;
const LATEST = 1791374500;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "drops-dc1",
    source: "protocol_drops",
    lens: "drops",
    scope: "prod:dc1",
    index: "cisco_secure_fw",
    observer: "ftd-edge",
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
    lens: "drops",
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

describe("validateDropsExtra", () => {
  it("accepts valid configuration and rejects unknown keys or out-of-range values", () => {
    expect(validateDropsExtra(undefined)).toBeUndefined();
    expect(
      validateDropsExtra({
        sourceKind: "ftd",
        sourcetype: "cisco:sfw:estreamer",
        dropWarnCount: 5,
      }),
    ).toEqual({
      sourceKind: "ftd",
      sourcetype: "cisco:sfw:estreamer",
      dropWarnCount: 5,
    });

    expect(() => validateDropsExtra({ unknownKey: true })).toThrow(
      /Unsupported drops profile extra configuration key/,
    );
    expect(() =>
      validateDropsExtra({ sourceKind: "netflow" as never }),
    ).toThrow(/drops extra\.sourceKind/);
    expect(() => validateDropsExtra({ sourcetype: "bad sourcetype!" })).toThrow(
      /drops extra\.sourcetype/,
    );
    expect(() => validateDropsExtra({ dropWarnCount: 0 })).toThrow(
      /drops extra\.dropWarnCount/,
    );
    expect(() => validateDropsExtra({ dropWarnCount: 1.5 })).toThrow(
      /drops extra\.dropWarnCount/,
    );
  });
});

describe("drops SPL builders and allowlist safety", () => {
  it("emits | head before | table, unquoted dotted flow.verdict, and passes sensitive-field checks", () => {
    const ftdSpl = buildDropsFtdSearch({
      index: "cisco_secure_fw",
      filter: { src: "10.30.40.25", dst: "10.20.30.40", device: "ftd-edge" },
      maxRows: 256,
    });
    const hubbleSpl = buildDropsHubbleSearch({
      index: "cilium_hubble",
      filter: { src: "10.42.0.15", dst: "10.96.12.40", device: "k8s-node-b" },
      maxRows: 256,
    });
    const ndSpl = buildDropsNdSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    const aciSpl = buildDropsAciSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    const fwSpl = buildDropsFirewallSearch({
      index: "pan",
      sourcetype: "pan:traffic",
      maxRows: 256,
    });

    for (const spl of [ftdSpl, hubbleSpl, ndSpl, aciSpl, fwSpl]) {
      assertNoForbiddenFieldsInSpl("drops", spl);
      const headIdx = spl.indexOf("| head 257");
      const tableIdx = spl.indexOf("| table ");
      expect(headIdx).toBeGreaterThan(0);
      expect(tableIdx).toBeGreaterThan(headIdx);
      expect(spl).not.toContain("_raw");
    }

    // Hubble base search must never quote dotted field names and must run | spath after | head
    expect(hubbleSpl).toContain('flow.verdict="DROPPED"');
    expect(hubbleSpl).not.toContain('"flow.verdict"');
    expect(hubbleSpl).not.toContain('"flow.IP.source"');
    expect(hubbleSpl.indexOf("| spath")).toBeGreaterThan(
      hubbleSpl.indexOf("| head 257"),
    );

    // ND | spath must follow | head
    expect(ndSpl.indexOf("| spath")).toBeGreaterThan(
      ndSpl.indexOf("| head 257"),
    );

    // Raw events URL quotes values with literal()
    const rawUrl = buildDropsRawEventsUrl({
      index: "cilium_hubble",
      enforcerKind: "hubble",
      sourcetypes: ["cilium:hubble:flow"],
      srcIp: "10.42.0.15",
      destIp: "10.96.12.40",
      earliest: EARLIEST,
      latest: LATEST,
    });
    expect(rawUrl).toMatch(/^\/app\/splunk_adm\/search\?/);
    expect(decodeURIComponent(rawUrl)).toContain('flow.verdict="DROPPED"');
    expect(decodeURIComponent(rawUrl)).toContain("index=cilium_hubble");
  });

  it("strips forbidden sensitive fields and unexpected keys via projectRowToLensAllowlist", () => {
    const projected = projectRowToLensAllowlist("drops", {
      _time: EARLIEST + 10,
      host: "pa-fw-01",
      sourcetype: "pan:traffic",
      src_ip: "10.20.1.15",
      dest_ip: "192.0.2.44",
      action: "deny",
      rule_name: "block-rdp",
      cookie: "secret-session",
      password: "secret",
      user_id: "alice",
      _raw: "raw-line",
    });
    expect(projected).not.toHaveProperty("cookie");
    expect(projected).not.toHaveProperty("password");
    expect(projected).not.toHaveProperty("user_id");
    expect(projected).not.toHaveProperty("_raw");
    expect(
      Object.keys(projected).every((k) =>
        LENS_FIELD_ALLOWLISTS.drops.includes(k),
      ),
    ).toBe(true);
  });
});

describe("drops normalizers and aggregation", () => {
  it("normalizes FTD eStreamer Block/Drop/Reset and ignores Allow", () => {
    const events = loadNdjsonEvents("fixtures/protocols/drops/ftd_drops.ndjson")
      .map((r) => normalizeDropsRow(r, "ftd"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    expect(events).toHaveLength(2);
    expect(events[0].enforcerLabel).toBe("FTD");
    expect(events[0].nativeReason).toBe("Block with reset (block-win-to-db)");
    expect(events[0].serviceLabel).toBe("TCP/5432");
    expect(events[0].packets).toBe(3);
    expect(events[0].bytes).toBe(180);
    expect(events[1].nativeReason).toBe("Drop (deny-ext-ssh)");
  });

  it("normalizes Cilium Hubble nested flow.* drops and ignores FORWARDED", () => {
    const events = loadNdjsonEvents(
      "fixtures/protocols/drops/hubble_drops.ndjson",
    )
      .map((r) => normalizeDropsRow(r, "hubble"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    expect(events).toHaveLength(2);
    expect(events[0].enforcerLabel).toBe("Hubble");
    expect(events[0].nativeReason).toBe("POLICY_DENIED");
    expect(events[0].attributed).toBe(true);
    expect(events[0].srcPodLabel).toBe("shop/web-1");
    expect(events[0].destPodLabel).toBe("payments/ledger-api-1");
    expect(events[0].device).toBe("k8s-node-b");

    // Also handles flat projected fields returned from | spath | table
    const flat = normalizeDropsRow(
      {
        _time: EARLIEST + 20,
        host: "k8s-node-b",
        sourcetype: "cilium:hubble:flow",
        verdict: "DROPPED",
        drop_reason_desc: "POLICY_DENIED",
        src_ip: "10.42.0.15",
        dest_ip: "10.96.12.40",
        dest_port: "8080",
        transport: "TCP",
        src_namespace: "shop",
        src_pod: "web-1",
        dest_namespace: "payments",
        dest_pod: "ledger-api-1",
        node: "prod-k8s/k8s-node-b",
      },
      "hubble",
    );
    expect(flat?.serviceLabel).toBe("TCP/8080");
    expect(flat?.device).toBe("k8s-node-b");
  });

  it("normalizes ND drops (attributed and unattributed) and deduplicates ACI acllogDropL3Pkt repolls", () => {
    const rawRows = loadNdjsonEvents(
      "fixtures/protocols/drops/nd_aci_drops.ndjson",
    );
    const events = rawRows
      .map((r) => normalizeDropsRow(r))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));

    // 2 ND rows + 2 duplicate acllogDropL3Pkt rows + 1 ACI syslog row = 5 before dedup
    expect(events).toHaveLength(5);

    const analysis = buildDropsAnalysis({
      events: events.map((event) => ({ event, indexName: "cisco_dc" })),
      thresholds: resolveDropsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_drops", profile: "drops-dc", state: "complete" },
      ],
      capped: false,
    });

    // Duplicate acllogDropL3Pkt DN collapsed to 1 -> 4 distinct tuples (3 attributed, 1 unattributed ND)
    expect(analysis.rows).toHaveLength(4);
    const aciClassRow = analysis.rows.find(
      (r) => r.enforcerKind === "aci" && r.srcIp === "10.30.40.25",
    );
    expect(aciClassRow?.eventCount).toBe(1);
    expect(aciClassRow?.primaryReason).toBe("acllogDropL3Pkt");

    const ndUnattributed = analysis.rows.find(
      (r) => r.enforcerKind === "nd" && r.srcIp === "10.42.0.25",
    );
    expect(ndUnattributed?.attributed).toBe(false);
    expect(analysis.verdict).toContain("3 of 4 blocked flows attributed");
    expect(analysis.verdict).toContain("(1 unattributed)");
  });

  it("normalizes generic firewall and cloud flow-log denies (PAN-OS, FortiGate, GCP)", () => {
    const pan = normalizeDropsRow(
      {
        _time: EARLIEST + 10,
        host: "pa-fw-01",
        sourcetype: "pan:traffic",
        src_ip: "10.20.1.15",
        dest_ip: "192.0.2.44",
        src_port: 51520,
        dest_port: 3389,
        transport: "tcp",
        action: "deny",
        reason: "policy-deny",
        rule_name: "block-rdp",
        packets: 1,
        bytes: 74,
        device: "pa-fw-01",
      },
      "firewall",
    );
    expect(pan?.enforcerLabel).toBe("Firewall");
    expect(pan?.nativeReason).toBe("deny · block-rdp (policy-deny)");
    expect(pan?.attributed).toBe(true);

    const gcp = normalizeDropsRow(
      {
        _time: EARLIEST + 20,
        host: "gcp-ta-hf",
        sourcetype: "google:gcp:compute:vpc_flows",
        src_ip: "192.0.2.10",
        dest_ip: "10.40.1.15",
        dest_port: 22,
        transport: "TCP",
        action: "DROPPED",
        reason: "FIREWALL_DENY",
        packets: 2,
        bytes: 120,
      },
      "firewall",
    );
    expect(gcp?.nativeReason).toBe("DROPPED (FIREWALL_DENY)");

    const unattributedFw = normalizeDropsRow(
      {
        _time: EARLIEST + 30,
        sourcetype: "custom:fw",
        src_ip: "192.0.2.99",
        dest_ip: "10.40.1.15",
        action: "reject",
        exporter_ip: "192.0.2.254",
      },
      "firewall",
    );
    expect(unattributedFw?.attributed).toBe(false);
    expect(unattributedFw?.device).toBe("192.0.2.254");
  });

  it("keeps IPv4 and IPv6 intact in shortenDeviceLabel and enforces safe row IDs", () => {
    expect(shortenDeviceLabel("192.0.2.60")).toBe("192.0.2.60");
    expect(shortenDeviceLabel("2001:db8::1")).toBe("2001:db8::1");
    expect(shortenDeviceLabel("ftd-edge.corp.example")).toBe("ftd-edge");

    const id = makeDropRowId(
      "0:0:0:0:0:FFFF:0A2A:0014",
      "10.20.30.40",
      "nd",
      "tcp_5432",
    );
    expect(id).toMatch(/^[A-Za-z0-9._:/-]{1,128}$/);
    expect(id).not.toContain("->");
    expect(id).toContain("__");
  });
});

describe("degraded coverage, capped-empty, and config recheck", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("treats capped-empty searches as unknown/partial (never none_observed)", () => {
    const analysis = buildDropsAnalysis({
      events: [],
      thresholds: resolveDropsThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_drops",
          profile: "drops-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    expect(analysis.verdictStatus).toBe("unknown");
    expect(analysis.coverageStatus).toBe("unknown");
    expect(analysis.bannerState).toBe("partial");
    expect(analysis.verdictStatus).not.toBe("none_observed");
  });

  it("downgrades degraded/capped summaries in summarizeDrops (ok->attention, none_observed->unknown)", async () => {
    const config: ProtocolConfiguration = {
      profiles: [
        makeProfile({
          extra: { sourceKind: "ftd", dropWarnCount: 10 },
        }),
      ],
      fingerprint: "fp-drops-1",
    };

    // Case 1: 1 drop event below dropWarnCount=10 -> ok in analysis, but capped/truncated -> downgraded to attention
    const cappedOkClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "192.0.2.70",
            sourcetype: "cisco:sfw:estreamer",
            InitiatorIP: "10.30.40.25",
            ResponderIP: "10.20.30.40",
            ResponderPort: 5432,
            Protocol: "TCP",
            AC_RuleAction: "Block",
            Device: "ftd-edge",
          },
        ],
        truncated: true,
        warnings: [],
        errors: [],
      }),
    };
    const sum1 = await summarizeDrops(
      cappedOkClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(sum1.capped).toBe(true);
    expect(sum1.status).toBe("attention");

    // Case 2: 0 events with one blocked outcome -> none_observed must never occur; unknown
    const multiConfig: ProtocolConfiguration = {
      profiles: [
        makeProfile({ id: "p1", extra: { sourceKind: "ftd" } }),
        makeProfile({
          id: "p2",
          index: "cilium_hubble",
          extra: { sourceKind: "hubble" },
        }),
      ],
      fingerprint: "fp-drops-2",
    };
    const blockedClient: SearchClient = {
      search: vi
        .fn()
        .mockRejectedValueOnce(new SearchAccessDeniedError())
        .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] }),
    };
    const sum2 = await summarizeDrops(
      blockedClient,
      makeRequest(),
      multiConfig,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(sum2.status).toBe("unknown");
  });

  it("discards results when adm_protocol_profiles fingerprint changes during investigation", async () => {
    vi.spyOn(
      protocolConfigClient,
      "readProtocolProfileDocument",
    ).mockResolvedValue({
      version: 1,
      profiles: [
        makeProfile({
          id: "drops-dc1-updated",
          extra: { sourceKind: "ftd", dropWarnCount: 2 },
        }),
      ],
    });

    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "ftd" } })],
      fingerprint: "stale-fingerprint",
    };
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 10,
            host: "192.0.2.70",
            sourcetype: "cisco:sfw:estreamer",
            InitiatorIP: "10.30.40.25",
            ResponderIP: "10.20.30.40",
            ResponderPort: 5432,
            Protocol: "TCP",
            AC_RuleAction: "Block with reset",
            AccessControlRuleName: "block-win-to-db",
            Device: "ftd-edge",
          },
        ],
        warnings: [],
        errors: [],
      }),
    };

    const result = await investigateDrops(
      client,
      makeRequest(),
      config,
      new AbortController().signal,
    );
    expect(result.bannerState).toBe("stale_config");
    expect(result.coverageLabel).toBe("Stale config");
    expect(result.rows).toHaveLength(0);
  });

  it("queries Nexus Dashboard JSON array brace fields before | head with no post-head | where", () => {
    const ndSpl = buildDropsNdSearch({
      index: "cisco_dc",
      filter: { src: "10.10.20.11", dst: "10.10.30.22", device: "leaf2" },
      maxRows: 256,
    });
    expect(ndSpl).toContain("stats{}.dropPktCount>0");
    expect(ndSpl).toContain("stats{}.dropReasons{}=*");
    expect(ndSpl).toContain('stats{}.nodeNames{}="leaf2"');
    expect(ndSpl).not.toContain("stats.dropPktCount");
    expect(ndSpl).not.toContain("stats.nodeNames=");
    expect(ndSpl).not.toContain("| where ");

    const rawUrl = buildDropsRawEventsUrl({
      index: "cisco_dc",
      enforcerKind: "nd",
      sourcetypes: ["cisco:dc:nd:flows"],
      srcIp: "10.10.20.11",
      destIp: "10.10.30.22",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const decoded = decodeURIComponent(rawUrl);
    expect(decoded).toContain("stats{}.dropPktCount>0");
    expect(decoded).toContain("stats{}.dropReasons{}=*");
  });

  it("projects multivalue dropPktCount and prefers dropping node in ND SPL and normalization", async () => {
    const ndSpl = buildDropsNdSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    assertNoForbiddenFieldsInSpl("drops", ndSpl);
    expect(ndSpl).not.toContain("mvindex(nd_drop_pkt, 0)");
    expect(ndSpl).not.toContain("mvindex(nd_nodes, 0)");
    expect(ndSpl).toContain("| spath path=stats{} output=nd_stats");
    expect(ndSpl).toContain("nd_drop_nodes=");
    expect(ndSpl).toContain(
      "dropPktCount=coalesce(dropPktCount, nd_drop_pkt, 'stats{}.dropPktCount')",
    );
    expect(ndSpl).toContain(
      "node=coalesce(node, nd_drop_nodes, nd_nodes, 'stats{}.nodeNames{}')",
    );

    // Projected Splunk row: stats[0].dropPktCount=0 on leaf-101, stats[1].dropPktCount=12 on leaf-102
    const projectedMultivalue = normalizeDropsRow(
      {
        _time: EARLIEST + 40,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:nd:flows",
        srcIp: "10.42.0.20",
        dstIp: "10.42.0.50",
        srcPort: 44100,
        dstPort: 9000,
        protocolName: "TCP",
        dropPktCount: ["0", "12"],
        dropReasons: "ACL_DROP",
        node: "leaf-102",
        fabricName: "dc1-vxlan",
      },
      "nd",
    );
    expect(projectedMultivalue).toBeDefined();
    expect(projectedMultivalue?.packets).toBe(12);
    expect(projectedMultivalue?.device).toBe("leaf-102");
    expect(projectedMultivalue?.nativeDetails).toContain("node: leaf-102");

    // Projected fallback when nd_nodes multivalue aligns with dropPktCount
    const alignedMultivalueFallback = normalizeDropsRow(
      {
        _time: EARLIEST + 45,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:nd:flows",
        srcIp: "10.42.0.21",
        dstIp: "10.42.0.51",
        dropPktCount: ["0", "12"],
        node: ["leaf-101", "leaf-102"],
      },
      "nd",
    );
    expect(alignedMultivalueFallback?.packets).toBe(12);
    expect(alignedMultivalueFallback?.device).toBe("leaf-102");

    // Raw stats[] array: drops only in second stats entry
    const rawMultiStats = normalizeDropsRow(
      {
        _time: EARLIEST + 50,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:nd:flows",
        srcIp: "10.42.0.22",
        dstIp: "10.42.0.52",
        dstPort: 8443,
        protocolName: "TCP",
        stats: [
          {
            nodeNames: ["leaf-101"],
            dropPktCount: 0,
            dropReasons: [],
          },
          {
            nodeNames: ["leaf-102"],
            dropPktCount: 12,
            dropReasons: ["ACL_DROP"],
          },
        ],
      },
      "nd",
    );
    expect(rawMultiStats?.packets).toBe(12);
    expect(rawMultiStats?.device).toBe("leaf-102");
    expect(rawMultiStats?.nativeReason).toBe("ACL_DROP");

    // Un-isolated fallback keeps first node and notes additional flow nodes
    const unisolatedNodes = normalizeDropsRow(
      {
        _time: EARLIEST + 55,
        host: "splunk-hf-01",
        sourcetype: "cisco:dc:nd:flows",
        srcIp: "10.42.0.23",
        dstIp: "10.42.0.53",
        dropPktCount: 12,
        stats: [{ nodeNames: ["leaf-101", "leaf-102"] }],
      },
      "nd",
    );
    expect(unisolatedNodes?.device).toBe("leaf-101");
    expect(
      unisolatedNodes?.nativeDetails.some(
        (d) =>
          d.includes("leaf-101") &&
          d.includes("leaf-102") &&
          d.includes("drop node not isolated"),
      ),
    ).toBe(true);

    // End-to-end investigateDrops with multivalue dropPktCount does not collapse to none_observed
    const ndClient: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: EARLIEST + 60,
            host: "splunk-hf-01",
            sourcetype: "cisco:dc:nd:flows",
            srcIp: "10.42.0.20",
            dstIp: "10.42.0.50",
            dstPort: 9000,
            protocolName: "TCP",
            dropPktCount: ["0", "12"],
            dropReasons: ["ACL_DROP"],
            node: "leaf-102",
          },
        ],
        warnings: [],
        errors: [],
      }),
    };
    const res = await investigateDrops(
      ndClient,
      makeRequest(),
      {
        profiles: [
          makeProfile({
            index: "cisco_dc",
            extra: { sourceKind: "nd" },
          }),
        ],
        fingerprint: "fp-drops-nd-mv",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.verdictStatus).toBe("attention");
    expect(res.rows).toHaveLength(1);
    expect(res.rows[0].packetCount).toBe(12);
    expect(res.rows[0].devices).toEqual(["leaf-102"]);
  });

  it("emits | dedup dn before | head only for the ACI acllogDropL3Pkt class branch", () => {
    const aciClassSpl = buildDropsAciSearch({
      index: "cisco_dc",
      sourcetype: "cisco:dc:aci:class",
      maxRows: 256,
    });
    assertNoForbiddenFieldsInSpl("drops", aciClassSpl);
    const dedupIdx = aciClassSpl.indexOf(
      "| dedup keepempty=true aci_class_key",
    );
    const headIdx = aciClassSpl.indexOf("| head 257");
    expect(dedupIdx).toBeGreaterThan(0);
    expect(headIdx).toBeGreaterThan(dedupIdx);

    const aciSyslogSpl = buildDropsAciSearch({
      index: "cisco_dc",
      sourcetype: "cisco:dc:aci:syslog",
      maxRows: 256,
    });
    expect(aciSyslogSpl).not.toContain("| dedup ");

    const aciCombinedSpl = buildDropsAciSearch({
      index: "cisco_dc",
      maxRows: 256,
    });
    expect(aciCombinedSpl).not.toContain("| dedup ");
  });

  it("bounds ACI class repolls by the native packet timestamp before dedup and cap", () => {
    const spl = buildDropsAciSearch({
      index: "cisco_dc",
      sourcetype: "cisco:dc:aci:class",
      maxRows: 256,
      earliest: 1796795000,
      latest: 1796795100,
    });
    const nativeTime = spl.indexOf(
      "aci_native_epoch=`adm_iso_time(timeStamp)`",
    );
    const where = spl.indexOf("aci_native_epoch>=1796795000");
    const dedup = spl.indexOf("| dedup keepempty=true aci_class_key");
    const head = spl.indexOf("| head 257");
    expect(nativeTime).toBeGreaterThan(0);
    expect(where).toBeGreaterThan(nativeTime);
    expect(dedup).toBeGreaterThan(where);
    expect(head).toBeGreaterThan(dedup);
    expect(spl).toContain("| eval _time=aci_native_epoch");

    const syslog = buildDropsAciSearch({
      index: "cisco_dc",
      sourcetype: "cisco:dc:aci:syslog",
      maxRows: 256,
      earliest: 1796795000,
      latest: 1796795100,
    });
    expect(syslog).not.toContain("aci_native_epoch");
  });

  it("filters the production default ACI profile's mixed class branch by native time", () => {
    const spl = buildDropsAciSearch({
      index: "cisco_aci",
      maxRows: 256,
      earliest: 1796795280,
      latest: 1796796180,
      filter: { src: "10.110.96.3" },
    });
    expect(spl).toContain("aci_is_class=if(");
    expect(spl).toContain("`adm_iso_time(timeStamp)`");
    expect(spl).toContain("aci_native_epoch>=1796795280");
    expect(spl).toContain("aci_native_epoch<1796796180");
    expect(spl).not.toContain("| dedup keepempty=true apic_host dn");
    expect(spl).toContain('srcIp="10.110.96.3"');
  });

  it("matches and normalizes Nexus Dashboard IPv4-mapped IPv6 endpoints", () => {
    const spl = buildDropsNdSearch({
      index: "cisco_dc",
      filter: { src: "10.42.0.20" },
      maxRows: 256,
    });
    expect(spl).toContain('srcIp="0:0:0:0:0:FFFF:0A2A:0014"');
    const ev = normalizeDropsRow(
      {
        _time: String(EARLIEST + 10),
        sourcetype: "cisco:dc:nd:flows",
        srcIp: "0:0:0:0:0:FFFF:0A2A:0014",
        dstIp: "10.42.0.40",
        dropPktCount: "3",
        node: "leaf-101",
      },
      "nd",
    );
    expect(ev?.srcIp).toBe("10.42.0.20");
    const url = decodeURIComponent(
      buildDropsRawEventsUrl({
        index: "cisco_dc",
        enforcerKind: "nd",
        sourcetypes: [],
        srcIp: "10.42.0.20",
        destIp: "10.42.0.40",
        earliest: EARLIEST,
        latest: LATEST,
      }).replace(/\+/g, " "),
    );
    expect(url).toContain('srcIp="0:0:0:0:0:FFFF:0A2A:0014"');
  });

  it("validates all new vendor sourceKind values and rejects unknown keys", () => {
    const newKinds: DropsSourceKind[] = [
      "juniper_srx",
      "checkpoint",
      "nsx_dfw",
      "panos",
      "fortigate",
      "cloudflare_waf",
      "mcd",
    ];
    for (const sourceKind of newKinds) {
      expect(validateDropsExtra({ sourceKind })).toEqual({ sourceKind });
    }
    expect(() => validateDropsExtra({ sourceKind: "palo_alto" })).toThrow();
    expect(() => validateDropsExtra({ unknownKey: true })).toThrow();
  });

  it("preserves exact native ENFORCER_LABELS for all 12 enforcers", () => {
    expect(ENFORCER_LABELS).toEqual({
      ftd: "FTD",
      hubble: "Hubble",
      nd: "Nexus Dashboard",
      aci: "ACI",
      juniper_srx: "Juniper SRX",
      checkpoint: "Check Point",
      nsx_dfw: "VMware NSX DFW",
      panos: "PAN-OS",
      fortigate: "FortiGate",
      cloudflare_waf: "Cloudflare",
      mcd: "Cisco Multicloud Defense",
      firewall: "Firewall",
    });
  });

  it("builds isolated, allowlist-bounded SPL for each new vendor without cross-vendor sourcetypes or http_url", () => {
    const builders: Array<{
      kind: DropsEnforcerKind;
      spl: string;
      ownSourcetypes: readonly string[];
      otherSourcetypes: readonly string[];
    }> = [
      {
        kind: "juniper_srx",
        spl: buildDropsJuniperSrxSearch({ index: "juniper", maxRows: 256 }),
        ownSourcetypes: JUNIPER_SRX_SOURCETYPES,
        otherSourcetypes: [
          ...CHECKPOINT_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
          "cisco:multicloud:defense",
        ],
      },
      {
        kind: "checkpoint",
        spl: buildDropsCheckpointSearch({ index: "checkpoint", maxRows: 256 }),
        ownSourcetypes: CHECKPOINT_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
        ],
      },
      {
        kind: "nsx_dfw",
        spl: buildDropsNsxDfwSearch({ index: "nsx", maxRows: 256 }),
        ownSourcetypes: NSX_DFW_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...CHECKPOINT_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
          "stream:netflow",
        ],
      },
      {
        kind: "panos",
        spl: buildDropsPanosSearch({ index: "pan", maxRows: 256 }),
        ownSourcetypes: PANOS_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...CHECKPOINT_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
        ],
      },
      {
        kind: "fortigate",
        spl: buildDropsFortigateSearch({ index: "fortigate", maxRows: 256 }),
        ownSourcetypes: FORTIGATE_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...CHECKPOINT_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
        ],
      },
      {
        kind: "cloudflare_waf",
        spl: buildDropsCloudflareWafSearch({
          index: "cloudflare",
          maxRows: 256,
        }),
        ownSourcetypes: CLOUDFLARE_WAF_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...CHECKPOINT_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          "cisco:multicloud:defense",
        ],
      },
      {
        kind: "mcd",
        spl: buildDropsMcdSearch({ index: "cisco_security", maxRows: 256 }),
        ownSourcetypes: MCD_SOURCETYPES,
        otherSourcetypes: [
          ...JUNIPER_SRX_SOURCETYPES,
          ...CHECKPOINT_SOURCETYPES,
          ...NSX_DFW_SOURCETYPES,
          ...PANOS_SOURCETYPES,
          ...FORTIGATE_SOURCETYPES,
          ...CLOUDFLARE_WAF_SOURCETYPES,
        ],
      },
    ];

    for (const entry of builders) {
      assertNoForbiddenFieldsInSpl("drops", entry.spl);
      const headIdx = entry.spl.indexOf("| head 257");
      const tableIdx = entry.spl.indexOf("| table ");
      expect(headIdx).toBeGreaterThan(0);
      expect(tableIdx).toBeGreaterThan(headIdx);
      expect(entry.ownSourcetypes.some((st) => entry.spl.includes(st))).toBe(
        true,
      );
      for (const foreign of entry.otherSourcetypes) {
        expect(entry.spl).not.toContain(foreign);
      }
      expect(entry.spl).not.toContain("http_url");
      expect(entry.spl).not.toContain("uri_query");
      expect(entry.spl).not.toContain("src_user");
      expect(entry.spl).not.toContain("dest_user");
    }

    // Verify Cloudflare SPL never includes http_url, url, or ClientRequestURI
    const cfSpl = buildDropsCloudflareWafSearch({
      index: "cloudflare",
      maxRows: 100,
    });
    expect(cfSpl).not.toMatch(/\bhttp_url\b/i);
    expect(cfSpl).not.toMatch(/\bClientRequestURI\b/i);
    expect(cfSpl).not.toMatch(/\burl\b/i);

    // Verify generic firewall SPL excludes all dedicated vendor sourcetypes when sourcetype is omitted
    const fwSpl = buildDropsFirewallSearch({ index: "netfw", maxRows: 256 });
    assertNoForbiddenFieldsInSpl("drops", fwSpl);
    expect(fwSpl).toContain('sourcetype!="pan:traffic"');
    expect(fwSpl).toContain('sourcetype!="fortigate_traffic"');
    expect(fwSpl).toContain('sourcetype!="juniper:junos:firewall"');
    expect(fwSpl).toContain('sourcetype!="cp_log"');
    expect(fwSpl).toContain('sourcetype!="vmware:nsx:dfw"');
    expect(fwSpl).toContain('sourcetype!="cloudflare:waf"');
    expect(fwSpl).toContain('sourcetype!="cisco:multicloud:defense:*"');
  });

  it("does not conflate PAN-OS and FortiGate action vocabularies or Juniper deny semantics", () => {
    const panSpl = buildDropsPanosSearch({ index: "pan", maxRows: 256 });
    expect(panSpl).toContain("reset-both");
    expect(panSpl).toContain("reset-client");
    expect(panSpl).toContain("reset-server");
    expect(panSpl).not.toContain("accept");
    expect(panSpl).not.toContain("timeout");

    const fgtSpl = buildDropsFortigateSearch({
      index: "fortigate",
      maxRows: 256,
    });
    expect(fgtSpl).toContain('action="deny"');
    expect(fgtSpl).not.toContain("reset-both");
    expect(fgtSpl).not.toContain("accept");
    expect(fgtSpl).not.toContain("timeout");
    expect(fgtSpl).not.toContain("close");
    expect(fgtSpl).not.toMatch(/\bmsg\b/);

    // FortiGate normalizer must reject PAN reset-both, accept, close, timeout, and drop
    expect(
      normalizeDropsRow(
        {
          _time: EARLIEST + 10,
          sourcetype: "fortigate_traffic",
          src_ip: "10.50.1.20",
          dest_ip: "198.51.100.90",
          action: "reset-both",
        },
        "fortigate",
      ),
    ).toBeUndefined();
    expect(
      normalizeDropsRow(
        {
          _time: EARLIEST + 10,
          sourcetype: "fortigate_traffic",
          src_ip: "10.50.1.20",
          dest_ip: "198.51.100.90",
          action: "timeout",
        },
        "fortigate",
      ),
    ).toBeUndefined();
    expect(
      normalizeDropsRow(
        {
          _time: EARLIEST + 10,
          sourcetype: "fortigate_traffic",
          src_ip: "10.50.1.20",
          dest_ip: "198.51.100.90",
          action: "close",
        },
        "fortigate",
      ),
    ).toBeUndefined();

    // PAN-OS normalizer must accept reset-both and reject FortiGate accept/close/timeout
    const panReset = normalizeDropsRow(
      {
        _time: EARLIEST + 10,
        sourcetype: "pan:traffic",
        src_ip: "10.20.1.16",
        dest_ip: "192.0.2.45",
        action: "reset-both",
        vsys: "vsys1",
        rule_name: "reset-tls",
      },
      "panos",
    );
    expect(panReset?.enforcerKind).toBe("panos");
    expect(panReset?.enforcerLabel).toBe("PAN-OS");
    expect(
      normalizeDropsRow(
        {
          _time: EARLIEST + 10,
          sourcetype: "pan:traffic",
          src_ip: "10.20.1.16",
          dest_ip: "192.0.2.45",
          action: "allow",
        },
        "panos",
      ),
    ).toBeUndefined();

    // Juniper SRX must not accept PAN reset-both
    expect(
      normalizeDropsRow(
        {
          _time: EARLIEST + 10,
          sourcetype: "juniper:junos:firewall",
          src_ip: "10.30.50.10",
          dest_ip: "10.20.30.40",
          action: "reset-both",
        },
        "juniper_srx",
      ),
    ).toBeUndefined();
  });

  it("normalizes all 7 new vendor fixtures into distinct native enforcer labels and ITEM_IDs", () => {
    const fixtureCases: Array<{
      path: string;
      indexName: string;
      expectedCount: number;
      expectedKind: DropsEnforcerKind;
      expectedLabel: string;
      expectedDetailFragment: string;
    }> = [
      {
        path: "fixtures/protocols/drops/juniper_srx_drops.ndjson",
        indexName: "juniper",
        expectedCount: 3,
        expectedKind: "juniper_srx",
        expectedLabel: "Juniper SRX",
        expectedDetailFragment: "policy_name: deny-east-west-db",
      },
      {
        path: "fixtures/protocols/drops/checkpoint_drops.ndjson",
        indexName: "checkpoint",
        expectedCount: 2,
        expectedKind: "checkpoint",
        expectedLabel: "Check Point",
        expectedDetailFragment: "layer_name: Network",
      },
      {
        path: "fixtures/protocols/drops/nsx_dfw_drops.ndjson",
        indexName: "nsx",
        expectedCount: 2,
        expectedKind: "nsx_dfw",
        expectedLabel: "VMware NSX DFW",
        expectedDetailFragment: "dfw_rule_id: 1042",
      },
    ];

    const allEvents: Array<{
      event: NonNullable<ReturnType<typeof normalizeDropsRow>>;
      indexName: string;
    }> = [];

    for (const c of fixtureCases) {
      const evs = loadNdjsonEvents(c.path)
        .map((r) => normalizeDropsRow(r))
        .filter((e): e is NonNullable<typeof e> => Boolean(e));
      expect(evs).toHaveLength(c.expectedCount);
      expect(evs[0].enforcerKind).toBe(c.expectedKind);
      expect(evs[0].enforcerLabel).toBe(c.expectedLabel);
      expect(
        evs[0].nativeDetails.some((d) => d.includes(c.expectedDetailFragment)),
      ).toBe(true);
      for (const event of evs) {
        allEvents.push({ event, indexName: c.indexName });
      }
    }

    // PAN-OS + FortiGate fixture
    const panFgtEvents = loadNdjsonEvents(
      "fixtures/protocols/drops/panos_fortigate_drops.ndjson",
    )
      .map((r) => normalizeDropsRow(r))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    expect(panFgtEvents).toHaveLength(4);
    expect(panFgtEvents.filter((e) => e.enforcerKind === "panos")).toHaveLength(
      2,
    );
    expect(
      panFgtEvents.filter((e) => e.enforcerKind === "fortigate"),
    ).toHaveLength(2);
    expect(
      panFgtEvents.find((e) => e.enforcerKind === "panos")?.enforcerLabel,
    ).toBe("PAN-OS");
    expect(
      panFgtEvents.find((e) => e.enforcerKind === "fortigate")?.enforcerLabel,
    ).toBe("FortiGate");
    for (const event of panFgtEvents) {
      allEvents.push({ event, indexName: "fw" });
    }

    // Cloudflare WAF + Cisco Multicloud Defense fixture
    const cfMcdEvents = loadNdjsonEvents(
      "fixtures/protocols/drops/cloudflare_mcd_drops.ndjson",
    )
      .map((r) => normalizeDropsRow(r))
      .filter((e): e is NonNullable<typeof e> => Boolean(e));
    expect(cfMcdEvents).toHaveLength(4);
    expect(
      cfMcdEvents.filter((e) => e.enforcerKind === "cloudflare_waf"),
    ).toHaveLength(2);
    expect(cfMcdEvents.filter((e) => e.enforcerKind === "mcd")).toHaveLength(2);
    expect(
      cfMcdEvents.find((e) => e.enforcerKind === "cloudflare_waf")
        ?.enforcerLabel,
    ).toBe("Cloudflare");
    expect(
      cfMcdEvents.find((e) => e.enforcerKind === "mcd")?.enforcerLabel,
    ).toBe("Cisco Multicloud Defense");
    for (const event of cfMcdEvents) {
      allEvents.push({ event, indexName: "edge" });
    }

    const analysis = buildDropsAnalysis({
      events: allEvents,
      thresholds: resolveDropsThresholds(makeProfile()),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        { source: "protocol_drops", profile: "drops-dc1", state: "complete" },
      ],
      capped: false,
    });

    const labels = new Set(analysis.rows.map((r) => r.enforcerLabel));
    expect(labels).toEqual(
      new Set([
        "Juniper SRX",
        "Check Point",
        "VMware NSX DFW",
        "PAN-OS",
        "FortiGate",
        "Cloudflare",
        "Cisco Multicloud Defense",
      ]),
    );
    for (const row of analysis.rows) {
      expect(row.id).toBe(
        makeDropRowId(row.srcIp, row.destIp, row.enforcerKind, row.serviceKey),
      );
      expect(row.id).toContain("__");
    }
  });

  it("dispatches only qualified kinds under sourceKind=auto and routes explicit sourcetypes", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };

    await investigateDrops(
      client,
      makeRequest(),
      {
        profiles: [makeProfile({ extra: { sourceKind: "auto" } })],
        fingerprint: "fp-drops-auto-all",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(5);
    const spls = search.mock.calls.map(
      (c) => (c[0] as { search: string }).search,
    );
    expect(spls.some((s) => s.includes("RT_FLOW_SESSION_DENY"))).toBe(false);
    expect(spls.some((s) => s.includes("WAFAction"))).toBe(false);
    expect(
      spls.some((s) => s.includes('sourcetype="cisco:multicloud:defense:*"')),
    ).toBe(false);

    // Explicit sourcetype under auto dispatches only that vendor's isolated builder
    search.mockClear();
    await investigateDrops(
      client,
      makeRequest(),
      {
        profiles: [
          makeProfile({
            index: "pan",
            extra: { sourceKind: "auto", sourcetype: "pan:traffic" },
          }),
        ],
        fingerprint: "fp-drops-auto-pan",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(1);
    const panCallSpl = (search.mock.calls[0][0] as { search: string }).search;
    expect(panCallSpl).toContain('sourcetype="pan:traffic"');
    expect(panCallSpl).toContain("reset-both");
  });

  it("never claims none_observed for an empty unqualified vendor-only drops search", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });
    const res = await investigateDrops(
      { search },
      makeRequest(),
      {
        profiles: [makeProfile({ extra: { sourceKind: "juniper_srx" } })],
        fingerprint: "fp-drops-juniper-empty",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(1);
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
  });

  it("prefixes drops KPI counts with >= and lower-bound hint when capped, and marks non-flagged KPIs/rows/cells unknown when capped or partial", () => {
    const ev = normalizeDropsRow(
      {
        _time: EARLIEST + 15,
        host: "192.0.2.70",
        sourcetype: "cisco:sfw:estreamer",
        InitiatorIP: "10.30.40.25",
        ResponderIP: "10.20.30.40",
        ResponderPort: 443,
        Protocol: "TCP",
        AC_RuleAction: "Block",
        AccessControlRuleName: "Deny-Web",
        InitiatorPackets: 12,
        Device: "ftd-edge",
      },
      "ftd",
    )!;

    const cappedAnalysis = buildDropsAnalysis({
      events: [{ event: ev, indexName: "cisco_secure_fw" }],
      thresholds: resolveDropsThresholds({
        ...makeProfile(),
        extra: { dropWarnCount: 10 },
      }),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_drops",
          profile: "drops-dc1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });

    expect(cappedAnalysis.rows[0]?.status).toBe("unknown");
    expect(cappedAnalysis.matrixCells[0]?.status).toBe("unknown");

    const dropEventsKpi = cappedAnalysis.kpis.find(
      (k) => k.id === "drop-events",
    )!;
    const blockedPairsKpi = cappedAnalysis.kpis.find(
      (k) => k.id === "blocked-pairs",
    )!;
    const topEnforcerKpi = cappedAnalysis.kpis.find(
      (k) => k.id === "top-enforcer",
    )!;
    const droppedPacketsKpi = cappedAnalysis.kpis.find(
      (k) => k.id === "dropped-packets",
    )!;

    expect(dropEventsKpi.value).toBe("≥ 1");
    expect(dropEventsKpi.status).toBe("unknown");
    expect(dropEventsKpi.hint).toContain("(lower bound; sample capped)");

    expect(blockedPairsKpi.value).toBe("≥ 1");
    expect(blockedPairsKpi.status).toBe("unknown");
    expect(blockedPairsKpi.hint).toContain("(lower bound; sample capped)");

    expect(topEnforcerKpi.unit).toBe("≥ 1 drop");
    expect(topEnforcerKpi.status).toBe("unknown");
    expect(topEnforcerKpi.hint).toContain("(lower bound; sample capped)");

    expect(droppedPacketsKpi.value).toBe("≥ 12");
    expect(droppedPacketsKpi.status).toBe("unknown");
    expect(droppedPacketsKpi.hint).toContain("(lower bound; sample capped)");
  });
});
