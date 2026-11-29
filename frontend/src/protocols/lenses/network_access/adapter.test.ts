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
import { readProtocolConfiguration } from "../../shared/runner";
import {
  buildNetworkAccessAnalysis,
  buildNetworkAccessMonitoringSearch,
  buildNetworkAccessRawEventsUrl,
  buildNetworkAccessRowExpansionSearch,
  buildNetworkAccessSyslogSearch,
  fetchNetworkAccessRowExpansion,
  investigateNetworkAccess,
  makeNetworkAccessRowId,
  NETWORK_ACCESS_EXPANSION_FIELDS,
  NETWORK_ACCESS_OVERVIEW_FIELDS,
  normalizeNetworkAccessRow,
  resolveNetworkAccessThresholds,
  summarizeNetworkAccess,
  validateNetworkAccessExtra,
} from "./index";

const EARLIEST = 1732752000;
const LATEST = 1732752600;
const ITEM_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "na-campus-1",
    source: "protocol_network_access",
    lens: "network_access",
    scope: "prod:campus",
    index: "netauth",
    observer: "sc4s-01",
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
    lens: "network_access",
    scope: "prod:campus",
    earliest: EARLIEST,
    latest: LATEST,
    ...overrides,
  };
}

function loadRawNdjson(relPath: string): Record<string, unknown>[] {
  return readFileSync(relPath, "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("validateNetworkAccessExtra", () => {
  it("accepts valid sourceKind and failWarnCount and rejects unknown keys or out-of-range values", () => {
    expect(validateNetworkAccessExtra(undefined)).toBeUndefined();
    expect(
      validateNetworkAccessExtra({
        sourceKind: "auto",
        failWarnCount: 1,
      }),
    ).toEqual({
      sourceKind: "auto",
      failWarnCount: 1,
    });
    expect(
      validateNetworkAccessExtra({
        sourceKind: "ise_syslog",
        failWarnCount: 100_000,
      }),
    ).toEqual({
      sourceKind: "ise_syslog",
      failWarnCount: 100_000,
    });
    expect(
      validateNetworkAccessExtra({
        sourceKind: "ise_monitoring",
      }),
    ).toEqual({
      sourceKind: "ise_monitoring",
    });

    expect(() => validateNetworkAccessExtra({ unknownFlag: true })).toThrow(
      /Unsupported network_access profile extra configuration key/,
    );
    expect(() =>
      validateNetworkAccessExtra({ sourcetype: "cisco:ise:syslog" }),
    ).toThrow(/Unsupported network_access profile extra configuration key/);
    expect(() =>
      validateNetworkAccessExtra({ sourceKind: "ise_guest" as never }),
    ).toThrow(/network_access extra\.sourceKind/);
    expect(() => validateNetworkAccessExtra({ failWarnCount: 0 })).toThrow(
      /network_access extra\.failWarnCount/,
    );
    expect(() =>
      validateNetworkAccessExtra({ failWarnCount: 100_001 }),
    ).toThrow(/network_access extra\.failWarnCount/);
    expect(() => validateNetworkAccessExtra({ failWarnCount: 2.5 })).toThrow(
      /network_access extra\.failWarnCount/,
    );
  });
});

describe("SPL safety, head-before-table, and overview privacy boundary", () => {
  it("builds Overview SPL with cisco:ise:syslog, head-before-table, NO identity fields, and passes assertNoForbiddenFieldsInSpl", () => {
    const syslogSpl = buildNetworkAccessSyslogSearch({
      index: "netauth",
      maxRows: 256,
    });
    expect(syslogSpl).toContain('sourcetype="cisco:ise:syslog"');
    const headIdx = syslogSpl.indexOf("| head 257");
    const tableIdx = syslogSpl.indexOf("| table ");
    expect(headIdx).toBeGreaterThan(0);
    expect(tableIdx).toBeGreaterThan(headIdx);
    expect(syslogSpl).not.toMatch(
      /user_name|src_mac|UserName|User-Name|x_user|src_user|calling_station_id|src_ip/i,
    );
    assertNoForbiddenFieldsInSpl("network_access", syslogSpl);

    const monitoringSpl = buildNetworkAccessMonitoringSearch({
      index: "netauth",
      maxRows: 256,
    });
    expect(monitoringSpl).toContain('sourcetype="cisco:ise:monitoring"');
    const monHeadIdx = monitoringSpl.indexOf("| head 257");
    const monTableIdx = monitoringSpl.indexOf("| table ");
    expect(monHeadIdx).toBeGreaterThan(0);
    expect(monTableIdx).toBeGreaterThan(monHeadIdx);
    expect(monitoringSpl).not.toMatch(
      /user_name|src_mac|UserName|User-Name|x_user|src_user|calling_station_id|src_ip/i,
    );
    assertNoForbiddenFieldsInSpl("network_access", monitoringSpl);

    const scopedSpl = buildNetworkAccessSyslogSearch({
      index: "netauth",
      filter: { src: "10.10.20.42" },
      maxRows: 256,
    });
    expect(scopedSpl).toContain('Framed_IP_Address="10.10.20.42"');
    expect(scopedSpl).toContain('Remote_Address="10.10.20.42"');
    expect(scopedSpl).not.toMatch(/\bsrc_ip=/);
    const scopedTable = scopedSpl.slice(scopedSpl.indexOf("| table "));
    expect(scopedTable).not.toMatch(
      /user_name|src_mac|calling_station_id|src_ip|Framed_IP_Address|Remote_Address/i,
    );
    assertNoForbiddenFieldsInSpl("network_access", scopedSpl);

    const allow = LENS_FIELD_ALLOWLISTS.network_access;
    for (const f of NETWORK_ACCESS_OVERVIEW_FIELDS) {
      expect(allow.includes(f)).toBe(true);
    }
  });

  it("strips identity fields without includeRowExpansion and produces Overview rows keyed by NAS + port + reason only", () => {
    const leakFixture = loadRawNdjson(
      "fixtures/protocols/network_access/ise_privacy_leak_negative.ndjson",
    );
    const authFixture = loadRawNdjson(
      "fixtures/protocols/network_access/ise_syslog_auth.ndjson",
    );

    for (const raw of leakFixture) {
      const projected = projectRowToLensAllowlist("network_access", raw);
      expect(projected.user).toBeUndefined();
      expect(projected.user_name).toBeUndefined();
      expect(projected.src_user_name).toBeUndefined();
      expect(projected.x_user).toBeUndefined();
      expect(projected.username).toBeUndefined();
      expect(projected.originalusername).toBeUndefined();
      expect(projected.admin).toBeUndefined();
      expect(projected.adminname).toBeUndefined();
      expect(projected.portaluser).toBeUndefined();
      expect(projected.src_mac).toBeUndefined();
      expect(projected.src_ip).toBeUndefined();
      expect(projected.calling_station_id).toBeUndefined();
      expect(projected.src_user).toBeUndefined();
      expect(projected.login).toBeUndefined();
      expect(projected.password).toBeUndefined();
      expect(projected.cookie).toBeUndefined();
      expect(projected._raw).toBeUndefined();
    }

    const events = [...authFixture, ...leakFixture]
      .map((row) => normalizeNetworkAccessRow(row, "ise_syslog"))
      .filter((e): e is NonNullable<typeof e> => Boolean(e))
      .map((event) => ({ event, indexName: "netauth" }));

    const result = buildNetworkAccessAnalysis({
      events,
      thresholds: resolveNetworkAccessThresholds(makeProfile()),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_network_access",
          profile: "na-campus-1",
          state: "complete",
        },
      ],
      capped: false,
    });

    const serialized = JSON.stringify(result);
    for (const leaked of [
      "alice.corp",
      "bob.corp",
      "carol.corp",
      "dave.corp",
      "aa:bb:cc:11:22:01",
      "00:11:22:33:44:55",
      "secret_user_leak",
      "secret_username_leak",
      "SecretUserNameLeak",
      "SecretUserDashLeak",
      "secret_x_user_leak",
      "FORBIDDEN_SRC_USER_LEAK",
      "de:ad:be:ef:ca:fe",
      "198.51.100.77",
      "FORBIDDEN_LOGIN_LEAK",
      "FORBIDDEN_PASSWORD_LEAK",
      "FORBIDDEN_COOKIE_LEAK",
      "FORBIDDEN_RAW_PAYLOAD_LEAK",
      "FORBIDDEN_CONFIG_CHANGE_DATA",
      "FORBIDDEN_OPENAPI_RESPONSE",
    ]) {
      expect(serialized).not.toContain(leaked);
    }

    expect(result.verdictStatus).toBe("attention");
    expect(result.verdict).toContain("EAP-TLS cert");
    expect(result.kpis).toHaveLength(4);
    expect(result.kpis.find((k) => k.id === "failed-auths")?.value).toBe("6");
    expect(result.kpis.find((k) => k.id === "nas-failures")?.value).toBe("4");
    const topFail = result.kpis.find((k) => k.id === "top-reason");
    expect(topFail?.value).toMatch(/^\d/);
    expect(topFail?.unit).toMatch(/^failures?$/);
    expect(topFail?.unit).not.toMatch(/\.\.\./);
    expect(topFail?.hint).toBeTruthy();
    expect(topFail?.sparkline?.length).toBe(12);

    const sw1CertRow = result.rows.find(
      (r) =>
        r.nasSwitch === "access-sw-01" && r.nasPort === "GigabitEthernet1/0/12",
    );
    expect(sw1CertRow).toBeDefined();
    expect(sw1CertRow?.failureCount).toBe(2);
    expect(sw1CertRow?.status).toBe("attention");

    for (const row of result.rows) {
      expect(ITEM_ID_RE.test(row.id)).toBe(true);
      expect(row.id).toContain("__");
      expect(row.id).not.toContain("->");
    }
  });

  it("allows user_name/src_mac ONLY in opt-in single-row expansion and NEVER projects src_user", async () => {
    const leakFixture = loadRawNdjson(
      "fixtures/protocols/network_access/ise_privacy_leak_negative.ndjson",
    )[0];

    const expandedProjected = projectRowToLensAllowlist(
      "network_access",
      leakFixture,
      { includeRowExpansion: true },
    );
    expect(expandedProjected.user_name).toBe("secret_username_leak");
    expect(expandedProjected.src_mac).toBe("de:ad:be:ef:ca:fe");
    expect(expandedProjected.src_ip).toBe("198.51.100.77");
    expect(expandedProjected.calling_station_id).toBe("de-ad-be-ef-ca-fe");
    // src_user, login, password, _raw remain globally forbidden even with includeRowExpansion
    expect(expandedProjected.src_user).toBeUndefined();
    expect(expandedProjected.login).toBeUndefined();
    expect(expandedProjected.password).toBeUndefined();
    expect(expandedProjected._raw).toBeUndefined();

    expect(NETWORK_ACCESS_EXPANSION_FIELDS.includes("src_user" as never)).toBe(
      false,
    );

    const expSpl = buildNetworkAccessRowExpansionSearch({
      index: "netauth",
      sourceKind: "ise_syslog",
      nasSwitch: "access-sw-01",
      nasIp: "10.10.1.11",
      nasPort: "GigabitEthernet1/0/12",
      messageCodes: ["12514"],
      outcomeStatus: "failure",
      failureReason: "12514 EAP-TLS failed SSL/TLS handshake",
      includeRowExpansion: true,
      maxRows: 32,
    });
    expect(expSpl).toContain('sourcetype="cisco:ise:syslog"');
    expect(expSpl).toContain("| head 17");
    expect(expSpl).toContain("user_name");
    expect(expSpl).toContain("src_mac");
    expect(expSpl).toContain('MESSAGE_CODE IN ("12514")');
    expect(expSpl).toContain('FailureReason="*EAP-TLS*"');
    expect(expSpl.indexOf('MESSAGE_CODE IN ("12514")')).toBeLessThan(
      expSpl.indexOf("| head 17"),
    );
    expect(() =>
      buildNetworkAccessRowExpansionSearch({
        index: "netauth",
        sourceKind: "ise_syslog",
        nasSwitch: "unknown-nas",
        nasPort: "GigabitEthernet1/0/12",
        messageCodes: ["5400"],
        includeRowExpansion: true,
      }),
    ).toThrow(/concrete NAS/i);
    const unknownFallbackSpl = buildNetworkAccessRowExpansionSearch({
      index: "netauth",
      sourceKind: "ise_monitoring",
      nasSwitch: "access-sw-01",
      nasPort: "GigabitEthernet1/0/12",
      includeRowExpansion: true,
    });
    expect(unknownFallbackSpl).toContain('network_device_name="access-sw-01"');
    expect(unknownFallbackSpl).toContain('nas_port_id="GigabitEthernet1/0/12"');
    expect(unknownFallbackSpl).toContain(
      'ise_dataset="monitoring_auth_status"',
    );
    assertNoForbiddenFieldsInSpl("network_access", unknownFallbackSpl);
    expect(() =>
      buildNetworkAccessRowExpansionSearch({
        index: "netauth",
        sourceKind: "ise_syslog",
        nasSwitch: "access-sw-01",
        outcomeStatus: "failure",
        failureReason: 'bad" OR "1"="1',
        includeRowExpansion: true,
      }),
    ).toThrow(/Invalid network_access failureReason/i);

    const monExpSpl = buildNetworkAccessRowExpansionSearch({
      index: "netauth",
      sourceKind: "ise_monitoring",
      nasSwitch: "campus-sw-01",
      nasIp: "10.10.1.21",
      nasPort: "TenGigabitEthernet1/0/5",
      messageCodes: ["12508"],
      outcomeStatus: "failure",
      failureReason: "12508 EAP-TLS handshake failed",
      includeRowExpansion: true,
    });
    expect(monExpSpl).toContain('code IN ("12508")');
    expect(monExpSpl).toContain('failure_reason="*handshake*"');
    expect(monExpSpl.indexOf('code IN ("12508")')).toBeLessThan(
      monExpSpl.indexOf("| head 17"),
    );
    assertNoForbiddenFieldsInSpl("network_access", monExpSpl);
    expect(expSpl).not.toContain("src_user");
    assertNoForbiddenFieldsInSpl("network_access", expSpl);

    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 60,
          sourcetype: "cisco:ise:syslog",
          nas_ip: "10.10.1.11",
          nas_port_id: "GigabitEthernet1/0/12",
          user_name: "alice.corp",
          src_mac: "aa:bb:cc:11:22:01",
          src_user: "SHOULD_BE_STRIPPED",
          calling_station_id: "aa:bb:cc:11:22:01",
        },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };
    const expansion = await fetchNetworkAccessRowExpansion(client, {
      profile: makeProfile(),
      row: {
        id: "access-sw-01__GigabitEthernet1/0/12__EAP-TLS_unknown_CA",
        sourceKind: "ise_syslog",
        nasSwitch: "access-sw-01",
        nasIp: "10.10.1.11",
        nasPort: "GigabitEthernet1/0/12",
        messageCodes: ["12514"],
      },
      earliest: EARLIEST,
      latest: LATEST,
      signal: new AbortController().signal,
    });
    expect(expansion.entries).toHaveLength(1);
    expect(expansion.entries[0]?.userName).toBe("alice.corp");
    expect(expansion.entries[0]?.srcMac).toBe("aa:bb:cc:11:22:01");
    expect(JSON.stringify(expansion)).not.toContain("SHOULD_BE_STRIPPED");
  });
});

describe("ITEM_ID format, monitoring source, blocked/unavailable/capped, and config recheck", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("produces valid ITEM_ID strings <= 128 chars with __ (never ->)", () => {
    const longId = makeNetworkAccessRowId(
      "access-switch->building-42@floor-3/closet-a-very-long-hostname-01234567890",
      "GigabitEthernet1/0/48",
      "EAP-TLS failed SSL/TLS handshake because of an unknown CA in client chain",
    );
    expect(longId.length).toBeLessThanOrEqual(128);
    expect(ITEM_ID_RE.test(longId)).toBe(true);
    expect(longId).toContain("__");
    expect(longId).not.toContain("->");
  });

  it("supports ise_monitoring sourceKind with cisco:ise:monitoring and cisco:ise:pxgrid", async () => {
    const monitoringRows = loadRawNdjson(
      "fixtures/protocols/network_access/ise_monitoring.ndjson",
    );
    const search = vi.fn().mockResolvedValue({
      rows: monitoringRows,
      warnings: [],
      errors: [],
    });
    const profile = makeProfile({
      extra: { sourceKind: "ise_monitoring", failWarnCount: 1 },
    });
    const res = await investigateNetworkAccess(
      { search },
      makeRequest(),
      { profiles: [profile], fingerprint: "fp-mon" },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(search).toHaveBeenCalledTimes(2);
    expect(search.mock.calls[0]?.[0].search).toContain("cisco:ise:monitoring");
    expect(res.rows).toHaveLength(2);
    expect(res.verdictStatus).toBe("attention");
    expect(JSON.stringify(res)).not.toContain("eve.corp");
    expect(JSON.stringify(res)).not.toContain("aa:bb:cc:22:33:44");
  });

  it("never produces none_observed when blocked, unavailable, or capped", async () => {
    const deniedClient: SearchClient = {
      search: vi.fn(async () => {
        throw new SearchAccessDeniedError();
      }),
    };
    const profile = makeProfile({ extra: { sourceKind: "ise_syslog" } });
    const config: ProtocolConfiguration = {
      profiles: [profile],
      fingerprint: "fp-na-denied",
    };

    const deniedRes = await investigateNetworkAccess(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedRes.verdictStatus).toBe("unknown");
    expect(deniedRes.coverageStatus).toBe("unknown");
    expect(deniedRes.bannerState).toBe("blocked");

    const deniedSummary = await summarizeNetworkAccess(
      deniedClient,
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(deniedSummary.status).toBe("unknown");

    const cappedEmpty = buildNetworkAccessAnalysis({
      events: [],
      thresholds: resolveNetworkAccessThresholds(profile),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_network_access",
          profile: "na-campus-1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    expect(cappedEmpty.verdictStatus).toBe("unknown");
    expect(cappedEmpty.verdictStatus).not.toBe("none_observed");
  });

  it("detects stale configuration via mocked protocolConfigClient.readProtocolProfileDocument", async () => {
    vi.spyOn(
      protocolConfigClient,
      "readProtocolProfileDocument",
    ).mockResolvedValue({
      version: 1,
      profiles: [
        makeProfile({
          id: "na-campus-updated",
          index: "other_ise_index",
          extra: { sourceKind: "ise_syslog", failWarnCount: 5 },
        }),
      ],
    });

    const config = await readProtocolConfiguration({
      network_access: validateNetworkAccessExtra,
    });
    expect(config.profiles).toHaveLength(1);

    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 30,
          sourcetype: "cisco:ise:syslog",
          nas_ip: "10.10.1.11",
          switch: "access-sw-01",
          nas_port_id: "Gi1/0/12",
          message_code: "5400",
          failure_reason: "Authentication failed",
          status: "failure",
        },
      ],
      warnings: [],
      errors: [],
    });

    const staleRes = await investigateNetworkAccess(
      { search },
      makeRequest(),
      {
        profiles: [makeProfile({ extra: { sourceKind: "ise_syslog" } })],
        fingerprint: "fp-stale-before",
      },
      new AbortController().signal,
    );
    expect(staleRes.bannerState).toBe("stale_config");
    expect(staleRes.coverageLabel).toBe("Stale config");
    expect(staleRes.rows).toHaveLength(0);
  });

  it("quotes raw-events deep links with literal() and rejects injection characters", () => {
    const url = buildNetworkAccessRawEventsUrl({
      index: "netauth",
      sourceKind: "ise_syslog",
      sourcetypes: ["cisco:ise:syslog"],
      nasSwitch: "access-sw-01",
      nasIp: "10.10.1.11",
      nasPort: "GigabitEthernet1/0/12",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const parsed = new URL(url, "https://splunk.local");
    const q = parsed.searchParams.get("q") ?? "";
    expect(q).toContain('sourcetype="cisco:ise:syslog"');
    expect(q).toContain('Device_IP_Address="10.10.1.11"');
    expect(q).toContain('NAS_Port_Id="GigabitEthernet1/0/12"');

    expect(() =>
      buildNetworkAccessRawEventsUrl({
        index: "netauth",
        sourceKind: "ise_syslog",
        sourcetypes: ["cisco:ise:syslog"],
        nasSwitch: 'sw-01" OR "x"="x',
        earliest: EARLIEST,
        latest: LATEST,
      }),
    ).toThrow(/Invalid literal/);
  });

  it("H2: adds auth-outcome predicate to monitoring SPL and marks unclassified monitoring rows not_covered (never passed/ok)", async () => {
    const monSpl = buildNetworkAccessMonitoringSearch({
      index: "netauth",
      maxRows: 256,
    });
    expect(monSpl).toContain('ise_dataset="monitoring_auth_status"');
    expect(monSpl).toContain('ise_service="com.cisco.ise.radius"');
    expect(monSpl).toContain("passed=*");
    expect(monSpl).toContain("failed=*");
    expect(monSpl).not.toContain('lower(failed)=="false"');
    expect(monSpl.indexOf('ise_dataset="monitoring_auth_status"')).toBeLessThan(
      monSpl.indexOf("| head 257"),
    );

    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: EARLIEST + 40,
          sourcetype: "cisco:ise:monitoring",
          ise_dataset: "monitoring_auth_status",
          nas_ip_address: "10.10.1.30",
          network_device_name: "campus-sw-unclassified",
          nas_port_id: "Gi1/0/7",
          authentication_method: "dot1x",
        },
      ],
      warnings: [],
      errors: [],
    });
    const profile = makeProfile({
      extra: { sourceKind: "ise_monitoring" },
    });
    const res = await investigateNetworkAccess(
      { search },
      makeRequest(),
      { profiles: [profile], fingerprint: "fp-na-unknown" },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );

    expect(res.rows).toHaveLength(1);
    expect(res.rows[0]?.status).toBe("not_covered");
    expect(res.rows[0]?.passedCount).toBe(0);
    expect(res.verdictStatus).toBe("not_covered");
    expect(res.coverageStatus).toBe("not_covered");
    expect(res.verdict).not.toMatch(/passed/i);
    expect(res.kpis.find((k) => k.id === "failed-auths")?.value).toBe(
      "Not covered",
    );
    expect(res.matrixCells[0]?.status).toBe("not_covered");
  });

  it("M13: excludes intermediate EAP codes (11507, 11520-11522, 12500) from passes and SPL success case", () => {
    const syslogSpl = buildNetworkAccessSyslogSearch({
      index: "netauth",
      maxRows: 256,
    });
    const successCaseMatch = syslogSpl.match(
      /case\(message_code IN \(([^)]+)\), "success"/,
    );
    expect(successCaseMatch?.[1]).toBeDefined();
    for (const nonPass of ["11507", "11520", "11521", "11522", "12500"]) {
      expect(successCaseMatch?.[1]).not.toContain(`"${nonPass}"`);
      if (nonPass !== "11520") {
        expect(syslogSpl).not.toContain(`"${nonPass}"`);
      }
      const ev = normalizeNetworkAccessRow(
        {
          _time: EARLIEST + 50,
          sourcetype: "cisco:ise:syslog",
          NetworkDeviceName: "access-sw-01",
          NAS_Port_Id: "Gi1/0/3",
          MESSAGE_CODE: nonPass,
        },
        "ise_syslog",
      );
      expect(ev?.status).not.toBe("success");
      if (nonPass === "11520") {
        expect(ev?.status).toBe("failure");
      }
    }

    for (const finalPass of ["5200", "5231", "5232", "5233", "5236"]) {
      expect(syslogSpl).toContain(`"${finalPass}"`);
      const ev = normalizeNetworkAccessRow(
        {
          _time: EARLIEST + 50,
          sourcetype: "cisco:ise:syslog",
          NetworkDeviceName: "access-sw-01",
          NAS_Port_Id: "Gi1/0/3",
          MESSAGE_CODE: finalPass,
        },
        "ise_syslog",
      );
      expect(ev?.status).toBe("success");
    }
  });

  it("never returns OK verdict when rows exist and another source is blocked or unavailable", async () => {
    const search = vi
      .fn()
      .mockImplementation(async (params: { search: string }) => {
        if (params.search.includes("cisco:ise:monitoring")) {
          throw new SearchAccessDeniedError();
        }
        return {
          rows: [
            {
              _time: EARLIEST + 30,
              sourcetype: "cisco:ise:syslog",
              NetworkDeviceName: "access-sw-01",
              NAS_Port_Id: "Gi1/0/1",
              MESSAGE_CODE: "5200",
              log_type: "Passed_Authentications",
              AuthenticationMethod: "dot1x",
              status: "success",
            },
          ],
          warnings: [],
          errors: [],
        };
      });

    const config: ProtocolConfiguration = {
      profiles: [makeProfile({ extra: { sourceKind: "auto" } })],
      fingerprint: "fp-na-partial-blocked",
    };

    const res = await investigateNetworkAccess(
      { search },
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.rows.length).toBeGreaterThan(0);
    expect(res.verdictStatus).not.toBe("ok");
    expect(res.verdictStatus).toBe("attention");
    expect(res.bannerState).toBe("partial");

    const summary = await summarizeNetworkAccess(
      { search },
      makeRequest(),
      config,
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(summary.status).not.toBe("ok");
  });
});

describe("reviewer fixes: failure-only search, drill-in fields, explicit code precedence, source/index row keying, capped KPIs", () => {
  it("dispatches a separate bounded failure-only search so 5200 passes cannot crowd out failures, and marks capped KPIs as lower bounds", async () => {
    const failureSpl = buildNetworkAccessSyslogSearch({
      index: "netauth",
      maxRows: 256,
      outcomeFilter: "failure",
    });
    const nonFailureSpl = buildNetworkAccessSyslogSearch({
      index: "netauth",
      maxRows: 256,
      outcomeFilter: "non_failure",
    });
    expect(failureSpl).toContain("5400");
    expect(failureSpl).toContain("where NOT (_adm_mc IN");
    expect(nonFailureSpl).toContain("NOT (MESSAGE_CODE IN");

    const passRows = Array.from({ length: 257 }, (_, idx) => ({
      _time: EARLIEST + 100 + idx,
      sourcetype: "cisco:ise:syslog",
      NetworkDeviceName: "access-sw-01",
      NAS_Port_Id: "Gi1/0/1",
      MESSAGE_CODE: "5200",
      log_type: "Passed_Authentications",
      AuthenticationMethod: "dot1x",
    }));
    const failRow = {
      _time: EARLIEST + 10,
      sourcetype: "cisco:ise:syslog",
      NetworkDeviceName: "access-sw-02",
      NAS_Port_Id: "Gi1/0/9",
      MESSAGE_CODE: "5400",
      FailureReason: "12514 EAP-TLS unknown CA",
      AuthenticationMethod: "dot1x",
    };

    const search = vi
      .fn()
      .mockImplementation(async (params: { search: string }) => {
        if (params.search.includes("NOT (MESSAGE_CODE IN")) {
          return { rows: passRows, warnings: [], errors: [] };
        }
        return { rows: [failRow], warnings: [], errors: [] };
      });

    const res = await investigateNetworkAccess(
      { search },
      makeRequest(),
      {
        profiles: [makeProfile({ extra: { sourceKind: "ise_syslog" } })],
        fingerprint: "fp-na-fail-split",
      },
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(res.capped).toBe(true);
    const failedKpi = res.kpis.find((k) => k.id === "failed-auths")!;
    expect(failedKpi.value).toBe("≥ 1");
    expect(failedKpi.status).toBe("attention");
    expect(failedKpi.hint).toContain("lower bound");

    // Zero failures while capped -> unknown (never ok)
    const cappedNoFail = buildNetworkAccessAnalysis({
      events: passRows.slice(0, 10).map((r) => ({
        event: normalizeNetworkAccessRow(r, "ise_syslog")!,
        indexName: "netauth",
      })),
      thresholds: resolveNetworkAccessThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_network_access",
          profile: "na-1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });
    const zeroFailKpi = cappedNoFail.kpis.find((k) => k.id === "failed-auths")!;
    expect(zeroFailKpi.value).toBe("≥ 0");
    expect(zeroFailKpi.status).toBe("unknown");
  });

  it("includes Device_Name, NAS_IP_Address, src_int, and active endpoint filters in raw drill-in URL", () => {
    const url = buildNetworkAccessRawEventsUrl({
      index: "netauth",
      sourceKind: "ise_syslog",
      sourcetypes: ["cisco:ise:syslog"],
      nasSwitch: "sw-floor-3",
      nasIp: "10.10.3.1",
      nasPort: "GigabitEthernet2/0/14",
      filter: { src: "10.99.4.22" },
      earliest: EARLIEST,
      latest: LATEST,
    });
    const q = decodeURIComponent(url.split("?q=")[1].split("&")[0]);
    expect(q).toContain('Device_Name="sw-floor-3"');
    expect(q).toContain('NAS_IP_Address="10.10.3.1"');
    expect(q).toContain('src_int="GigabitEthernet2/0/14"');
    expect(q).toContain('Framed_IP_Address="10.99.4.22"');
  });

  it("gives explicit success/fail message codes precedence over non-empty reason text", () => {
    const passedWithText = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 40,
        sourcetype: "cisco:ise:syslog",
        NetworkDeviceName: "access-sw-01",
        NAS_Port_Id: "Gi1/0/4",
        MESSAGE_CODE: "5200",
        FailureReason: "No failure",
      },
      "ise_syslog",
    )!;
    expect(passedWithText.status).toBe("success");
    expect(passedWithText.reasonKey).toBe("Passed");

    const failedEvenWithReason = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 45,
        sourcetype: "cisco:ise:syslog",
        NetworkDeviceName: "access-sw-01",
        NAS_Port_Id: "Gi1/0/4",
        MESSAGE_CODE: "5400",
        FailureReason: "Authentication failed",
      },
      "ise_syslog",
    )!;
    expect(failedEvenWithReason.status).toBe("failure");
  });

  it("keys rows by sourceKind and indexName so syslog and monitoring or multi-index rows never merge", () => {
    const syslogEv = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 50,
        sourcetype: "cisco:ise:syslog",
        NetworkDeviceName: "access-sw-01",
        NAS_Port_Id: "Gi1/0/8",
        MESSAGE_CODE: "5400",
        FailureReason: "Authentication failed",
      },
      "ise_syslog",
    )!;
    const monEv = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 60,
        sourcetype: "cisco:ise:monitoring",
        network_device_name: "access-sw-01",
        nas_port_id: "Gi1/0/8",
        failed: true,
        failure_reason: "Authentication failed",
      },
      "ise_monitoring",
    )!;

    const analysis = buildNetworkAccessAnalysis({
      events: [
        { event: syslogEv, indexName: "ise_syslog_idx" },
        { event: monEv, indexName: "ise_mon_idx" },
        { event: syslogEv, indexName: "ise_branch_idx" },
      ],
      thresholds: resolveNetworkAccessThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_network_access",
          profile: "na-1",
          state: "complete",
        },
      ],
      capped: false,
    });
    expect(analysis.rows).toHaveLength(3);
    expect(new Set(analysis.rows.map((r) => r.id)).size).toBe(3);
    expect(
      analysis.rows.some(
        (r) =>
          r.sourceKind === "ise_syslog" && r.indexName === "ise_syslog_idx",
      ),
    ).toBe(true);
    expect(
      analysis.rows.some(
        (r) =>
          r.sourceKind === "ise_monitoring" && r.indexName === "ise_mon_idx",
      ),
    ).toBe(true);
    expect(
      analysis.rows.some(
        (r) =>
          r.sourceKind === "ise_syslog" && r.indexName === "ise_branch_idx",
      ),
    ).toBe(true);
  });

  it("marks non-attention rows and matrixCells unknown when capped or partial, while keeping not_covered as-is", () => {
    const passedEv = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 30,
        sourcetype: "cisco:ise:syslog",
        NetworkDeviceName: "access-sw-01",
        NAS_Port_Id: "Gi1/0/1",
        MESSAGE_CODE: "5200",
        log_type: "Passed_Authentications",
        AuthenticationMethod: "dot1x",
      },
      "ise_syslog",
    )!;
    const unknownEv = normalizeNetworkAccessRow(
      {
        _time: EARLIEST + 40,
        sourcetype: "cisco:ise:monitoring",
        ise_dataset: "monitoring_auth_status",
        network_device_name: "campus-sw-unclassified",
        nas_port_id: "Gi1/0/7",
        authentication_method: "dot1x",
      },
      "ise_monitoring",
    )!;

    const capped = buildNetworkAccessAnalysis({
      events: [
        { event: passedEv, indexName: "netauth" },
        { event: unknownEv, indexName: "netauth" },
      ],
      thresholds: resolveNetworkAccessThresholds(),
      earliest: EARLIEST,
      latest: LATEST,
      outcomes: [
        {
          source: "protocol_network_access",
          profile: "na-1",
          state: "partial",
          capped: true,
        },
      ],
      capped: true,
    });

    const passedRow = capped.rows.find((r) => r.passedCount > 0)!;
    const uncovRow = capped.rows.find(
      (r) => r.passedCount === 0 && r.failureCount === 0,
    )!;
    expect(passedRow.status).toBe("unknown");
    expect(uncovRow.status).toBe("not_covered");

    const passedCell = capped.matrixCells.find(
      (c) => c.row === "access-sw-01",
    )!;
    const uncovCell = capped.matrixCells.find(
      (c) => c.row === "campus-sw-unclassified",
    )!;
    expect(passedCell.status).toBe("unknown");
    expect(uncovCell.status).toBe("not_covered");
  });

  it("applies active src filter to row expansion, omits truncated '...' reason when rawFailureReasons is missing, and scopes raw-events URL to auth codes and outcome", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
    });

    await fetchNetworkAccessRowExpansion(
      { search },
      {
        profile: makeProfile(),
        row: {
          id: "sw1__Gi1_0_1__truncated",
          sourceKind: "ise_syslog",
          nasSwitch: "sw1",
          nasIp: "10.10.1.1",
          nasPort: "Gi1/0/1",
          messageCodes: ["5400"],
          failureCount: 2,
          passedCount: 0,
          reason: "Very long custom failure description that was trunc...",
        },
        filter: { src: "10.99.4.22" },
        earliest: EARLIEST,
        latest: LATEST,
        signal: new AbortController().signal,
      },
    );

    const spl = String(search.mock.calls[0]?.[0]?.search ?? "");
    expect(spl).toContain('Framed_IP_Address="10.99.4.22"');
    expect(spl).toContain('Remote_Address="10.99.4.22"');
    expect(spl).toContain('MESSAGE_CODE IN ("5400")');
    expect(spl).not.toContain("trunc...");

    // Raw events URL matches summary auth message-code/log_type + outcome scope
    const syslogRawUrl = buildNetworkAccessRawEventsUrl({
      index: "netauth",
      sourceKind: "ise_syslog",
      sourcetypes: ["cisco:ise:syslog"],
      nasSwitch: "sw1",
      nasIp: "10.10.1.1",
      nasPort: "Gi1/0/1",
      messageCodes: ["12514"],
      outcomeStatus: "failure",
      filter: { src: "10.99.4.22" },
      earliest: EARLIEST,
      latest: LATEST,
    });
    const syslogQ =
      new URL(syslogRawUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(syslogQ).toContain("MESSAGE_CODE IN");
    expect(syslogQ).toContain('"Failed_Attempts"');
    expect(syslogQ).toContain('MESSAGE_CODE IN ("12514")');
    expect(syslogQ).toContain('NOT (MESSAGE_CODE IN ("5200"');

    const monRawUrl = buildNetworkAccessRawEventsUrl({
      index: "netauth",
      sourceKind: "ise_monitoring",
      sourcetypes: ["cisco:ise:monitoring"],
      nasSwitch: "campus-sw-01",
      nasPort: "Gi1/0/5",
      outcomeStatus: "success",
      earliest: EARLIEST,
      latest: LATEST,
    });
    const monQ =
      new URL(monRawUrl, "https://splunk.local").searchParams.get("q") ?? "";
    expect(monQ).toContain('ise_dataset="monitoring_auth_status"');
    expect(monQ).toContain('passed="true"');
  });
});
