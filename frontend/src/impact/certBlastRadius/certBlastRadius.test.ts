import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import type { SearchClient } from "../../data/searchClient";
import type { ImpactConversation } from "../classify";
import {
  assertSafeCertOverviewSpl,
  buildCertExpirySearch,
  buildIseCertRowExpansionSearch,
  correlateCertBlastRadius,
  extractIseRowExpansionIdentity,
  investigateCertBlastRadius,
  normalizeCertRows,
  UnqualifiedCertSourceError,
  type CertGraphSlice,
} from "./index";

const REFERENCE_EPOCH = Math.floor(Date.parse("2026-11-28T06:00:00Z") / 1000);
const REPO_ROOT = path.resolve(__dirname, "../../../..");
const MACROS_CONF_PATH = path.join(
  REPO_ROOT,
  "splunk_app/splunk_adm/default/macros.conf",
);

function readMacroDefinition(stanzaName: string): string {
  const raw = fs.readFileSync(MACROS_CONF_PATH, "utf8");
  const escaped = stanzaName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(
    `\\[${escaped}\\][\\s\\S]*?^definition\\s*=\\s*(.+)$`,
    "m",
  ).exec(raw);
  if (!match) {
    throw new Error(`Macro [${stanzaName}] not found in macros.conf`);
  }
  return match[1].trim();
}

function buildSampleGraph(): CertGraphSlice {
  return {
    nodes: [
      {
        id: "svc-web-storefront",
        label: "WebStorefront",
        kind: "service",
        namespace: "prod",
        cluster: "prod-us-east",
        attributes: { owner: "WebStorefront" },
      },
      {
        id: "svc-mobile-gateway",
        label: "MobileGateway",
        kind: "service",
        namespace: "prod",
        cluster: "prod-us-east",
        attributes: { owner: "MobileGateway" },
      },
      {
        id: "vip-checkout",
        label: "checkout-vip",
        kind: "service",
        endpoint_kind: "k8s_service",
        namespace: "prod",
        cluster: "prod-us-east",
        addresses: ["198.51.100.44"],
        attributes: {
          vip: "198.51.100.44",
          vip_port: "443",
          vip_name: "checkout-vip (198.51.100.44:443)",
          sni: "checkout.prod.example.com",
          owner: "CheckoutService",
        },
      },
      {
        id: "svc-portal",
        label: "CustomerPortal",
        kind: "service",
        namespace: "prod",
        cluster: "prod-us-east",
        addresses: ["198.51.100.80"],
        attributes: {
          vip: "198.51.100.80",
          vip_port: "443",
          sni: "portal.prod.example.com",
          owner: "CustomerPortal",
        },
      },
      {
        id: "nas-campus-edge-01",
        label: "campus-edge-sw-01",
        kind: "endpoint",
        endpoint_kind: "vm",
        addresses: ["10.20.0.15"],
        attributes: { app: "Campus8021xAccess" },
      },
    ],
    edges: [
      {
        id: "e-web-checkout",
        source: "svc-web-storefront",
        target: "vip-checkout",
        relationship: "calls",
        evidence: ["stream_tcp"],
        confidence: "observed",
        count: 1200,
        server_port: 443,
      },
      {
        id: "e-mobile-checkout",
        source: "svc-mobile-gateway",
        target: "vip-checkout",
        relationship: "calls",
        evidence: ["stream_tcp"],
        confidence: "observed",
        count: 640,
        server_port: 443,
      },
    ],
  };
}

describe("certBlastRadius", () => {
  it("1. maps a cert expiring in 9 days on a VIP to apps that depend on that VIP", () => {
    const graph = buildSampleGraph();
    const result = correlateCertBlastRadius(
      [
        {
          _time: "2026-11-28T06:00:00Z",
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.44",
          dest_port: 443,
          sni: "checkout.prod.example.com",
          ssl_subject: "CN=checkout.prod.example.com, O=Example Corp",
          ssl_issuer: "CN=Example Prod CA",
          ssl_validity_end: "2026-12-07T06:00:00Z",
        },
      ],
      graph,
      { referenceEpoch: REFERENCE_EPOCH },
    );

    expect(result.coverage).toBe("covered");
    expect(result.items).toHaveLength(1);
    const item = result.items[0];
    expect(item.severity).toBe("critical");
    expect(item.daysRemaining).toBe(9);
    expect(item.presentingIdentity.kind).toBe("vip");
    expect(item.dependentVips).toContain("checkout-vip (198.51.100.44:443)");
    expect(item.dependentApps.map((a) => a.app)).toEqual([
      "CheckoutService",
      "MobileGateway",
      "WebStorefront",
    ]);
    expect(item.statement).toContain("expires in 9 days");
    expect(item.statement).toContain("dependent apps on the map:");
    expect(item.statement).not.toMatch(/\bwill fail\b|\bguaranteed outage\b/i);
  });

  it("1b. also resolves dependent apps from ImpactConversation[] and explicit VIP mappings", () => {
    const conversations: ImpactConversation[] = [
      {
        id: "c-1",
        src: { key: "svc:billing", name: "BillingWorker", app: "BillingApp" },
        dst: {
          key: "ip:198.51.100.55",
          ip: "198.51.100.55",
          name: "payments.prod.example.com",
          app: "PaymentsApi",
        },
        port: 8443,
        protocol: "TCP",
        flows: 50,
        observers: ["stream:198.51.100.55"],
      },
    ];

    const result = correlateCertBlastRadius(
      [
        {
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.55",
          dest_port: 8443,
          sni: "payments.prod.example.com",
          ssl_cert_days_remaining: 7,
        },
      ],
      {
        conversations,
        vips: [
          {
            vipIp: "198.51.100.55",
            vipPort: 8443,
            vipLabel: "payments-vip",
            apps: ["CheckoutService"],
          },
        ],
      },
      { referenceEpoch: REFERENCE_EPOCH },
    );

    expect(result.items[0].severity).toBe("critical");
    expect(result.items[0].dependentApps.map((a) => a.app)).toEqual([
      "BillingApp",
      "CheckoutService",
      "PaymentsApi",
    ]);
  });

  it("2. classifies a cert with 180 days remaining as info, not critical", () => {
    const graph = buildSampleGraph();
    const result = correlateCertBlastRadius(
      [
        {
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.80",
          dest_port: 443,
          sni: "portal.prod.example.com",
          ssl_subject: "CN=portal.prod.example.com, O=Example Corp",
          ssl_validity_end: "2027-05-27T06:00:00Z",
          ssl_cert_days_remaining: 180,
        },
      ],
      graph,
      { referenceEpoch: REFERENCE_EPOCH },
    );

    expect(result.coverage).toBe("covered");
    expect(result.items).toHaveLength(1);
    expect(result.items[0].severity).toBe("info");
    expect(result.items[0].daysRemaining).toBe(180);
    expect(result.counts.critical).toBe(0);
    expect(result.counts.info).toBe(1);
    expect(result.counts.affectedApps).toBe(0);
  });

  it("3. treats missing cert telemetry and unqualified sources as not_covered, never a healthy no-expiry claim", async () => {
    const graph = buildSampleGraph();

    const emptyResult = correlateCertBlastRadius([], graph, {
      referenceEpoch: REFERENCE_EPOCH,
    });
    expect(emptyResult.coverage).toBe("not_covered");
    expect(emptyResult.items).toHaveLength(0);
    expect(emptyResult.summary.toLowerCase()).toContain("not covered");
    expect(emptyResult.summary.toLowerCase()).not.toContain("no expiry");
    expect(emptyResult.summary.toLowerCase()).not.toContain(
      "all certificates healthy",
    );

    // stream:tcp row with SNI/subject but missing ssl_validity_end / daysRemaining
    const missingDateResult = correlateCertBlastRadius(
      [
        {
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.99",
          dest_port: 443,
          sni: "legacy.example.com",
          ssl_subject: "CN=legacy.example.com",
        },
      ],
      graph,
      { referenceEpoch: REFERENCE_EPOCH },
    );
    expect(missingDateResult.coverage).toBe("not_covered");
    expect(missingDateResult.items[0].severity).toBe("not_covered");
    expect(missingDateResult.items[0].daysRemaining).toBeUndefined();

    // Unqualified OTel tls_check and F5 iControl 2680 fail closed without querying Splunk
    expect(() =>
      buildCertExpirySearch({ source: "otel_tls_check", index: "otel" }),
    ).toThrow(UnqualifiedCertSourceError);
    expect(() =>
      buildCertExpirySearch({ source: "f5_icontrol", index: "f5" }),
    ).toThrow(UnqualifiedCertSourceError);

    const searchSpy = vi.fn();
    const mockClient: SearchClient = { search: searchSpy };
    const investigated = await investigateCertBlastRadius(
      mockClient,
      {
        earliest: REFERENCE_EPOCH - 3600,
        latest: REFERENCE_EPOCH,
        indexes: {
          stream_tcp: "unconfigured_optional",
          cisco_ise: "unconfigured_optional",
          otel_tls_check: "otel",
          f5_icontrol: "f5",
        },
        impactGraph: graph,
      },
      new AbortController().signal,
    );

    expect(searchSpy).not.toHaveBeenCalled();
    expect(investigated.coverage).toBe("not_covered");
    expect(investigated.unqualifiedSources.map((u) => u.source)).toEqual([
      "stream_tcp",
      "cisco_ise",
      "otel_tls_check",
      "f5_icontrol",
    ]);
  });

  it("4. generates bounded SPL without _raw or usernames, and places | head before | table", () => {
    const streamSpl = buildCertExpirySearch({
      source: "stream_tcp",
      index: "stream_net",
      earliest: REFERENCE_EPOCH - 3600,
      latest: REFERENCE_EPOCH,
      maxRows: 200,
      destIp: "198.51.100.44",
      destPort: 443,
      schemaQualified: true,
    });
    expect(streamSpl).toContain('sourcetype="stream:tcp"');
    expect(streamSpl).toContain("| head 201 | table ");
    expect(streamSpl).not.toMatch(/\b_raw\b/i);
    expect(streamSpl).not.toMatch(
      /\b(?:user|username|user_name|src_user|UserName|OriginalUserName|cookie|password|passwd)\b/i,
    );
    expect(streamSpl.indexOf("| head ")).toBeLessThan(
      streamSpl.indexOf("| table "),
    );
    expect(() => assertSafeCertOverviewSpl(streamSpl)).not.toThrow();

    const iseSpl = buildCertExpirySearch({
      source: "cisco_ise",
      index: "ise_prod",
      earliest: REFERENCE_EPOCH - 3600,
      latest: REFERENCE_EPOCH,
      maxRows: 100,
      nasIp: "10.20.0.15",
      schemaQualified: true,
    });
    expect(iseSpl).toContain('sourcetype="cisco:ise:syslog"');
    expect(iseSpl).toContain("| head 101 | table ");
    expect(iseSpl).not.toMatch(/\b_raw\b/i);
    expect(iseSpl).not.toMatch(
      /\b(?:user|username|user_name|src_user|UserName|OriginalUserName|Calling-Station-ID|src_mac|cookie|password)\b/i,
    );
    expect(() => assertSafeCertOverviewSpl(iseSpl)).not.toThrow();

    expect(() =>
      buildCertExpirySearch({
        source: "stream_tcp",
        index: "stream_net",
      }),
    ).toThrow(/unqualified|not_covered/i);

    expect(() =>
      buildCertExpirySearch({
        source: "stream_tcp",
        index: "unconfigured_optional",
        schemaQualified: true,
      }),
    ).toThrow(/unconfigured/i);

    expect(() =>
      assertSafeCertOverviewSpl(
        "search index=ise | head 10 | table _time UserName host",
      ),
    ).toThrow(/Forbidden overview field/);
    expect(() =>
      assertSafeCertOverviewSpl("search index=ise | table host | head 10"),
    ).toThrow(/`\| head` before `\| table`/);
  });

  it("5. never includes Cisco ISE identity fields in overview normalization or blast-radius output", () => {
    const graph = buildSampleGraph();
    const rawIseEvents = [
      {
        _time: "2026-11-28T06:01:00Z",
        host: "ise-psn-01.corp.example.invalid",
        sourcetype: "cisco:ise:syslog",
        MESSAGE_CODE: "12516",
        FailureReason:
          "EAP-TLS failed SSL/TLS handshake because the client certificate is expired",
        OpenSSLErrorMessage: "certificate has expired",
        EapAuthentication: "EAP-TLS",
        AuthenticationMethod: "dot1x",
        Device_IP_Address: "10.20.0.15",
        NAS_Port_Id: "GigabitEthernet1/0/24",
        ssl_subject: "CN=corp-8021x-client.example.invalid",
        // Sensitive identity fields that must be stripped from overview output:
        user: "alice.sensitive",
        username: "alice.sensitive",
        user_name: "alice.sensitive",
        src_user: "alice.sensitive",
        UserName: "alice.sensitive",
        OriginalUserName: "DOMAIN\\alice.sensitive",
        Admin: "admin.sensitive",
        PortalUser: "portal.sensitive",
        "Calling-Station-ID": "00-11-22-33-44-55",
        calling_station_id: "00-11-22-33-44-55",
        src_mac: "00:11:22:33:44:55",
        _raw: "sensitive raw payload UserName=alice.sensitive",
      },
      {
        _time: "2026-11-28T06:02:00Z",
        host: "ise-psn-01.corp.example.invalid",
        sourcetype: "cisco:ise:syslog",
        MESSAGE_CODE: "34100",
        FailureReason:
          "Certificate Expiration warning; Certificate expires in 11 days",
        Device_IP_Address: "10.20.0.15",
        NAS_Port_Id: "mgmt0",
        ssl_subject: "CN=ise-psn-01.corp.example.invalid",
        UserName: "bob.sensitive",
      },
    ];

    const normalized = normalizeCertRows(rawIseEvents, {
      referenceEpoch: REFERENCE_EPOCH,
    });
    expect(normalized).toHaveLength(2);

    const blast = correlateCertBlastRadius(rawIseEvents, graph, {
      referenceEpoch: REFERENCE_EPOCH,
    });

    const serialized = JSON.stringify(blast);
    expect(serialized).not.toContain("alice.sensitive");
    expect(serialized).not.toContain("bob.sensitive");
    expect(serialized).not.toContain("admin.sensitive");
    expect(serialized).not.toContain("portal.sensitive");
    expect(serialized).not.toContain("00-11-22-33-44-55");
    expect(serialized).not.toContain("00:11:22:33:44:55");
    expect(serialized).not.toContain("sensitive raw payload");

    for (const key of [
      "user",
      "username",
      "user_name",
      "src_user",
      "UserName",
      "OriginalUserName",
      "Calling-Station-ID",
      "calling_station_id",
      "src_mac",
    ]) {
      expect(serialized).not.toContain(`"${key}"`);
    }

    const expiredItem = blast.items.find((i) => i.cert.messageCode === "12516");
    expect(expiredItem).toBeDefined();
    expect(expiredItem!.severity).toBe("critical");
    expect(expiredItem!.presentingIdentity.kind).toBe("nas");
    expect(expiredItem!.presentingIdentity.label).toBe(
      "NAS 10.20.0.15 (GigabitEthernet1/0/24)",
    );
    expect(expiredItem!.dependentApps.map((a) => a.app)).toEqual([
      "Campus8021xAccess",
    ]);

    const warningItem = blast.items.find((i) => i.cert.messageCode === "34100");
    expect(warningItem).toBeDefined();
    expect(warningItem!.severity).toBe("critical");
    expect(warningItem!.daysRemaining).toBe(11);

    // Row-expansion identity helper works ONLY when explicitly invoked for a single row
    const expansion = extractIseRowExpansionIdentity(rawIseEvents[0]);
    expect(expansion.userName).toBe("alice.sensitive");
    expect(expansion.callingStationId).toBe("00-11-22-33-44-55");

    const expansionSpl = buildIseCertRowExpansionSearch({
      index: "ise_prod",
      earliest: REFERENCE_EPOCH - 300,
      latest: REFERENCE_EPOCH,
      nasIp: "10.20.0.15",
      nasPortId: "GigabitEthernet1/0/24",
      messageCode: "12516",
      includeRowExpansion: true,
    });
    expect(expansionSpl).toContain("UserName");
    expect(expansionSpl).not.toMatch(/\b_raw\b/i);
  });

  it("M7: adjusts precomputed ssl_cert_days_remaining for event age and clamps expired certs at 0", () => {
    const graph = buildSampleGraph();
    const tenDaysAgo = REFERENCE_EPOCH - 10 * 86400;
    const fiveDaysAgo = REFERENCE_EPOCH - 5 * 86400;

    const agedResult = correlateCertBlastRadius(
      [
        {
          _time: tenDaysAgo,
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.44",
          dest_port: 443,
          sni: "checkout.prod.example.com",
          ssl_cert_days_remaining: 7,
        },
        {
          _time: fiveDaysAgo,
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.80",
          dest_port: 443,
          sni: "portal.prod.example.com",
          ssl_cert_days_remaining: 20,
        },
      ],
      graph,
      { referenceEpoch: REFERENCE_EPOCH },
    );

    const agedExpired = agedResult.items.find(
      (i) => i.cert.destIp === "198.51.100.44",
    )!;
    expect(agedExpired.daysRemaining).toBe(0);
    expect(agedExpired.cert.expired).toBe(true);
    expect(agedExpired.severity).toBe("critical");
    expect(agedExpired.statement.toLowerCase()).toContain("expired");

    const agedWarning = agedResult.items.find(
      (i) => i.cert.destIp === "198.51.100.80",
    )!;
    expect(agedWarning.daysRemaining).toBe(15);
    expect(agedWarning.cert.expired).toBe(false);
    expect(agedWarning.severity).toBe("warning");
  });

  it("M5: fails closed against shipped macros.conf index gates and unqualified sources", async () => {
    const streamIndexDef = readMacroDefinition("adm_index_stream_tcp");
    const iseIndexDef = readMacroDefinition("adm_index_ise");
    expect(streamIndexDef).toBe("index=unconfigured_optional");
    expect(iseIndexDef).toBe("index=unconfigured_optional");

    const streamIndex = streamIndexDef.replace(/^index=/, "");
    const iseIndex = iseIndexDef.replace(/^index=/, "");

    expect(() =>
      buildCertExpirySearch({
        source: "stream_tcp",
        index: streamIndex,
        schemaQualified: true,
      }),
    ).toThrow(/unconfigured/i);

    expect(() =>
      buildCertExpirySearch({
        source: "cisco_ise",
        index: iseIndex,
        schemaQualified: true,
      }),
    ).toThrow(/unconfigured/i);

    expect(() =>
      buildCertExpirySearch({
        source: "stream_tcp",
        index: "stream_net",
        schemaQualified: false,
      }),
    ).toThrow(UnqualifiedCertSourceError);

    expect(() =>
      buildCertExpirySearch({
        source: "otel_tls_check",
        index: "otel",
        schemaQualified: true,
      }),
    ).toThrow(UnqualifiedCertSourceError);

    const searchSpy = vi.fn();
    const res = await investigateCertBlastRadius(
      { search: searchSpy },
      {
        earliest: REFERENCE_EPOCH - 3600,
        latest: REFERENCE_EPOCH,
        indexes: {
          stream_tcp: streamIndex,
          cisco_ise: iseIndex,
        },
        schemaQualified: {
          stream_tcp: true,
          cisco_ise: true,
        },
        impactGraph: buildSampleGraph(),
      },
      new AbortController().signal,
    );
    expect(searchSpy).not.toHaveBeenCalled();
    expect(res.coverage).toBe("not_covered");
  });

  it("F9 & F10: uses nowEpoch (not request.latest) for daysRemaining, deduplicates before head, and marks capped results partial", async () => {
    const graph = buildSampleGraph();
    const tenDaysAgo = REFERENCE_EPOCH - 10 * 86400;
    const windowLatest = tenDaysAgo + 3600;

    // Search SPL deduplicates repeated handshakes via stats latest(...) before | head
    const streamSpl = buildCertExpirySearch({
      source: "stream_tcp",
      index: "stream_net",
      earliest: tenDaysAgo,
      latest: windowLatest,
      maxRows: 2,
      schemaQualified: true,
    });
    expect(streamSpl).toContain("| stats latest(");
    expect(streamSpl.indexOf("| stats ")).toBeLessThan(
      streamSpl.indexOf("| head 3"),
    );

    const iseSpl = buildCertExpirySearch({
      source: "cisco_ise",
      index: "ise_prod",
      earliest: tenDaysAgo,
      latest: windowLatest,
      maxRows: 2,
      schemaQualified: true,
    });
    expect(iseSpl).toContain("| stats latest(");
    expect(iseSpl.indexOf("| stats ")).toBeLessThan(iseSpl.indexOf("| head 3"));

    // 3 rows returned for maxRows=2 triggers cap -> coverage must be "partial" (never "covered")
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: tenDaysAgo,
            sourcetype: "stream:tcp",
            dest_ip: "198.51.100.44",
            dest_port: 443,
            sni: "checkout.prod.example.com",
            ssl_cert_days_remaining: 15,
          },
          {
            _time: tenDaysAgo,
            sourcetype: "stream:tcp",
            dest_ip: "198.51.100.80",
            dest_port: 443,
            sni: "portal.prod.example.com",
            ssl_cert_days_remaining: 45,
          },
          {
            _time: tenDaysAgo,
            sourcetype: "stream:tcp",
            dest_ip: "198.51.100.81",
            dest_port: 443,
            sni: "extra.prod.example.com",
            ssl_cert_days_remaining: 90,
          },
        ],
        warnings: [],
        errors: [],
        truncated: false,
      }),
    };

    const res = await investigateCertBlastRadius(
      client,
      {
        earliest: tenDaysAgo,
        latest: windowLatest,
        nowEpoch: REFERENCE_EPOCH,
        maxRows: 2,
        requestedSources: ["stream_tcp"],
        indexes: { stream_tcp: "stream_net" },
        schemaQualified: { stream_tcp: true },
        impactGraph: graph,
      },
      new AbortController().signal,
    );

    expect(res.coverage).toBe("partial");
    expect(res.items).toHaveLength(2);
    // 15 days remaining at tenDaysAgo -> aged to 5 days at nowEpoch (NOT 15 against windowLatest)
    expect(res.items[0].daysRemaining).toBe(5);
    expect(res.items[0].severity).toBe("critical");
    // 45 days remaining at tenDaysAgo -> aged to 35 days at nowEpoch
    expect(res.items[1].daysRemaining).toBe(35);
    expect(res.caveats.join(" ")).toMatch(/bounded cap/i);
  });

  it("Findings 4 & 10: computes min(adm_expiry_epoch) in SPL, prefers adm_expiry_epoch over stale ssl_cert_days_remaining, parses zone-less dates as UTC, and marks search timeouts unknown", async () => {
    const streamSpl = buildCertExpirySearch({
      source: "stream_tcp",
      index: "stream_net",
      earliest: REFERENCE_EPOCH - 3600,
      latest: REFERENCE_EPOCH,
      schemaQualified: true,
    });
    expect(streamSpl).toContain("min(adm_expiry_epoch) AS adm_expiry_epoch");
    expect(streamSpl).toContain("adm_expiry_epoch");
    expect(streamSpl).toContain("adm_not_after_raw");

    // 1. Stale ssl_cert_days_remaining=69 paired with adm_expiry_epoch 10 days from REFERENCE_EPOCH
    const tenDaysLaterEpoch = REFERENCE_EPOCH + 10 * 86400;
    const staleRowResult = correlateCertBlastRadius(
      [
        {
          _time: REFERENCE_EPOCH - 60,
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.44",
          dest_port: 443,
          sni: "checkout.prod.example.com",
          ssl_validity_end: "2026-12-09T00:00:00Z",
          ssl_cert_days_remaining: 69,
          adm_expiry_epoch: tenDaysLaterEpoch,
        },
      ],
      buildSampleGraph(),
      { referenceEpoch: REFERENCE_EPOCH },
    );
    expect(staleRowResult.items[0].daysRemaining).toBe(10);
    expect(staleRowResult.items[0].severity).toBe("critical");

    // 2. Zone-less "YYYY-MM-DD HH:MM:SS" parses deterministically as UTC regardless of host TZ
    const expectedUtcEpoch = Math.floor(Date.UTC(2026, 11, 7, 6, 0, 0) / 1000);
    const zonelessResult = correlateCertBlastRadius(
      [
        {
          _time: REFERENCE_EPOCH - 60,
          sourcetype: "stream:tcp",
          dest_ip: "198.51.100.44",
          dest_port: 443,
          sni: "checkout.prod.example.com",
          ssl_validity_end: "2026-12-07 06:00:00",
        },
      ],
      buildSampleGraph(),
      { referenceEpoch: expectedUtcEpoch - 3 * 86400 },
    );
    expect(zonelessResult.items[0].cert.certNotAfter).toBe(
      "2026-12-07T06:00:00.000Z",
    );
    expect(zonelessResult.items[0].daysRemaining).toBe(3);

    // 3. Qualified source query failure/timeout returns coverage: "unknown" and unavailableSources
    const timeoutClient: SearchClient = {
      search: vi
        .fn()
        .mockRejectedValue(new Error("Search timed out after 15s")),
    };
    const timeoutResult = await investigateCertBlastRadius(
      timeoutClient,
      {
        earliest: REFERENCE_EPOCH - 3600,
        latest: REFERENCE_EPOCH,
        nowEpoch: REFERENCE_EPOCH,
        requestedSources: ["stream_tcp"],
        indexes: { stream_tcp: "stream_net" },
        schemaQualified: { stream_tcp: true },
        impactGraph: buildSampleGraph(),
      },
      new AbortController().signal,
    );
    expect(timeoutResult.coverage).toBe("unknown");
    expect(timeoutResult.unavailableSources).toEqual([
      {
        source: "stream_tcp",
        status: "unavailable",
        reason: "Search timed out after 15s",
      },
    ]);
    expect(timeoutResult.unqualifiedSources).toEqual([]);
    expect(timeoutResult.summary).toMatch(/unknown/i);
  });
});
