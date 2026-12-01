import { describe, expect, it } from "vitest";
import {
  parseProtocolLink,
  parseProtocolProfiles,
  protocolLink,
  validateProtocolRequest,
} from "./inputs";
import { validateEnterpriseL7Extra } from "./lenses/enterprise_l7/validate";
import { validateRoutingExtra } from "./lenses/routing/validate";
import { validateTcpTlsExtra } from "./lenses/tcp_tls/validate";

const NOW = 1800000000;

describe("protocol profile index sharing", () => {
  const base = {
    validFrom: NOW - 3600,
    validUntil: NOW + 3600,
  };
  const tcp = (
    id: string,
    scope: string,
    observer: string,
    extra?: object,
  ) => ({
    id,
    source: "protocol_tcp_tls",
    lens: "tcp_tls",
    scope,
    index: "netflow",
    observer,
    ...base,
    ...(extra ? { extra } : {}),
  });
  const validators = {
    tcp_tls: validateTcpTlsExtra,
    routing: validateRoutingExtra,
    enterprise_l7: validateEnterpriseL7Extra,
  };

  it("allows stream:tcp and NetFlow fallback profiles on one index in one scope", () => {
    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          tcp("tcp-stream", "dc1", "streamfwd", { sourcetype: "stream:tcp" }),
          tcp("tcp-nf", "dc1", "collector", {
            sourcetype: "stream:netflow",
          }),
        ],
      },
      validators,
    );
    expect(profiles).toHaveLength(2);
    expect(profiles.every((p) => !p.sharedIndexScopes)).toBe(true);
  });

  it("rejects two observers with an identical selector that would double-count", () => {
    expect(() =>
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [
            tcp("tcp-a", "dc1", "sensor-a", { sourcetype: "stream:tcp" }),
            tcp("tcp-b", "dc1", "sensor-b", { sourcetype: "stream:tcp" }),
          ],
        },
        validators,
      ),
    ).toThrow(/ambiguous or duplicate/);
  });

  it("accepts a staggered rotation successor but rejects nested duplicates", () => {
    const rotated = (id: string, validFrom: number, validUntil: number) => ({
      ...tcp(id, "dc1", "streamfwd", { sourcetype: "stream:tcp" }),
      validFrom,
      validUntil,
    });
    expect(
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [
            rotated("tcp-old", NOW - 7200, NOW + 600),
            rotated("tcp-new", NOW - 600, NOW + 7200),
          ],
        },
        validators,
      ).map((p) => p.id),
    ).toEqual(["tcp-new", "tcp-old"]);
    expect(() =>
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [
            rotated("tcp-outer", NOW - 7200, NOW + 7200),
            rotated("tcp-inner", NOW - 600, NOW + 600),
          ],
        },
        validators,
      ),
    ).toThrow(/ambiguous or duplicate/);
  });

  it("rejects rotations or observer pairs whose selections only partly overlap", () => {
    const parse = (...profiles: object[]) =>
      parseProtocolProfiles({ version: 1, profiles }, validators);
    const staggered = (
      id: string,
      observer: string,
      extra: object | undefined,
      later: boolean,
    ) => ({
      ...tcp(id, "dc1", observer, extra),
      validFrom: later ? NOW - 600 : NOW - 7200,
      validUntil: later ? NOW + 7200 : NOW + 600,
    });
    // Narrowing successor: collapsing to it would drop the older profile's events.
    expect(() =>
      parse(
        staggered("tcp-all", "streamfwd", undefined, false),
        staggered("tcp-only", "streamfwd", { sourcetype: "stream:tcp" }, true),
      ),
    ).toThrow(/ambiguous or duplicate/);
    // Overlapping sourcetype lists would count stream:sip twice.
    const l7 = (id: string, observer: string, sourcetypes: string[]) => ({
      id,
      source: "protocol_enterprise_l7",
      lens: "enterprise_l7",
      scope: "dc1",
      index: "netflow",
      observer,
      ...base,
      extra: { sourcetypes },
    });
    expect(() =>
      parse(
        l7("l7-a", "sensor-a", ["stream:smb", "stream:sip"]),
        l7("l7-b", "sensor-b", ["stream:sip", "stream:rtp"]),
      ),
    ).toThrow(/ambiguous or duplicate/);
    expect(
      parse(
        l7("l7-a", "sensor-a", ["stream:smb"]),
        l7("l7-b", "sensor-b", ["stream:sip", "stream:rtp"]),
      ),
    ).toHaveLength(2);
    // An everything-selecting profile overlaps any explicit one on its index.
    expect(() =>
      parse(
        tcp("tcp-all", "dc1", "sensor-a"),
        tcp("tcp-only", "dc1", "sensor-b", { sourcetype: "stream:tcp" }),
      ),
    ).toThrow(/ambiguous or duplicate/);
  });

  it("validates the optional dmeLookbackDays profile field", () => {
    const parse = (dmeLookbackDays: unknown) =>
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [{ ...tcp("tcp-a", "dc1", "streamfwd"), dmeLookbackDays }],
        },
        validators,
      );
    expect(parse(30)[0].dmeLookbackDays).toBe(30);
    expect(parse(undefined)[0].dmeLookbackDays).toBeUndefined();
    for (const bad of [0, 366, 1.5, "30"]) {
      expect(() => parse(bad)).toThrow(/dmeLookbackDays/);
    }
  });

  it("annotates scopes that read the same events from one index", () => {
    const routing = (id: string, scope: string) => ({
      id,
      source: "protocol_routing",
      lens: "routing",
      scope,
      index: "cisco_dc",
      observer: "dcn-ta",
      ...base,
    });
    const profiles = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          routing("rt-dc1", "dc1"),
          routing("rt-dc2", "dc2"),
          tcp("tcp-dc1", "dc1", "s1", { sourcetype: "stream:tcp" }),
          tcp("tcp-dc2", "dc2", "s2", { sourcetype: "stream:netflow" }),
        ],
      },
      validators,
    );
    const byId = Object.fromEntries(profiles.map((p) => [p.id, p]));
    expect(byId["rt-dc1"].sharedIndexScopes).toEqual(["dc2"]);
    expect(byId["rt-dc2"].sharedIndexScopes).toEqual(["dc1"]);
    expect(byId["tcp-dc1"].sharedIndexScopes).toBeUndefined();
    expect(byId["tcp-dc2"].sharedIndexScopes).toBeUndefined();
  });

  it("ignores sharedIndexScopes supplied in the stored document", () => {
    const [profile] = parseProtocolProfiles(
      {
        version: 1,
        profiles: [
          { ...tcp("tcp-a", "dc1", "s1"), sharedIndexScopes: ["forged"] },
        ],
      },
      validators,
    );
    expect(profile.sharedIndexScopes).toBeUndefined();
  });
});

describe("protocol inputs and URL contract", () => {
  it("parses valid p_* link parameters and round-trips", () => {
    const params = protocolLink(
      {
        lens: "tcp_tls",
        scope: "prod:dc1",
        earliest: NOW - 900,
        latest: NOW - 60,
        view: "matrix",
        filter: { src: "10.0.0.1", dst: "10.0.0.2", vni: "5001" },
        item: "pair-1",
      },
      NOW,
    );
    expect(parseProtocolLink(params, NOW)).toEqual({
      lens: "tcp_tls",
      scope: "prod:dc1",
      earliest: NOW - 900,
      latest: NOW - 60,
      view: "matrix",
      filter: { src: "10.0.0.1", dst: "10.0.0.2", vni: "5001" },
      item: "pair-1",
    });
  });

  it("round-trips extra metric ids and drops unknown or pinned catalog ids", () => {
    const params = protocolLink(
      {
        lens: "ai_fabric",
        scope: "prod:dc1",
        view: "overview",
        extraMetrics: ["symbol_errors", "pfc_watchdog", "not_a_metric"],
      },
      NOW,
    );
    expect(params.get("p_xmet")).toBe("symbol_errors");
    expect(parseProtocolLink(params, NOW).extraMetrics).toEqual([
      "symbol_errors",
    ]);
    expect(() =>
      parseProtocolLink(
        new URLSearchParams("p_lens=ai_fabric&p_xmet=rdma_*"),
        NOW,
      ),
    ).toThrow(/Invalid extra metric selection/);
  });

  it("rejects unknown p_* keys, duplicate keys, bad scopes, and >3600s windows", () => {
    expect(() =>
      parseProtocolLink(new URLSearchParams("p_unknown=1"), NOW),
    ).toThrow(/unsupported/i);
    expect(() =>
      parseProtocolLink(
        new URLSearchParams("p_lens=tcp_tls&p_lens=dns_ops"),
        NOW,
      ),
    ).toThrow(/unsupported/i);
    expect(() =>
      parseProtocolLink(new URLSearchParams("p_scope=unmapped:foo"), NOW),
    ).toThrow(/unsupported/i);
    expect(() =>
      parseProtocolLink(
        new URLSearchParams(`p_earliest=${NOW - 7200}&p_latest=${NOW}`),
        NOW,
      ),
    ).toThrow(/up to one hour/i);
    expect(() =>
      parseProtocolLink(new URLSearchParams("p_vni=99999999"), NOW),
    ).toThrow(/VNI/i);
  });

  it("validates protocol requests fail-closed", () => {
    const req = validateProtocolRequest(
      {
        version: 1,
        lens: "dns_ops",
        scope: "lab:dc1",
        earliest: NOW - 600,
        latest: NOW - 10,
      },
      NOW,
    );
    expect(req.lens).toBe("dns_ops");
    expect(() =>
      validateProtocolRequest({ version: 2, lens: "dns_ops" }, NOW),
    ).toThrow();
  });

  it("parses adm_protocol_profiles envelope and runs per-lens extra validators", () => {
    const valid = {
      version: 1,
      profiles: [
        {
          id: "tcp-dc1",
          source: "protocol_tcp_tls",
          lens: "tcp_tls",
          scope: "lab:dc1",
          index: "netflow",
          observer: "streamfwd-01",
          validFrom: NOW - 3600,
          validUntil: NOW + 3600,
          extra: { rttWarnMs: 50 },
        },
      ],
    };
    const tcpValidator = (extra: Record<string, unknown> | undefined) => {
      if (typeof extra?.rttWarnMs !== "number")
        throw new Error("bad rttWarnMs");
      return { rttWarnMs: extra.rttWarnMs };
    };
    const parsed = parseProtocolProfiles(valid, {
      tcp_tls: tcpValidator,
    });
    expect(parsed).toHaveLength(1);
    expect(parsed[0].extra).toEqual({ rttWarnMs: 50 });

    expect(() => parseProtocolProfiles(valid, {})).toThrow(
      /unvalidated extra/i,
    );

    expect(() =>
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [
            {
              ...valid.profiles[0],
              source: "protocol_dns_ops",
            },
          ],
        },
        {},
      ),
    ).toThrow(/does not match lens/i);

    expect(() =>
      parseProtocolProfiles(
        {
          version: 1,
          profiles: [
            valid.profiles[0],
            { ...valid.profiles[0], id: "tcp-dc1-dup" },
          ],
        },
        { tcp_tls: tcpValidator },
      ),
    ).toThrow(/ambiguous or duplicate/i);

    expect(parseProtocolProfiles(undefined)).toEqual([]);
  });

  it("validates and round-trips port, bidirectional, and interface filters", () => {
    const urlParams = protocolLink(
      {
        lens: "tcp_tls",
        scope: "prod:dc1",
        view: "overview",
        filter: {
          src: "10.0.0.1",
          dst: "10.0.0.2",
          port: "443",
          bidirectional: true,
          iface: "eth1/1",
        },
      },
      1800000000,
    );
    expect(urlParams.get("p_port")).toBe("443");
    expect(urlParams.get("p_bidir")).toBe("1");
    expect(urlParams.get("p_iface")).toBe("eth1/1");

    const parsed = parseProtocolLink(urlParams, 1800000000);
    expect(parsed.filter).toEqual({
      src: "10.0.0.1",
      dst: "10.0.0.2",
      port: "443",
      bidirectional: true,
      iface: "eth1/1",
    });

    expect(() =>
      parseProtocolLink(new URLSearchParams("p_port=70000"), 1800000000),
    ).toThrow(/Port must be/i);
    expect(() =>
      parseProtocolLink(new URLSearchParams("p_bidir=2"), 1800000000),
    ).toThrow(/unsupported/i);
    expect(() =>
      parseProtocolLink(
        new URLSearchParams("p_iface=eth1/1|delete"),
        1800000000,
      ),
    ).toThrow(/Invalid interface/i);
  });

  it("round-trips 7-day metrics windows with p_wmode=metrics and rejects >1h in events mode", () => {
    const now = 1800000000;
    const sevenDays = 7 * 86400;
    const metricsQs = protocolLink(
      {
        lens: "interface_health",
        scope: "prod:dc1",
        earliest: now - sevenDays,
        latest: now,
        windowMode: "metrics",
        view: "overview",
      },
      now,
    );
    expect(metricsQs.get("p_wmode")).toBe("metrics");
    const parsed = parseProtocolLink(metricsQs, now);
    expect(parsed.windowMode).toBe("metrics");
    expect(parsed.latest! - parsed.earliest!).toBe(sevenDays);

    expect(() =>
      protocolLink(
        {
          lens: "tcp_tls",
          scope: "prod:dc1",
          earliest: now - sevenDays,
          latest: now,
          view: "overview",
        },
        now,
      ),
    ).toThrow(/up to one hour/i);
  });
});
