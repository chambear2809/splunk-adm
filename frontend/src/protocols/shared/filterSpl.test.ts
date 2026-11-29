import { describe, expect, it } from "vitest";
import {
  buildFlowEndpointPredicates,
  buildProtocolSearchUrl,
  collectFilterSuggestions,
  ipv4MappedVariants,
  matchesFlowEndpoints,
} from "./filterSpl";

describe("shared protocol flow filter SPL helpers", () => {
  it("builds directional predicates when bidirectional is false/omitted", () => {
    const preds = buildFlowEndpointPredicates({
      filter: { src: "10.0.0.1", dst: "10.0.0.2", port: "443" },
      srcFields: ["src_ip"],
      dstFields: ["dest_ip"],
      portFields: ["dest_port", "src_port"],
    });
    expect(preds).toEqual([
      'src_ip="10.0.0.1"',
      'dest_ip="10.0.0.2"',
      '(dest_port="443" OR src_port="443")',
    ]);
  });

  it("builds bidirectional A <-> B predicates for pair and single endpoint", () => {
    const pair = buildFlowEndpointPredicates({
      filter: { src: "10.0.0.1", dst: "10.0.0.2", bidirectional: true },
      srcFields: ["src_ip"],
      dstFields: ["dest_ip"],
    });
    expect(pair).toEqual([
      '((src_ip="10.0.0.1" AND dest_ip="10.0.0.2") OR (src_ip="10.0.0.2" AND dest_ip="10.0.0.1"))',
    ]);

    const single = buildFlowEndpointPredicates({
      filter: { src: "10.0.0.1", bidirectional: true },
      srcFields: ["src_ip"],
      dstFields: ["dest_ip"],
    });
    expect(single).toEqual(['(src_ip="10.0.0.1" OR dest_ip="10.0.0.1")']);
  });

  it("matches endpoints client-side in directional and bidirectional modes", () => {
    expect(
      matchesFlowEndpoints(
        { src: "10.0.0.1", dst: "10.0.0.2", bidirectional: true, port: "443" },
        "10.0.0.2",
        "10.0.0.1",
        [443, 52100],
      ),
    ).toBe(true);
    expect(
      matchesFlowEndpoints(
        { src: "10.0.0.1", dst: "10.0.0.2", port: "443" },
        "10.0.0.2",
        "10.0.0.1",
        [443],
      ),
    ).toBe(false);
  });

  it("deduplicates and caps autocomplete suggestions", () => {
    expect(
      collectFilterSuggestions(
        ["10.0.0.1", "", "—", "10.0.0.1", "10.0.0.2"],
        2,
      ),
    ).toEqual(["10.0.0.1", "10.0.0.2"]);
  });

  it("ORs IPv4-mapped IPv6 spellings when endpoint variants are requested", () => {
    expect(ipv4MappedVariants("10.42.0.20")).toEqual([
      "0:0:0:0:0:FFFF:0A2A:0014",
      "0:0:0:0:0:ffff:a2a:14",
    ]);
    expect(ipv4MappedVariants("leaf-01")).toEqual([]);
    expect(ipv4MappedVariants("10.0.0.300")).toEqual([]);
    expect(
      buildFlowEndpointPredicates({
        filter: { src: "10.42.0.20" },
        srcFields: ["srcIp"],
        dstFields: ["dstIp"],
        endpointVariants: ipv4MappedVariants,
      }),
    ).toEqual([
      '(srcIp="10.42.0.20" OR srcIp="0:0:0:0:0:FFFF:0A2A:0014" OR srcIp="0:0:0:0:0:ffff:a2a:14")',
    ]);
  });

  it("adds an F5 route-domain wildcard only for IP endpoint values", () => {
    expect(
      buildFlowEndpointPredicates({
        filter: { src: "10.1.1.5", dst: "web-vip" },
        srcFields: ["src_ip"],
        dstFields: ["vip"],
        routeDomainSuffix: true,
      }),
    ).toEqual(['(src_ip="10.1.1.5" OR src_ip="10.1.1.5%*")', 'vip="web-vip"']);
  });

  it("preserves Splunk root_endpoint and locale in protocol search URLs", () => {
    const params = new URLSearchParams({
      q: "search index=main",
      earliest: "1",
      latest: "2",
    });
    expect(
      buildProtocolSearchUrl(params, "/splunk/en-US/app/splunk_adm/protocols"),
    ).toBe(
      "/splunk/en-US/app/splunk_adm/search?q=search+index%3Dmain&earliest=1&latest=2",
    );
    expect(
      buildProtocolSearchUrl(params, "/en-US/app/splunk_adm/protocol-tcp_tls"),
    ).toBe(
      "/en-US/app/splunk_adm/search?q=search+index%3Dmain&earliest=1&latest=2",
    );
    expect(buildProtocolSearchUrl(params, "/")).toBe(
      "/app/splunk_adm/search?q=search+index%3Dmain&earliest=1&latest=2",
    );
    expect(
      buildProtocolSearchUrl(
        params,
        "//evil.example/en-US/app/splunk_adm/protocols",
      ),
    ).toBe(
      "/evil.example/en-US/app/splunk_adm/search?q=search+index%3Dmain&earliest=1&latest=2",
    );
  });
});
