import { describe, it, expect, vi } from "vitest";
import type { SearchRequest, RunResult } from "../../data/searchClient";
import { discoverProtocols } from "./discovery";
import { PROTOCOL_LENS_IDS } from "./contract";
const win = { earliest: 1000, latest: 1900, scope: "lab", profiles: [] };
const result = (rows: RunResult["rows"] = []): RunResult => ({
  rows,
  warnings: [],
  errors: [],
});
function run(...responses: RunResult[]) {
  const search = vi.fn(async (request: SearchRequest) => {
    request.signal.throwIfAborted();
    return responses.shift() ?? result();
  });
  return {
    search,
    done: discoverProtocols({ search }, win, new AbortController().signal),
  };
}
const events = (...sources: string[]) =>
  result(
    sources.map((sourcetype) => ({
      index: "observed",
      sourcetype,
      count: "10",
    })),
  );
describe("hub discovery", () => {
  it("offers every card from compatible event or metric inputs with no configured profiles", async () => {
    const { done, search } = run(
      events(
        "stream:tcp",
        "stream:dns",
        "cisco:dc:nexus9k:dme",
        "stream:dhcp",
        "stream:icmp",
        "stream:ldap",
        "cisco:sfw:estreamer",
        "stream:arp",
        "stream:mysql",
        "cisco:dc:aci:event",
        "stream:ftp",
        "aws:alb:accesslogs",
        "cisco:sdwan:linkhealth",
        "cisco:dc:nd:congestion",
        "cisco:dnac:devicehealth",
        "cisco:ise:syslog",
        "pan:globalprotect",
        "meraki:airmarshal",
        "cisco:dc:hyperfabric:performance",
        "otel:traces",
        "stream:igmp",
      ),
      events("otel:traces"),
      result([
        {
          index: "metrics",
          metric_name:
            "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.hold-time",
          count: 6,
        },
      ]),
    );
    const { matches, incomplete } = await done;
    expect([...matches.keys()].sort()).toEqual(
      [...PROTOCOL_LENS_IDS, "multicast"].sort(),
    );
    expect(incomplete).toBe(false);
    expect(search).toHaveBeenCalledTimes(3);
    for (const [req] of search.mock.calls) {
      expect(req).toMatchObject({
        earliest: "1000",
        latest: "1900",
        maxRows: 501,
        budget: { serverSeconds: 10, clientMilliseconds: 15000 },
      });
      expect(req.search).not.toMatch(/index=\*|_raw|collect |outputlookup/);
    }
  });
  it("requires specific evidence for agent and multicast activity", async () => {
    const { done, search } = run(
      events(
        "otel:traces",
        "stream:http",
        "stream:netflow",
        "cilium:hubble:flow",
      ),
      result(),
      result(),
    );
    const { matches } = await done;
    expect(matches.has("agent_protocols")).toBe(false);
    expect(matches.has("multicast")).toBe(false);
    const query = search.mock.calls[1][0].search;
    expect(query).toContain("attributes.gen_ai.agent.name");
    expect(query).toContain("mcp.method.name");
    expect(query).toContain("sni=");
    expect(query).toContain('dest_ip="224.0.0.0/4"');
  });
  it("keeps ambiguous matches, rejects unsafe index terms and reports partial probes", async () => {
    const sources = ["a", "b", "a | delete"].map((index) => ({
      index,
      sourcetype: "otel:traces",
      count: 2,
    }));
    const { search, done } = run(
      { ...result(sources), truncated: { shown: 501, total: 900 } },
      result(sources),
      { ...result(), errors: ["denied"] },
    );
    const { matches, incomplete } = await done;
    expect(incomplete).toBe(true);
    expect(matches.get("agent_protocols")?.map((r) => r.index)).toEqual([
      "a",
      "b",
    ]);
    expect(search.mock.calls[1][0].search).not.toContain("delete");
  });
  it("preserves independent metric evidence when event metadata fails", async () => {
    const { done } = run(
      { ...result(), errors: ["failed"] },
      result([{ index: "metrics", metric_name: "ntp.offset", count: 2 }]),
    );
    const d = await done;
    expect(d.incomplete).toBe(true);
    expect(d.matches.has("mgmt_plane")).toBe(true);
  });
  it("rejects oversized windows and cancelled requests before searching", async () => {
    const search = vi.fn();
    await expect(
      discoverProtocols(
        { search },
        { ...win, latest: 5000 },
        new AbortController().signal,
      ),
    ).rejects.toThrow();
    await expect(
      discoverProtocols({ search }, win, AbortSignal.abort()),
    ).rejects.toThrow();
    expect(search).not.toHaveBeenCalled();
  });
});
