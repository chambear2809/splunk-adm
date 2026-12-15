import { describe, expect, it, vi } from "vitest";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  ProtocolConfiguration,
  ProtocolRequest,
} from "../../shared/contract";
import { LENS_FIELD_ALLOWLISTS } from "../../shared/fields";
import {
  buildAgentProtocolsSearch,
  emptyAgentProtocolsResult,
  investigateAgentProtocols,
  matchesAgentProtocolEndpoints,
  summarizeAgentProtocols,
} from "./adapter";
import { validateAgentProtocolsExtra } from "./validate";

const EARLIEST = 1_764_246_500;
const LATEST = 1_764_247_100;

function makeProfile(
  overrides: Partial<BaseProtocolProfile> = {},
): BaseProtocolProfile {
  return {
    id: "agent-protocols-dc1",
    source: "protocol_agent_protocols",
    lens: "agent_protocols",
    scope: "shop-prod",
    index: "otel",
    observer: "otel-col-01",
    validFrom: EARLIEST - 3600,
    validUntil: LATEST + 3600,
    ...overrides,
  };
}

function makeConfig(
  profiles: BaseProtocolProfile[],
  fingerprint = "fp-agent-protocols",
): ProtocolConfiguration {
  return { profiles, fingerprint };
}

function makeRequest(
  overrides: Partial<ProtocolRequest> = {},
): ProtocolRequest {
  return {
    version: 1,
    lens: "agent_protocols",
    scope: "shop-prod",
    earliest: EARLIEST,
    latest: LATEST,
    ...overrides,
  };
}

describe("agent_protocols contract", () => {
  it("rejects unknown extra keys and prompt fields", () => {
    expect(validateAgentProtocolsExtra(undefined)).toBeUndefined();
    expect(() => validateAgentProtocolsExtra({ unknown: 1 })).toThrow(
      /Unsupported agent_protocols/,
    );
    expect(LENS_FIELD_ALLOWLISTS.agent_protocols).not.toContain(
      "gen_ai.input.messages",
    );
    expect(LENS_FIELD_ALLOWLISTS.agent_protocols).toContain(
      "gen_ai.agent.name",
    );
    expect(LENS_FIELD_ALLOWLISTS.agent_protocols).toContain("mcp.method.name");
    const spl = buildAgentProtocolsSearch({
      index: "otel",
      sourcetype: "otel:traces",
      filter: { src: "incident-triage-agent", dst: "api.openai.com" },
    });
    expect(spl).toContain("dedup keepempty=true tool_key span_kind");
    expect(spl).toContain("head 257");
    expect(spl).toContain('"service.name"="incident-triage-agent"');
    expect(spl).toContain('"server.address"="api.openai.com"');
    expect(spl).not.toMatch(/gen_ai\.input\.messages/);
    expect(spl).not.toMatch(/\b_raw\b/);
  });

  it("dispatches adjacent rotations with one exclusive boundary and rejects gaps", async () => {
    const split = EARLIEST + 250;
    const profile = makeProfile({ extra: { sourceKind: "otel_traces" } });
    const before = { ...profile, id: "before", validUntil: split };
    const after = { ...profile, id: "after", validFrom: split };
    const search = vi.fn<SearchClient["search"]>().mockResolvedValue({
      rows: [{ "service.name": "shop", "server.address": "api.internal" }],
      warnings: [],
      errors: [],
    });
    async function investigate(profiles: BaseProtocolProfile[]) {
      return investigateAgentProtocols(
        { search },
        makeRequest(),
        makeConfig(profiles),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
    }
    await investigate([before, after]);
    expect(
      search.mock.calls.map(([job]) => [job.earliest, job.latest]),
    ).toEqual([
      [String(EARLIEST), String(split)],
      [String(split), String(LATEST)],
    ]);
    search.mockClear();
    const gap = await investigate([before, { ...after, validFrom: split + 1 }]);
    expect(search).not.toHaveBeenCalled();
    expect(
      gap.outcomes.every((outcome) => outcome.state === "unavailable"),
    ).toBe(true);
  });

  it("fails closed when adjacent profiles change attention policy", async () => {
    const split = EARLIEST + 250;
    const before = makeProfile({
      id: "before-policy",
      validUntil: split,
      extra: { sourceKind: "otel_traces", latencyWarnMs: 1000 },
    });
    const after = makeProfile({
      id: "after-policy",
      validFrom: split,
      extra: { sourceKind: "otel_traces", latencyWarnMs: 5000 },
    });
    const search = vi.fn<SearchClient["search"]>();
    const result = await investigateAgentProtocols(
      { search },
      makeRequest(),
      makeConfig([before, after]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.verdictStatus).toBe("unknown");
    expect(result.coverageLabel).toBe("Incompatible policy");
    expect(search).not.toHaveBeenCalled();
  });

  it("fails closed when no profile is configured", async () => {
    const empty = emptyAgentProtocolsResult("shop-prod", true);
    expect(empty.verdictStatus).toBe("not_covered");
    expect(empty.kpis).toHaveLength(4);
    const summary = await summarizeAgentProtocols(
      {} as never,
      {
        version: 1,
        lens: "agent_protocols",
        scope: "shop-prod",
        earliest: 1,
        latest: 2,
      },
      { profiles: [], fingerprint: "none" },
      new AbortController().signal,
    );
    expect(summary.status).toBe("not_covered");
    expect(
      matchesAgentProtocolEndpoints(
        { workload: "incident-triage-agent", endpoint: "api.openai.com" },
        { src: "incident", dst: "openai", bidirectional: true },
      ),
    ).toBe(true);
  });

  it("fails closed to unknown when every source is blocked", async () => {
    const client: SearchClient = {
      search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()),
    };
    const result = await investigateAgentProtocols(
      client,
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "otel_traces" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.verdictStatus).toBe("unknown");
    expect(result.bannerState).toBe("unavailable");
    expect(result.verdictStatus).not.toBe("none_observed");
  });

  it("fails closed to not_covered for unbound firewall and hubble sourceKinds", async () => {
    for (const sourceKind of ["firewall", "hubble"] as const) {
      const result = await investigateAgentProtocols(
        { search: vi.fn() },
        makeRequest(),
        makeConfig([makeProfile({ extra: { sourceKind } })]),
        new AbortController().signal,
        { skipConfigRecheck: true },
      );
      expect(result.verdictStatus).toBe("not_covered");
      expect(result.bannerState).toBe("unavailable");
      expect(result.outcomes[0]?.state).toBe("unavailable");
    }
  });

  it("aggregates OTel + Stream µs latency, keys Instrumented per (workload, endpoint), and marks MCP-only spans instrumented", async () => {
    const client: SearchClient = {
      search: vi
        .fn()
        .mockResolvedValueOnce({
          rows: [
            {
              "service.name": "incident-triage-agent",
              "server.address": "api.openai.com",
              "gen_ai.agent.name": "incident-triage-agent",
              duration_ms: "800",
              status_code: "200",
            },
            {
              "service.name": "mcp-bridge",
              "server.address": "mcp-splunk.internal",
              "mcp.method.name": "tools/call",
              duration_ms: "120",
              status_code: "200",
            },
          ],
          warnings: [],
          errors: [],
        })
        .mockResolvedValueOnce({
          rows: [
            {
              src_ip: "10.42.8.91",
              sni: "api.anthropic.com",
              http_status: "200",
              time_taken: "640000",
            },
          ],
          warnings: [],
          errors: [],
        }),
    };
    const result = await investigateAgentProtocols(
      client,
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.rows).toHaveLength(3);
    const otelRow = result.rows.find(
      (r) => r.workload === "incident-triage-agent",
    );
    expect(otelRow?.instrumented).toBe(true);
    expect(otelRow?.p95Ms).toBe(800);
    const mcpRow = result.rows.find((r) => r.workload === "mcp-bridge");
    expect(mcpRow?.instrumented).toBe(true);
    const shadowRow = result.rows.find((r) => r.workload === "10.42.8.91");
    expect(shadowRow?.instrumented).toBe(false);
    expect(shadowRow?.p95Ms).toBe(640);
    expect(result.verdictStatus).toBe("attention");
  });

  it("detects 256-row cap via head 257 and shows partial banner when zero rows with a blocked source", async () => {
    const rows257 = Array.from({ length: 257 }, (_, i) => ({
      "service.name": "agent-a",
      "server.address": "api.openai.com",
      "gen_ai.agent.name": "agent-a",
      duration_ms: String(100 + (i % 10)),
      status_code: "200",
    }));
    const cappedRes = await investigateAgentProtocols(
      {
        search: vi
          .fn()
          .mockResolvedValueOnce({ rows: rows257, warnings: [], errors: [] }),
      },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "otel_traces" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(cappedRes.capped).toBe(true);
    expect(cappedRes.verdictStatus).toBe("attention");
    expect(cappedRes.bannerState).toBe("partial");

    const partialZero = await investigateAgentProtocols(
      {
        search: vi
          .fn()
          .mockResolvedValueOnce({ rows: [], warnings: [], errors: [] })
          .mockRejectedValueOnce(new SearchAccessDeniedError()),
      },
      makeRequest(),
      makeConfig([makeProfile()]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(partialZero.verdictStatus).toBe("attention");
    expect(partialZero.bannerState).toBe("partial");
  });
});
