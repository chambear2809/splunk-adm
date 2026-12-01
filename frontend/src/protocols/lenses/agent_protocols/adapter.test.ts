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
    });
    expect(spl).toContain("dedup tool_key");
    expect(spl).not.toMatch(/gen_ai\.input\.messages/);
    expect(spl).not.toMatch(/\b_raw\b/);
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

  it("fails closed to not_covered for unbound firewall sourceKind", async () => {
    const result = await investigateAgentProtocols(
      { search: vi.fn() },
      makeRequest(),
      makeConfig([makeProfile({ extra: { sourceKind: "firewall" } })]),
      new AbortController().signal,
      { skipConfigRecheck: true },
    );
    expect(result.verdictStatus).toBe("not_covered");
    expect(result.bannerState).toBe("unavailable");
    expect(result.outcomes[0]?.state).toBe("unavailable");
  });
});
