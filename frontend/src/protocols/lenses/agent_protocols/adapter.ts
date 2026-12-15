import {
  agentSpanNormalization,
  AGENT_SPAN_PREDICATE,
} from "../../../agents/queries";
import { literal } from "../../../data/evidence";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
  ProtocolConfiguration,
  ProtocolFilter,
  ProtocolKpi,
  ProtocolLensId,
  ProtocolLensSummary,
  ProtocolMatrixCell,
  ProtocolRequest,
  ProtocolSourceOutcome,
  ProtocolStatus,
} from "../../shared/contract";
import { buildAllowedFieldsClause } from "../../shared/fields";
import { formatCount } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
} from "../../shared/runner";
import {
  DEFAULT_AGENT_PROTOCOLS_THRESHOLDS,
  resolveAgentProtocolsThresholds,
  validateAgentProtocolsExtra,
} from "./validate";

export {
  DEFAULT_AGENT_PROTOCOLS_THRESHOLDS,
  resolveAgentProtocolsThresholds,
  validateAgentProtocolsExtra,
};

export const AGENT_PROTOCOLS_HTTP_SOURCETYPES = [
  "stream:http",
  "otel:traces",
  "cilium:hubble:flow",
] as const;

const AGENT_PROTOCOLS_AUTO_SOURCETYPES = [
  "otel:traces",
  "stream:http",
] as const;

export const AGENT_PROTOCOLS_OTEL_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "service.name",
  "k8s.cluster.name",
  "k8s.namespace.name",
  "k8s.pod.name",
  "status_code",
  "duration_ms",
  "error.type",
  "server.address",
  "gen_ai.operation.name",
  "gen_ai.agent.name",
  "gen_ai.conversation.id",
  "gen_ai.provider.name",
  "gen_ai.system",
  "gen_ai.request.model",
  "gen_ai.response.model",
  "gen_ai.response.finish_reasons",
  "gen_ai.tool.name",
  "mcp.method.name",
  "trace_id",
  "span_id",
] as const;

export const AGENT_PROTOCOLS_WIRE_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "status",
  "http_status",
  "method",
  "time_taken",
  "bytes_out",
  "sni",
  "server.address",
  "service.name",
  "k8s.pod.name",
  "k8s.namespace.name",
  "k8s.cluster.name",
] as const;

const AI_ENDPOINT_SNIS = [
  "api.openai.com",
  "api.anthropic.com",
  "api.groq.com",
  "generativelanguage.googleapis.com",
];

export interface AgentProtocolsRow {
  id: string;
  attention?: boolean;
  workload: string;
  endpoint: string;
  status: ProtocolStatus;
  calls: number;
  errors: number;
  p95Ms: number;
  instrumented: boolean;
}

export interface AgentProtocolsInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: AgentProtocolsRow[];
  cells: ProtocolMatrixCell[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  checkedAt: number;
  bannerState?: "empty" | "unavailable" | "partial" | "stale_config";
  bannerReason?: string;
}

export interface InvestigateAgentProtocolsOptions {
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
  skipConfigRecheck?: boolean;
}

export function emptyAgentProtocolsResult(
  scope: string,
  live: boolean,
): AgentProtocolsInvestigationResult {
  return {
    verdict: live
      ? `No active source profile covers scope "${scope || "default"}".`
      : "Not covered — connect to Splunk with a configured agent_protocols profile.",
    verdictStatus: "not_covered",
    coverageStatus: "not_covered",
    coverageLabel: "Not covered",
    kpis: [
      {
        id: "calls",
        label: "AI API calls",
        value: "—",
        unit: "calls",
        status: "not_covered",
      },
      {
        id: "errors",
        label: "5xx / 429",
        value: "—",
        unit: "%",
        status: "not_covered",
      },
      {
        id: "p95",
        label: "p95 latency",
        value: "—",
        unit: "ms",
        status: "not_covered",
      },
      {
        id: "shadow",
        label: "Shadow AI",
        value: "—",
        unit: "workloads",
        status: "not_covered",
      },
    ],
    rows: [],
    cells: [],
    outcomes: [],
    capped: false,
    checkedAt: Date.now(),
    bannerState: "unavailable",
    bannerReason:
      "Not covered — no agent_protocols profile is configured for this scope.",
  };
}

export function matchesAgentProtocolEndpoints(
  row: Pick<AgentProtocolsRow, "workload" | "endpoint">,
  filter?: ProtocolFilter,
): boolean {
  if (!filter?.src && !filter?.dst) return true;
  const src = filter.src?.toLowerCase();
  const dst = filter.dst?.toLowerCase();
  const workload = row.workload.toLowerCase();
  const endpoint = row.endpoint.toLowerCase();
  if (filter.bidirectional) {
    const srcHit = !src || workload.includes(src) || endpoint.includes(src);
    const dstHit = !dst || workload.includes(dst) || endpoint.includes(dst);
    return srcHit && dstHit;
  }
  if (src && !workload.includes(src)) return false;
  if (dst && !endpoint.includes(dst)) return false;
  return true;
}

function buildFilterPredicates(
  sourcetype: (typeof AGENT_PROTOCOLS_HTTP_SOURCETYPES)[number],
  filter?: ProtocolFilter,
): string {
  if (!filter?.src && !filter?.dst) return "";
  const srcFields =
    sourcetype === "otel:traces"
      ? [
          '"service.name"',
          '"k8s.pod.name"',
          '"gen_ai.agent.name"',
          '"attributes.gen_ai.agent.name"',
          "host",
        ]
      : ["src_ip", '"k8s.pod.name"', "host"];
  const dstFields =
    sourcetype === "otel:traces"
      ? [
          '"server.address"',
          '"attributes.server.address"',
          '"gen_ai.provider.name"',
          '"attributes.gen_ai.provider.name"',
        ]
      : ["sni", '"server.address"', "dest_ip"];
  const clauses: string[] = [];
  const orClause = (fields: readonly string[], raw: string): string => {
    const val = literal(raw, 128);
    return `(${fields.map((field) => `${field}="${val}"`).join(" OR ")})`;
  };
  if (filter.bidirectional) {
    const allFields = [...srcFields, ...dstFields];
    if (filter.src) clauses.push(orClause(allFields, filter.src));
    if (filter.dst) clauses.push(orClause(allFields, filter.dst));
  } else {
    if (filter.src) clauses.push(orClause(srcFields, filter.src));
    if (filter.dst) clauses.push(orClause(dstFields, filter.dst));
  }
  return clauses.length ? ` ${clauses.join(" ")}` : "";
}

export function buildAgentProtocolsSearch(options: {
  index: string;
  sourcetype: (typeof AGENT_PROTOCOLS_HTTP_SOURCETYPES)[number];
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const index = literal(options.index);
  const headLimit =
    Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))) + 1;
  const filterClause = buildFilterPredicates(
    options.sourcetype,
    options.filter,
  );
  if (options.sourcetype === "otel:traces") {
    const table = buildAllowedFieldsClause(
      "agent_protocols",
      AGENT_PROTOCOLS_OTEL_FIELDS,
    );
    return (
      `search index=${index} sourcetype="otel:traces" ${AGENT_SPAN_PREDICATE}${filterClause} ` +
      `| head 2048 ` +
      `${agentSpanNormalization()} ` +
      `| eval tool_key=coalesce('gen_ai.tool.call.id', span_id) ` +
      `| dedup keepempty=true tool_key span_kind ` +
      `| head ${headLimit} ${table}`
    );
  }
  const table = buildAllowedFieldsClause(
    "agent_protocols",
    AGENT_PROTOCOLS_WIRE_FIELDS,
  );
  const sni = AI_ENDPOINT_SNIS.map((name) => `sni="${literal(name)}"`).join(
    " OR ",
  );
  const kind =
    options.sourcetype === "cilium:hubble:flow"
      ? `sourcetype="cilium:hubble:flow"`
      : `sourcetype="stream:http"`;
  return `search index=${index} ${kind} (${sni})${filterClause} | head ${headLimit} ${table}`;
}

function text(row: Record<string, unknown>, key: string): string {
  const value = row[key];
  return typeof value === "string" && value.trim() ? value.trim() : "";
}

function number(row: Record<string, unknown>, key: string): number {
  const value = Number(row[key]);
  return Number.isFinite(value) ? value : 0;
}

function rowStatus(
  errors: number,
  calls: number,
  p95Ms: number,
  instrumented: boolean,
  thresholds: { errorRateWarnPct: number; latencyWarnMs: number },
): ProtocolStatus {
  if (!instrumented) return "attention";
  const errorPct = calls ? (errors / calls) * 100 : 0;
  if (
    errorPct >= thresholds.errorRateWarnPct ||
    p95Ms >= thresholds.latencyWarnMs
  )
    return "attention";
  return "ok";
}

export async function investigateAgentProtocols(
  client: SearchClient | undefined,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal?: AbortSignal,
  options?: InvestigateAgentProtocolsOptions,
): Promise<AgentProtocolsInvestigationResult> {
  const profiles = selectActiveProfiles(
    configuration.profiles,
    "agent_protocols",
    request.scope,
    request.earliest,
    request.latest,
  );
  if (!profiles.length) return emptyAgentProtocolsResult(request.scope, true);
  if (profiles.some((profile) => profile.rotationPolicyConflict)) {
    return {
      ...emptyAgentProtocolsResult(request.scope, true),
      verdict:
        "Agent protocol policy changed during this window; narrow the time range or requalify the profiles.",
      verdictStatus: "unknown",
      coverageStatus: "unknown",
      coverageLabel: "Incompatible policy",
      bannerState: "unavailable",
      bannerReason:
        "Adjacent agent_protocols profiles have different source or attention thresholds.",
      outcomes: profiles.map((profile) => ({
        source: profile.source,
        profile: profile.id,
        state: "unavailable" as const,
        detail:
          "Incompatible agent_protocols policy across the selected window.",
      })),
    };
  }
  if (!client || !signal) {
    return {
      ...emptyAgentProtocolsResult(request.scope, true),
      verdict:
        "Click Investigate to inspect MCP, LLM API, and Shadow AI egress.",
      verdictStatus: "unknown",
      coverageStatus: "unknown",
      coverageLabel: "Not checked",
      bannerState: undefined,
      bannerReason: undefined,
      kpis: emptyAgentProtocolsResult(request.scope, true).kpis.map((kpi) => ({
        ...kpi,
        status: "unknown",
        value: "—",
      })),
      outcomes: profiles.map((profile) => ({
        source: profile.source,
        profile: profile.id,
        state: "unavailable" as const,
        detail: "Investigation has not run for this window.",
      })),
    };
  }
  const searchClient = client;
  const abortSignal = signal;
  if (options?.skipConfigRecheck || !configuration.fingerprint) {
    return investigateAgentProtocolsBody();
  }
  try {
    return await withProtocolConfigRecheck(
      configuration.fingerprint,
      options?.profileValidators ?? {},
      investigateAgentProtocolsBody,
      abortSignal,
    );
  } catch (error) {
    if (error instanceof ProtocolConfigurationChangedError) {
      return {
        ...emptyAgentProtocolsResult(request.scope, true),
        verdict: error.message,
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Stale config",
        bannerState: "stale_config",
        bannerReason: error.message,
      };
    }
    throw error;
  }

  async function investigateAgentProtocolsBody(): Promise<AgentProtocolsInvestigationResult> {
    const defaultThresholds = resolveAgentProtocolsThresholds(
      profiles[0]?.extra,
    );
    const outcomes: ProtocolSourceOutcome[] = [];
    const instrumentedPairs = new Set<string>();
    const allDurations: number[] = [];
    const buckets = new Map<
      string,
      {
        calls: number;
        errors: number;
        durations: number[];
        thresholds: { errorRateWarnPct: number; latencyWarnMs: number };
      }
    >();
    let capped = false;
    for (const profile of profiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      abortSignal.throwIfAborted();
      const profileThresholds = resolveAgentProtocolsThresholds(profile.extra);
      const sourceKind = profileThresholds.sourceKind;
      if (sourceKind === "firewall" || sourceKind === "hubble") {
        outcomes.push({
          source: profile.index,
          profile: profile.id,
          state: "unavailable",
          detail:
            sourceKind === "firewall"
              ? "Firewall sourceKind is not bound; keep agent_protocols on otel_traces or stream_http."
              : "Hubble sourceKind is not bound until destination DNS fields are qualified; keep agent_protocols on otel_traces or stream_http.",
        });
        continue;
      }
      const kinds =
        sourceKind === "otel_traces"
          ? (["otel:traces"] as const)
          : sourceKind === "stream_http"
            ? (["stream:http"] as const)
            : AGENT_PROTOCOLS_AUTO_SOURCETYPES;
      for (const sourcetype of kinds) {
        const spl = buildAgentProtocolsSearch({
          index: profile.index,
          sourcetype,
          filter: request.filter,
        });
        const result = await runBoundedProtocolSearch(searchClient, {
          lens: "agent_protocols",
          profile,
          spl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          signal: abortSignal,
          keySuffix: sourcetype,
        });
        outcomes.push(result.outcome);
        if (result.capped) capped = true;
        for (const row of result.rows) {
          const workload =
            sourcetype === "otel:traces"
              ? text(row, "service.name") ||
                text(row, "k8s.pod.name") ||
                text(row, "gen_ai.agent.name") ||
                text(row, "host") ||
                "unknown"
              : text(row, "k8s.pod.name") ||
                text(row, "src_ip") ||
                text(row, "service.name") ||
                text(row, "host") ||
                "unknown";
          const endpoint =
            text(row, "server.address") ||
            text(row, "sni") ||
            text(row, "gen_ai.provider.name") ||
            text(row, "dest_ip") ||
            "unknown";
          if (
            !matchesAgentProtocolEndpoints(
              { workload, endpoint },
              request.filter,
            )
          )
            continue;
          const key = `${workload}\0${endpoint}`;
          const bucket = buckets.get(key) ?? {
            calls: 0,
            errors: 0,
            durations: [],
            thresholds: profileThresholds,
          };
          bucket.calls += 1;
          const statusCode =
            text(row, "status_code") ||
            text(row, "http_status") ||
            text(row, "status");
          if (
            /^(5\d\d|429|STATUS_CODE_ERROR)$/i.test(statusCode) ||
            text(row, "error.type")
          )
            bucket.errors += 1;
          const durationMs =
            sourcetype === "stream:http"
              ? number(row, "time_taken") / 1000
              : number(row, "duration_ms");
          if (durationMs > 0) {
            bucket.durations.push(durationMs);
            allDurations.push(durationMs);
          }
          buckets.set(key, bucket);
          if (
            sourcetype === "otel:traces" &&
            (text(row, "gen_ai.agent.name") || text(row, "mcp.method.name"))
          )
            instrumentedPairs.add(key);
        }
      }
    }
    const percentile95 = (values: readonly number[]): number => {
      if (!values.length) return 0;
      const sorted = [...values].sort((a, b) => a - b);
      const index = Math.min(
        sorted.length - 1,
        Math.max(0, Math.ceil(sorted.length * 0.95) - 1),
      );
      return sorted[index];
    };
    const rows: AgentProtocolsRow[] = [...buckets.entries()]
      .map(([key, bucket]) => {
        const [workload, endpoint] = key.split("\0");
        const instrumentedRow = instrumentedPairs.has(key);
        const p95Ms = Math.round(percentile95(bucket.durations));
        const status = rowStatus(
          bucket.errors,
          bucket.calls,
          p95Ms,
          instrumentedRow,
          bucket.thresholds,
        );
        return {
          id: `${workload}:${endpoint}`,
          attention: status === "attention",
          workload,
          endpoint,
          status,
          calls: bucket.calls,
          errors: bucket.errors,
          p95Ms,
          instrumented: instrumentedRow,
        };
      })
      .sort(
        (a, b) =>
          Number(b.attention) - Number(a.attention) || b.calls - a.calls,
      );
    const cells: ProtocolMatrixCell[] = rows.map((row) => ({
      row: row.workload,
      col: row.endpoint,
      status: row.status,
      value: formatCount(row.calls),
      count: row.calls,
      detail: row.instrumented ? "Instrumented" : "Shadow AI",
      itemId: row.id,
    }));
    const totalCalls = rows.reduce((sum, row) => sum + row.calls, 0);
    const totalErrors = rows.reduce((sum, row) => sum + row.errors, 0);
    const shadow = rows.filter((row) => !row.instrumented).length;
    const p95 = percentile95(allDurations);
    const errorPct = totalCalls ? (totalErrors / totalCalls) * 100 : 0;
    const attention = rows.some((row) => row.status === "attention");
    const none = rows.length === 0;
    const anyBlocked = outcomes.some((outcome) => outcome.state === "blocked");
    const anyUnavailable = outcomes.some(
      (outcome) => outcome.state === "unavailable",
    );
    const anySuccess = outcomes.some(
      (outcome) => outcome.state === "complete" || outcome.state === "partial",
    );
    let verdictStatus: ProtocolStatus = none
      ? "none_observed"
      : attention
        ? "attention"
        : "ok";
    let verdict = none
      ? "None observed — no MCP, LLM API, or Shadow AI egress in this window."
      : attention
        ? `${shadow} Shadow AI workload(s) or transport errors need review.`
        : "MCP and LLM API transport looks healthy; no Shadow AI egress.";
    if (!anySuccess && (anyBlocked || anyUnavailable)) {
      verdictStatus = anyBlocked ? "unknown" : "not_covered";
      verdict = anyBlocked
        ? "Unknown — caller lacks access to one or more agent protocol indexes."
        : "Not covered — agent protocol sources did not answer.";
    } else if (anyBlocked || anyUnavailable || capped) {
      verdictStatus = "attention";
      verdict = `${verdict.replace(/\.$/, "")}, but one or more sources were capped, blocked, or unavailable.`;
    }
    const degraded = capped || anyBlocked || anyUnavailable;
    return {
      verdict,
      verdictStatus,
      coverageStatus: verdictStatus,
      coverageLabel:
        verdictStatus === "ok"
          ? "OK"
          : verdictStatus === "attention"
            ? "Attention"
            : verdictStatus === "not_covered"
              ? "Not covered"
              : verdictStatus === "unknown"
                ? "Unknown"
                : "None observed",
      kpis: [
        {
          id: "calls",
          label: "AI API calls",
          value: formatCount(totalCalls),
          unit: "calls",
          status: verdictStatus,
        },
        {
          id: "errors",
          label: "5xx / 429",
          value: errorPct.toFixed(1),
          unit: "%",
          status:
            errorPct >= defaultThresholds.errorRateWarnPct
              ? "attention"
              : verdictStatus,
        },
        {
          id: "p95",
          label: "p95 latency",
          value: String(Math.round(p95)),
          unit: "ms",
          status:
            p95 >= defaultThresholds.latencyWarnMs
              ? "attention"
              : verdictStatus,
        },
        {
          id: "shadow",
          label: "Shadow AI",
          value: formatCount(shadow),
          unit: "workloads",
          status: shadow ? "attention" : verdictStatus,
        },
      ],
      rows,
      cells,
      outcomes,
      capped,
      checkedAt: Date.now(),
      bannerState:
        !anySuccess && (anyBlocked || anyUnavailable)
          ? "unavailable"
          : degraded
            ? "partial"
            : none
              ? "empty"
              : undefined,
      bannerReason:
        !anySuccess && (anyBlocked || anyUnavailable)
          ? verdict
          : degraded
            ? capped
              ? "Results were capped at 256 rows."
              : "One or more agent protocol sources were blocked or unavailable."
            : none
              ? "None observed — no matching agent or AI egress events."
              : undefined,
    };
  }
}

export async function summarizeAgentProtocols(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateAgentProtocolsOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateAgentProtocols(
    client,
    request,
    configuration,
    signal,
    options,
  );
  return {
    lens: "agent_protocols",
    status: result.verdictStatus,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}

export function agentProtocolsProfile(
  profile: BaseProtocolProfile,
): BaseProtocolProfile {
  validateAgentProtocolsExtra(profile.extra);
  return profile;
}
