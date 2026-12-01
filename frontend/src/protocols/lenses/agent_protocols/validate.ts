export type AgentProtocolsSourceKind =
  "auto" | "otel_traces" | "stream_http" | "hubble" | "firewall";

export interface AgentProtocolsExtraConfig {
  sourceKind?: AgentProtocolsSourceKind;
  errorRateWarnPct?: number;
  latencyWarnMs?: number;
}

export interface ResolvedAgentProtocolsThresholds {
  sourceKind: AgentProtocolsSourceKind;
  errorRateWarnPct: number;
  latencyWarnMs: number;
}

export const DEFAULT_AGENT_PROTOCOLS_THRESHOLDS: ResolvedAgentProtocolsThresholds =
  {
    sourceKind: "auto",
    errorRateWarnPct: 5,
    latencyWarnMs: 2000,
  };

const ALLOWED_SOURCE_KINDS = new Set<string>([
  "auto",
  "otel_traces",
  "stream_http",
  "hubble",
  "firewall",
]);

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "errorRateWarnPct",
  "latencyWarnMs",
]);

function assertFiniteInRange(
  value: unknown,
  keyName: string,
  min: number,
  max: number,
  options?: { minExclusive?: boolean },
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(
      `agent_protocols extra.${keyName} must be a finite number.`,
    );
  }
  const tooLow = options?.minExclusive ? value <= min : value < min;
  if (tooLow || value > max) {
    const lower = options?.minExclusive ? `> ${min}` : `>= ${min}`;
    throw new Error(
      `agent_protocols extra.${keyName} must be ${lower} and <= ${max}.`,
    );
  }
  return value;
}

export function resolveAgentProtocolsThresholds(
  extra: Record<string, unknown> | undefined,
): ResolvedAgentProtocolsThresholds {
  const validated = validateAgentProtocolsExtra(extra) ?? {};
  return {
    sourceKind:
      typeof validated.sourceKind === "string" &&
      ALLOWED_SOURCE_KINDS.has(validated.sourceKind)
        ? (validated.sourceKind as AgentProtocolsSourceKind)
        : DEFAULT_AGENT_PROTOCOLS_THRESHOLDS.sourceKind,
    errorRateWarnPct:
      typeof validated.errorRateWarnPct === "number"
        ? validated.errorRateWarnPct
        : DEFAULT_AGENT_PROTOCOLS_THRESHOLDS.errorRateWarnPct,
    latencyWarnMs:
      typeof validated.latencyWarnMs === "number"
        ? validated.latencyWarnMs
        : DEFAULT_AGENT_PROTOCOLS_THRESHOLDS.latencyWarnMs,
  };
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` on `agent_protocols`.
 */
export function validateAgentProtocolsExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    throw new Error("agent_protocols profile extra must be a plain object.");
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported agent_protocols profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind)
    ) {
      throw new Error(
        'agent_protocols extra.sourceKind must be "auto", "otel_traces", "stream_http", "hubble", or "firewall".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.errorRateWarnPct !== undefined) {
    out.errorRateWarnPct = assertFiniteInRange(
      extra.errorRateWarnPct,
      "errorRateWarnPct",
      0,
      100,
      { minExclusive: true },
    );
  }
  if (extra.latencyWarnMs !== undefined) {
    out.latencyWarnMs = assertFiniteInRange(
      extra.latencyWarnMs,
      "latencyWarnMs",
      0,
      60_000,
      { minExclusive: true },
    );
  }
  return Object.keys(out).length ? out : undefined;
}
