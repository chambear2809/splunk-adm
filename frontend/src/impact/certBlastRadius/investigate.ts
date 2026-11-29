import {
  requireNoSearchErrors,
  SearchAccessDeniedError,
  type SearchClient,
} from "../../data/searchClient";
import { correlateCertBlastRadius } from "./correlate";
import { normalizeCertRows } from "./normalize";
import {
  buildCertExpirySearch,
  CERT_DEFAULT_MAX_ROWS,
  describeUnqualifiedCertSource,
  validateCertIndex,
} from "./search";
import type {
  CertBlastRadiusResult,
  CertImpactGraphInput,
  CertSourceKind,
  NormalizedCertRecord,
  UnavailableCertSource,
  UnqualifiedCertSource,
} from "./types";

export interface InvestigateCertBlastRadiusRequest {
  earliest: number;
  latest: number;
  /** Optional wall-clock epoch (seconds) used for expiry math; defaults to `Date.now() / 1000`. */
  nowEpoch?: number;
  indexes: Partial<Record<CertSourceKind, string>>;
  requestedSources?: readonly CertSourceKind[];
  schemaQualified?: Partial<Record<CertSourceKind, boolean>>;
  impactGraph?: CertImpactGraphInput;
  maxRows?: number;
  criticalDays?: number;
  warningDays?: number;
}

/**
 * Executes bounded Splunk searches for qualified, configured certificate
 * sources and correlates observed certificates onto the Atlas Impact graph.
 * Unqualified (`otel_tls_check`, `f5_icontrol`) and unconfigured sources fail
 * closed as `not_covered` without issuing Splunk searches.
 */
export async function investigateCertBlastRadius(
  client: SearchClient,
  request: InvestigateCertBlastRadiusRequest,
  signal: AbortSignal,
): Promise<CertBlastRadiusResult> {
  const nowEpoch =
    request.nowEpoch !== undefined
      ? request.nowEpoch
      : Math.floor(Date.now() / 1000);
  if (!Number.isFinite(nowEpoch) || nowEpoch <= 0) {
    throw new Error("nowEpoch must be a positive finite epoch in seconds.");
  }
  const sources: readonly CertSourceKind[] = request.requestedSources ?? [
    "stream_tcp",
    "cisco_ise",
    "otel_tls_check",
    "f5_icontrol",
  ];
  const maxRows = request.maxRows ?? CERT_DEFAULT_MAX_ROWS;
  const normalized: NormalizedCertRecord[] = [];
  const unqualifiedSources: UnqualifiedCertSource[] = [];
  const unavailableSources: UnavailableCertSource[] = [];
  const extraCaveats: string[] = [];
  let anyCapped = false;

  for (const source of sources) {
    const unqualified = describeUnqualifiedCertSource(source);
    if (unqualified) {
      unqualifiedSources.push(unqualified);
      continue;
    }
    if (request.schemaQualified?.[source] !== true) {
      unqualifiedSources.push({
        source,
        status: "not_covered",
        reason: `Certificate source "${source}" is marked unqualified (not_covered).`,
      });
      continue;
    }

    const rawIndex = request.indexes[source];
    if (!rawIndex) {
      unqualifiedSources.push({
        source,
        status: "not_covered",
        reason: `No Splunk index configured for ${source}; failing closed as not_covered.`,
      });
      continue;
    }

    let safeIndex: string;
    try {
      safeIndex = validateCertIndex(rawIndex);
    } catch (err) {
      unqualifiedSources.push({
        source,
        status: "not_covered",
        reason: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    let search: string;
    try {
      search = buildCertExpirySearch({
        source,
        index: safeIndex,
        earliest: request.earliest,
        latest: request.latest,
        maxRows,
        schemaQualified: request.schemaQualified?.[source],
      });
    } catch (err) {
      unqualifiedSources.push({
        source,
        status: "not_covered",
        reason: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    try {
      const result = requireNoSearchErrors(
        await client.search({
          search,
          earliest: String(Math.floor(request.earliest)),
          latest: String(Math.floor(request.latest)),
          maxRows: maxRows + 1,
          allowEmpty: true,
          signal,
          optionalSource:
            source === "stream_tcp" ? "protocol_tcp_tls" : undefined,
          budget: { serverSeconds: 15, clientMilliseconds: 20000 },
        }),
        `cert_blast_radius:${source}`,
      );

      const rows = result.rows.slice(0, maxRows);
      if (result.rows.length > maxRows || result.truncated) {
        anyCapped = true;
        extraCaveats.push(
          `Results for ${source} hit the bounded cap (${maxRows} rows); refine time range or filter to inspect additional certificates.`,
        );
      }

      normalized.push(
        ...normalizeCertRows(rows, {
          source,
          indexName: safeIndex,
          referenceEpoch: nowEpoch,
          schemaQualified: request.schemaQualified?.[source],
        }),
      );
    } catch (err) {
      if (signal.aborted) throw err;
      const reason =
        err instanceof SearchAccessDeniedError
          ? `Splunk denied access to ${source} index "${safeIndex}".`
          : err instanceof Error
            ? err.message
            : `Failed to query ${source}.`;
      unavailableSources.push({
        source,
        status: "unavailable",
        reason,
      });
    }
  }

  const correlated = correlateCertBlastRadius(normalized, request.impactGraph, {
    thresholds: {
      criticalDays: request.criticalDays,
      warningDays: request.warningDays,
    },
    referenceEpoch: nowEpoch,
    unqualifiedSources,
    unavailableSources,
    capped: anyCapped,
  });

  return {
    ...correlated,
    caveats: [...correlated.caveats, ...extraCaveats],
  };
}
