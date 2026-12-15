import { optionalJobs } from "../../data/optionalJobs";
import {
  SearchAccessDeniedError,
  requireNoSearchErrors,
  type SearchClient,
} from "../../data/searchClient";
import {
  queuedSearchSignal,
  SEARCH_QUEUE_TIMEOUT_DETAIL,
} from "./searchDeadline";

export type StreamReadinessState = "enabled" | "estimate_only" | "unknown";

export interface StreamReadinessEntry {
  streamId: string;
  state: StreamReadinessState;
  detail: string;
  estimateHosts?: string[];
  enabledHosts?: string[];
}

const STREAM_ID_RE = /^[a-z0-9_]{1,32}$/;
const MAX_READINESS_ROWS = 256;
/** `stream:stats` is periodic; always look back at least this far from `latest`. */
const MIN_READINESS_LOOKBACK_SECONDS = 900;

export function buildStreamReadinessSearch(
  streamIds: readonly string[],
): string {
  const idList = streamIds.map((id) => `"${id}"`).join(", ");
  return (
    `search index=_internal sourcetype="stream:stats" ` +
    `| spath output=stream_obj path=senders{}.streams{} ` +
    `| mvexpand stream_obj ` +
    `| spath input=stream_obj path=id output=stream_id ` +
    `| spath input=stream_obj path=stats_only output=stats_only ` +
    `| where in(stream_id, ${idList}) ` +
    `| stats latest(stats_only) as stats_only by host stream_id ` +
    `| head ${MAX_READINESS_ROWS + 1}`
  );
}

/**
 * Explicit on-demand check of Splunk Stream `stream:stats` (`_internal`) to
 * detect streams stuck in Estimate mode (`statsOnly=true`) per forwarder host.
 *
 * Reads each `senders{}.streams{}` object as a unit so a stream object that
 * omits `stats_only` cannot shift later ids onto the wrong flag. When a
 * `window` is given, checks that window (extended to at least 15 minutes
 * ending at `latest`); otherwise checks the last 15 minutes.
 *
 * Never dispatched automatically on page load. If the caller lacks `_internal`
 * access or no `stream:stats` rows exist, fails safely to `"unknown"`.
 */
export async function checkStreamEstimateMode(
  client: SearchClient,
  streamIds: readonly string[],
  signal: AbortSignal,
  window?: { earliest: number; latest: number },
): Promise<StreamReadinessEntry[]> {
  const validIds = streamIds.filter((id) => STREAM_ID_RE.test(id));
  if (!validIds.length) return [];
  const bounds =
    window &&
    Number.isFinite(window.earliest) &&
    Number.isFinite(window.latest) &&
    window.latest > window.earliest
      ? {
          earliest: String(
            Math.trunc(
              Math.min(
                window.earliest,
                window.latest - MIN_READINESS_LOOKBACK_SECONDS,
              ),
            ),
          ),
          latest: String(Math.trunc(window.latest)),
        }
      : { earliest: "-15m", latest: "now" };
  const queued = queuedSearchSignal(signal);
  try {
    const result = await optionalJobs.run(
      "protocol_stream_readiness",
      `stream-readiness:${validIds.join(",")}:${bounds.earliest}:${bounds.latest}`,
      client,
      {
        search: buildStreamReadinessSearch(validIds),
        earliest: bounds.earliest,
        latest: bounds.latest,
        maxRows: MAX_READINESS_ROWS,
        allowEmpty: true,
        overflow: "truncate",
        signal: queued.signal,
        onLifecycle: queued.onLifecycle,
      },
    );
    requireNoSearchErrors(result, "Stream Estimate-mode check");
    // Warning-only jobs may have dropped forwarder rows. Treat readiness as
    // unknown so a partial response cannot be presented as Enabled.
    if (result.warnings.length) {
      const detail = `Stream mode check returned a warning: ${result.warnings[0]}`;
      return validIds.map((streamId) => ({
        streamId,
        state: "unknown",
        detail,
      }));
    }
    const truncated =
      Boolean(result.truncated) || result.rows.length > MAX_READINESS_ROWS;
    const byStream = new Map<
      string,
      { estimateHosts: string[]; enabledHosts: string[] }
    >();
    for (const row of result.rows.slice(0, MAX_READINESS_ROWS)) {
      const id =
        typeof row.stream_id === "string"
          ? row.stream_id.trim().toLowerCase()
          : "";
      const host =
        typeof row.host === "string" && row.host.trim()
          ? row.host.trim()
          : "unknown-host";
      const statsOnly = String(row.stats_only ?? "")
        .trim()
        .toLowerCase();
      if (!id || (statsOnly !== "true" && statsOnly !== "false")) continue;
      const bucket = byStream.get(id) ?? {
        estimateHosts: [],
        enabledHosts: [],
      };
      if (statsOnly === "true") bucket.estimateHosts.push(host);
      else bucket.enabledHosts.push(host);
      byStream.set(id, bucket);
    }
    return validIds.map((streamId): StreamReadinessEntry => {
      const observed = byStream.get(streamId);
      if (!observed) {
        return {
          streamId,
          state: "unknown",
          detail: truncated
            ? `More than ${MAX_READINESS_ROWS} forwarder/stream rows; this stream's mode was not reached.`
            : "No recent stream:stats telemetry observed for this stream.",
        };
      }
      if (
        observed.estimateHosts.length > 0 &&
        observed.enabledHosts.length > 0
      ) {
        return {
          streamId,
          state: "estimate_only",
          estimateHosts: observed.estimateHosts,
          enabledHosts: observed.enabledHosts,
          detail: `Mixed: Estimate mode (statsOnly=true) on ${observed.estimateHosts.length} forwarder(s), Enabled on ${observed.enabledHosts.length}.`,
        };
      }
      if (observed.estimateHosts.length > 0) {
        return {
          streamId,
          state: "estimate_only",
          estimateHosts: observed.estimateHosts,
          detail:
            "Stream is in Estimate mode (statsOnly=true); switch to Enabled to emit protocol events.",
        };
      }
      if (truncated) {
        return {
          streamId,
          state: "unknown",
          enabledHosts: observed.enabledHosts,
          detail: `Enabled on ${observed.enabledHosts.length} observed forwarder(s), but more than ${MAX_READINESS_ROWS} forwarder/stream rows exist; others may be in Estimate mode.`,
        };
      }
      return {
        streamId,
        state: "enabled",
        enabledHosts: observed.enabledHosts,
        detail: `Stream is Enabled on ${observed.enabledHosts.length} forwarder(s) (statsOnly=false).`,
      };
    });
  } catch (error) {
    if (signal.aborted) throw error;
    const detail =
      error instanceof SearchAccessDeniedError
        ? "Caller lacks _internal search access; Stream mode is unknown."
        : queued.queueTimedOut()
          ? SEARCH_QUEUE_TIMEOUT_DETAIL
          : "Stream mode check could not complete; Stream mode is unknown.";
    return validIds.map((streamId) => ({
      streamId,
      state: "unknown",
      detail,
    }));
  } finally {
    queued.dispose();
  }
}
