import type { SearchRequest } from "../../data/searchClient";
import { optionalJobs } from "../../data/optionalJobs";

export const SEARCH_QUEUE_LIMIT_MS = 60000;
export const SEARCH_QUEUE_CEILING_MS = SEARCH_QUEUE_LIMIT_MS * 5;
export const SEARCH_QUEUE_TIMEOUT_DETAIL =
  "Search did not start within 60 seconds because other searches were running; try again.";

export interface QueueProgress {
  subscribe(listener: () => void): () => void;
}

/**
 * Bounds only the time an optional job waits for a pool slot. The wait fails
 * after `queueMs` without any pool progress (a slot taken or released), or
 * after `ceilingMs` in total, so jobs queued behind their own lens's earlier
 * searches are not timed out while the pool keeps moving. Once the job reaches
 * `creating`, the search client's own budgeted deadline applies, so queue time
 * never eats into execution time.
 */
export function queuedSearchSignal(
  signal: AbortSignal,
  queueMs = SEARCH_QUEUE_LIMIT_MS,
  progress: QueueProgress = optionalJobs,
  ceilingMs = Math.max(queueMs, SEARCH_QUEUE_CEILING_MS),
): {
  signal: AbortSignal;
  onLifecycle: NonNullable<SearchRequest["onLifecycle"]>;
  queueTimedOut: () => boolean;
  dispose: () => void;
} {
  const queue = new AbortController();
  let timedOut = false;
  let settled = false;
  const expire = () => {
    if (settled) return;
    timedOut = true;
    stop();
    queue.abort();
  };
  let stall = setTimeout(expire, queueMs);
  const ceiling = setTimeout(expire, ceilingMs);
  const unsubscribe = progress.subscribe(() => {
    if (settled) return;
    clearTimeout(stall);
    stall = setTimeout(expire, queueMs);
  });
  function stop() {
    settled = true;
    clearTimeout(stall);
    clearTimeout(ceiling);
    unsubscribe();
  }
  return {
    signal: AbortSignal.any([signal, queue.signal]),
    onLifecycle: (event) => {
      if (event.state === "creating") stop();
    },
    queueTimedOut: () => timedOut,
    dispose: stop,
  };
}
