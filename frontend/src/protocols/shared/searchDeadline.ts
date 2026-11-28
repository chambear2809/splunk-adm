import type { SearchRequest } from "../../data/searchClient";

export const SEARCH_QUEUE_LIMIT_MS = 60000;
export const SEARCH_QUEUE_TIMEOUT_DETAIL =
  "Search did not start within 60 seconds because other searches were running; try again.";

/**
 * Bounds only the time an optional job waits for a pool slot. Once the job
 * reaches `creating`, the search client's own budgeted deadline applies, so
 * queue time never eats into execution time.
 */
export function queuedSearchSignal(
  signal: AbortSignal,
  queueMs = SEARCH_QUEUE_LIMIT_MS,
): {
  signal: AbortSignal;
  onLifecycle: NonNullable<SearchRequest["onLifecycle"]>;
  queueTimedOut: () => boolean;
  dispose: () => void;
} {
  const queue = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    queue.abort();
  }, queueMs);
  return {
    signal: AbortSignal.any([signal, queue.signal]),
    onLifecycle: (event) => {
      if (event.state === "creating") clearTimeout(timer);
    },
    queueTimedOut: () => timedOut,
    dispose: () => clearTimeout(timer),
  };
}
