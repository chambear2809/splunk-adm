import { useMemo, useState } from "react";
import { usePathTrace } from "../trace/usePathTrace";
import { traceHighlight } from "../trace/traceModel";
import type { SearchClient } from "../data/searchClient";
import type { Graph } from "../graph";
import type { Topology } from "../topology";

export function useMapTrace({
  initial,
  demo,
  client,
  graph,
  topology,
  earliest,
  latest,
  timezone,
}: {
  initial?: { src: string; dst: string; scope?: string };
  demo: boolean;
  client?: SearchClient;
  graph?: Graph;
  topology?: Topology;
  earliest: string;
  latest?: string;
  timezone?: string;
}) {
  const [traceRequest, setTraceRequest] = useState(initial);
  const traceResult = usePathTrace({
    request: traceRequest,
    demo,
    client,
    graph,
    topology,
    earliest,
    latest,
    timezone,
  });
  const tracedPath =
    traceResult.status === "done" ? traceResult.trace : undefined;
  const traceMatch = useMemo(
    () =>
      tracedPath && tracedPath.status !== "unresolved"
        ? traceHighlight(tracedPath)
        : undefined,
    [tracedPath],
  );
  return {
    traceRequest,
    setTraceRequest,
    traceResult,
    tracedPath,
    traceMatch,
  };
}
