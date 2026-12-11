import { useMemo, useRef, useState } from "react";
import { X } from "lucide-react";
import type { AppDynamicsFlowObservation } from "./data/appDynamicsNetwork";
import { indexGraph, type Graph, type GraphEdge } from "./graph";
import { computeLayout } from "./layout";
import { MapView, type Selection } from "./MapView";
import type { Theme } from "./theme";

const time = (seconds: number) => new Date(seconds * 1000).toISOString();

export function AppDynamicsObservedMap({
  observations,
  identity,
  start,
  end,
  theme,
}: {
  observations: AppDynamicsFlowObservation[];
  identity: { ip: string; pod: string; namespace: string; cluster: string };
  start: number;
  end: number;
  theme?: Theme;
}) {
  const [selection, setSelection] = useState<Selection | null>(null);
  const opener = useRef<HTMLElement | SVGElement | null>(null);
  const mapArea = useRef<HTMLDivElement>(null);
  function closeDetails() {
    setSelection(null);
    (opener.current ?? mapArea.current)?.focus();
  }
  const { index, layout, evidence } = useMemo(() => {
    const groups = new Map<string, AppDynamicsFlowObservation[]>();
    const addresses = new Set([identity.ip]);
    for (const observation of observations) {
      const { source, destination, destinationPort, protocol, verdict } =
        observation;
      addresses.add(source);
      addresses.add(destination);
      const id = JSON.stringify([
        source,
        destination,
        destinationPort,
        protocol,
        verdict,
      ]);
      const group = groups.get(id);
      if (group) group.push(observation);
      else groups.set(id, [observation]);
    }
    const edges: GraphEdge[] = [...groups].map(([id, records]) => {
      const first = records[0];
      return {
        id,
        source: first.source,
        target: first.destination,
        relationship: "communicates_with",
        confidence: "observed",
        direction_basis: "unknown",
        evidence: ["Hubble"],
        sources: ["hubble"],
        count: records.length,
        transport: first.protocol,
        server_port: first.destinationPort,
        ...(first.verdict === "DROPPED" ? { acl_action: "drop" as const } : {}),
      };
    });
    const graph: Graph = {
      schema_version: 1,
      snapshot_id: `appd-observed:${identity.ip}:${start}:${end}`,
      generated_at: time(end),
      demo: false,
      window: { start: time(start), end: time(end) },
      boundary: {
        id: identity.ip,
        service: "",
        environment: "",
        cluster: identity.cluster,
        namespace: identity.namespace,
        root_node_id: identity.ip,
      },
      nodes: [...addresses].map((ip) =>
        ip === identity.ip
          ? {
              id: ip,
              label: identity.pod,
              kind: "workload",
              namespace: identity.namespace,
              cluster: identity.cluster,
              addresses: [ip],
            }
          : {
              id: ip,
              label: ip,
              kind: "endpoint",
              endpoint_kind: "unresolved",
              addresses: [ip],
            },
      ),
      edges,
      coverage: {
        spans: 0,
        conversations: 0,
        matched_conversations: 0,
        unresolved_conversations: 0,
        ambiguous_conversations: 0,
        warnings: [],
      },
    };
    const index = indexGraph(graph);
    return {
      index,
      layout: computeLayout(graph, index, "network", { aggregate: false }),
      evidence: groups,
    };
  }, [observations, identity, start, end]);

  const edgeRecords =
    selection?.kind === "edge" ? evidence.get(selection.id) : undefined;
  const node =
    selection?.kind === "node" ? index.node.get(selection.id) : undefined;
  return (
    <div
      className="adm atlas-appd-observed"
      data-adm-theme={theme}
      data-inspecting={!!(edgeRecords || node)}
      onKeyDown={(event) => {
        if (event.key === "Escape" && selection) closeDetails();
      }}
    >
      <div className="map-area" tabIndex={-1} ref={mapArea}>
        <MapView
          layout={layout}
          index={index}
          selection={selection}
          onSelect={(next) => {
            if (next) {
              const active = document.activeElement;
              opener.current =
                active &&
                mapArea.current?.contains(active) &&
                (active instanceof HTMLElement || active instanceof SVGElement)
                  ? active
                  : null;
            }
            setSelection(next);
          }}
          onExpand={() => {}}
          deviceLabel={(label) => label}
          label="Observed Hubble network map"
          describeEdge={(edge) => {
            const first = evidence.get(edge.id)?.[0];
            return {
              title: `${edge.source} → ${edge.target}`,
              lines: [
                `Hubble · ${first?.verdict ?? "Unknown"}`,
                `${edge.count} observations`,
              ],
            };
          }}
        />
      </div>
      {edgeRecords && (
        <section aria-label="Selected network observations">
          <button
            className="icon-button"
            type="button"
            aria-label="Close network details"
            onClick={closeDetails}
          >
            <X size={16} aria-hidden />
          </button>
          <h4>
            {edgeRecords[0].source} → {edgeRecords[0].destination}
          </h4>
          <p>
            Hubble · {edgeRecords[0].verdict} · {edgeRecords[0].protocol}
            {edgeRecords[0].destinationPort !== undefined &&
              `/${edgeRecords[0].destinationPort}`}
            {" · "}
            {edgeRecords.length}{" "}
            {edgeRecords.length === 1 ? "observation" : "observations"}
          </p>
          <ul>
            {edgeRecords.map((record, position) => (
              <li key={position}>
                {time(record.at)}
                {record.reason && ` · ${record.reason}`}
              </li>
            ))}
          </ul>
        </section>
      )}
      {node && (
        <section aria-label="Selected network endpoint">
          <button
            className="icon-button"
            type="button"
            aria-label="Close network details"
            onClick={closeDetails}
          >
            <X size={16} aria-hidden />
          </button>
          <h4>{node.label}</h4>
          <p>
            {node.id} ·{" "}
            {node.id === identity.ip
              ? `${identity.cluster} · ${identity.namespace}`
              : "Observed peer address"}
          </p>
        </section>
      )}
    </div>
  );
}
