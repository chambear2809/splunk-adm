import { useId } from "react";
import type { AgentGraph, AgentNodeKind } from "../contract";

const LAYERS: { id: string; kinds: AgentNodeKind[]; label: string }[] = [
  { id: "triggers", kinds: ["trigger"], label: "Triggers" },
  { id: "agents", kinds: ["agent", "sub_agent"], label: "Agents" },
  {
    id: "tools",
    kinds: ["llm", "mcp", "tool", "retriever", "guardrail"],
    label: "LLMs / MCP / Tools",
  },
  { id: "runtime", kinds: ["runtime", "network"], label: "Runtime & network" },
];

export function AgentTopologyGraph({
  graph,
  selectedId,
  hiddenLayers,
  onSelect,
  onToggleLayer,
}: {
  graph: AgentGraph;
  selectedId?: string;
  hiddenLayers: ReadonlySet<string>;
  onSelect: (id: string) => void;
  onToggleLayer: (id: string) => void;
}) {
  const arrowId = useId();
  const visible = graph.nodes.filter((node) =>
    LAYERS.some(
      (layer) => !hiddenLayers.has(layer.id) && layer.kinds.includes(node.kind),
    ),
  );
  const positions = new Map<string, { x: number; y: number }>();
  const columns: AgentNodeKind[][] = [
    ["trigger"],
    ["agent", "sub_agent"],
    ["mcp", "tool", "llm", "guardrail", "retriever", "runtime"],
    ["network"],
  ];
  const populated = columns
    .map((kinds) => visible.filter((node) => kinds.includes(node.kind)))
    .filter((column) => column.length);
  populated.forEach((members, column) => {
    members.forEach((node, row) =>
      positions.set(node.id, {
        x: 24 + column * 228,
        y: 24 + row * 74,
      }),
    );
  });
  const width = Math.max(240, populated.length * 228 + 16);
  const height = Math.max(
    220,
    ...[...positions.values()].map((point) => point.y + 48),
  );
  return (
    <section className="agents-graph" aria-label="Agent topology">
      <div className="agents-layer-toggles">
        {LAYERS.map((layer) => (
          <label key={layer.id}>
            <input
              type="checkbox"
              checked={!hiddenLayers.has(layer.id)}
              onChange={() => onToggleLayer(layer.id)}
            />
            {layer.label}
          </label>
        ))}
      </div>
      {graph.capped ? (
        <p role="status">Unknown: graph truncated at 100 nodes.</p>
      ) : null}
      <p className="agents-legend">
        Solid = observed · dashed = inferred · orange = loop or attention
      </p>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ minWidth: Math.min(width, 800) }}
        role="group"
        aria-label="Agent-to-silicon topology"
      >
        <defs>
          <marker
            id={arrowId}
            viewBox="0 0 8 8"
            refX="8"
            refY="4"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M0 0 L8 4 L0 8 Z" fill="var(--adm-edge, #5c6773)" />
          </marker>
        </defs>
        {graph.edges.map((edge) => {
          const from = positions.get(edge.from);
          const to = positions.get(edge.to);
          if (!from || !to) return null;
          return (
            <line
              key={edge.id}
              x1={from.x + 176}
              y1={from.y + 24}
              markerEnd={`url(#${arrowId})`}
              x2={to.x - 2}
              y2={to.y + 24}
              stroke={
                edge.loop || edge.status === "attention"
                  ? "var(--adm-warn-icon, #c45900)"
                  : "var(--adm-edge, #5c6773)"
              }
              strokeDasharray={
                edge.provenance === "inferred" ? "5 4" : undefined
              }
              strokeWidth={edge.loop ? 2.5 : 1.5}
            />
          );
        })}
        {visible.map((node) => {
          const point = positions.get(node.id);
          if (!point) return null;
          const selected = node.id === selectedId;
          return (
            <g key={node.id} transform={`translate(${point.x} ${point.y})`}>
              <rect
                width="176"
                height="48"
                rx="6"
                fill={
                  selected
                    ? "var(--adm-select-bg, #e3f2fd)"
                    : "var(--adm-card, #fff)"
                }
                stroke={
                  node.status === "attention"
                    ? "var(--adm-warn-icon, #c45900)"
                    : "var(--adm-card-border, #3c444d)"
                }
                strokeWidth={selected ? 2 : 1}
              />
              <text x="8" y="16" fontSize="10" fill="var(--adm-ink-2, #555)">
                {node.kind === "mcp" ? "MCP" : node.kind.replace("_", " ")}
              </text>
              <text
                x="8"
                y="33"
                fontSize="12"
                fill="var(--adm-ink, currentColor)"
              >
                {node.label.length > 23
                  ? node.label.slice(0, 22) + "…"
                  : node.label}
              </text>
              <rect
                width="176"
                height="48"
                rx="6"
                fill="transparent"
                role="button"
                tabIndex={0}
                aria-label={node.label}
                aria-pressed={selected}
                onClick={() => onSelect(node.id)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onSelect(node.id);
                  }
                }}
              >
                <title>{node.label}</title>
              </rect>
            </g>
          );
        })}
      </svg>
    </section>
  );
}
