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
  const visible = graph.nodes.filter((node) =>
    LAYERS.some(
      (layer) => !hiddenLayers.has(layer.id) && layer.kinds.includes(node.kind),
    ),
  );
  const positions = new Map<string, { x: number; y: number }>();
  LAYERS.forEach((layer, layerIndex) => {
    const members = visible.filter((node) => layer.kinds.includes(node.kind));
    members.forEach((node, index) => {
      positions.set(node.id, {
        x: 40 + layerIndex * 210,
        y: 36 + index * 58,
      });
    });
  });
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
        viewBox={`0 0 860 ${height}`}
        role="group"
        aria-label="Agent-to-silicon topology"
      >
        {graph.edges.map((edge) => {
          const from = positions.get(edge.from);
          const to = positions.get(edge.to);
          if (!from || !to) return null;
          return (
            <line
              key={edge.id}
              x1={from.x + 176}
              y1={from.y + 16}
              x2={to.x}
              y2={to.y + 16}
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
                height="36"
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
              <text
                x="8"
                y="23"
                fontSize="12"
                fill="var(--adm-ink, currentColor)"
              >
                {node.label}
              </text>
              <rect
                width="176"
                height="36"
                rx="6"
                fill="transparent"
                role="button"
                tabIndex={0}
                aria-label={node.label}
                onClick={() => onSelect(node.id)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onSelect(node.id);
                  }
                }}
              />
            </g>
          );
        })}
      </svg>
    </section>
  );
}
