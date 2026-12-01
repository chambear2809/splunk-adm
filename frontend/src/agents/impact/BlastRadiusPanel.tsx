import type { AgentGraph, AgentImpactRow } from "../contract";
import { classifyBlastRadius } from "../demoData";
import { classifyLiveBlastRadius } from "../transform";

export function BlastRadiusPanel({
  targetId,
  graph,
  rows,
}: {
  targetId: string;
  graph?: AgentGraph;
  rows?: readonly AgentImpactRow[];
}) {
  const computed =
    rows ??
    (graph
      ? classifyLiveBlastRadius(graph, targetId)
      : classifyBlastRadius(targetId));
  return (
    <section className="agents-impact" aria-label="What-if impact">
      <h2>What-if impact</h2>
      <p>Target: {targetId}</p>
      <table>
        <thead>
          <tr>
            <th>Agent</th>
            <th>Class</th>
            <th>Why</th>
          </tr>
        </thead>
        <tbody>
          {computed.map((row) => (
            <tr key={row.id}>
              <td>{row.label}</td>
              <td>{row.classification}</td>
              <td>{row.reason}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
