import { classifyBlastRadius, type AgentImpactRow } from "../demoData";

export function BlastRadiusPanel({
  targetId,
  rows = classifyBlastRadius(targetId),
}: {
  targetId: string;
  rows?: readonly AgentImpactRow[];
}) {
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
          {rows.map((row) => (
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
