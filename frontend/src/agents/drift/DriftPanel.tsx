import type { AgentDriftFinding } from "../contract";

export function DriftPanel({
  findings,
}: {
  findings: readonly AgentDriftFinding[];
}) {
  return (
    <section className="agents-drift" aria-label="Loop and drift">
      <h2>Loop, semantic failure, and drift</h2>
      {findings.length ? (
        <ul>
          {findings.map((finding) => (
            <li key={finding.id} data-status={finding.status}>
              <strong>{finding.title}</strong>
              <p>{finding.detail}</p>
            </li>
          ))}
        </ul>
      ) : (
        <p>No loops, semantic failures, or drift detected in this window.</p>
      )}
    </section>
  );
}
