import { SOURCE_DEFINITIONS } from "../data/deploymentHealth";
import type { IndexList } from "../data/setupClient";
import { detectedSourceIds, jobsForSources, unlocksWith } from "./sourceProbe";

export function QuickStart({ indexes }: { indexes?: IndexList }) {
  const detected = detectedSourceIds(indexes?.names ?? []);
  const jobs = jobsForSources(detected);
  const later = unlocksWith(detected);
  const labels = detected
    .map((id) => SOURCE_DEFINITIONS.find((source) => source.id === id)?.label)
    .filter((label): label is string => !!label);
  return (
    <section className="atlas-quickstart" aria-labelledby="quickstart-title">
      <h2 id="quickstart-title">Minimum viable map</h2>
      {!indexes ? (
        <p role="status">
          Index list unavailable. Refresh as an administrator to probe sources
          already on this Splunk instance.
        </p>
      ) : detected.length === 0 ? (
        <p role="status">
          No Atlas source indexes were found. Create indexes and ingest data
          using the setup guide, then refresh.
        </p>
      ) : (
        <>
          <p>
            Detected: {labels.join(", ") || detected.join(", ")}. Enable these
            jobs first:
          </p>
          <ul>
            {jobs.map((name) => (
              <li key={name}>{name}</li>
            ))}
          </ul>
          {later.length > 0 && (
            <p className="muted">Unlocks later: {later.join(", ")}.</p>
          )}
        </>
      )}
    </section>
  );
}
