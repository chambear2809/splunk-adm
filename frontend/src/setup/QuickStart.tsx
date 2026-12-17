import { SOURCE_DEFINITIONS } from "../data/deploymentHealth";
import type { IndexList } from "../data/setupClient";
import {
  preparationForIndexes,
  unlocksWith,
  type SourceProbeRow,
} from "./sourceProbe";

export function QuickStart({
  indexes,
  sourcetypes,
  activeJobs,
  authorizedIndexes,
  grantedJobs,
  grantEnabled,
  probeComplete,
  probeRows,
}: {
  indexes?: IndexList;
  sourcetypes?: readonly string[];
  activeJobs?: readonly string[];
  grantedJobs?: readonly string[];
  grantEnabled?: boolean;
  authorizedIndexes?: readonly string[];
  probeComplete?: boolean;
  probeRows?: readonly SourceProbeRow[];
}) {
  const visibleIndexes = authorizedIndexes
    ? indexes?.names.filter((name) => authorizedIndexes.includes(name))
    : indexes?.names;
  const preparation =
    probeComplete === false
      ? {
          state: "unavailable" as const,
          sourceIds: [],
          jobs: [],
          message:
            "Source probe is incomplete. Atlas will not enable preparation until the bounded probe succeeds.",
        }
      : preparationForIndexes(
          visibleIndexes,
          sourcetypes,
          activeJobs,
          [],
          probeRows,
          grantedJobs,
        );
  const detected = preparation.sourceIds;
  const later = unlocksWith(detected);
  const labels = detected
    .map((id) => SOURCE_DEFINITIONS.find((source) => source.id === id)?.label)
    .filter((label): label is string => !!label);
  return (
    <section className="atlas-quickstart" aria-labelledby="quickstart-title">
      <h3 id="quickstart-title">Minimum viable map</h3>
      {grantEnabled === false ? (
        <p role="status">
          Automatic preparation is disabled or unavailable. Check the
          installation grant before enabling scheduled jobs.
        </p>
      ) : preparation.state === "unavailable" ? (
        <p role="status">{preparation.message}</p>
      ) : preparation.state === "no_data" ? (
        <p role="status">
          {preparation.message} Ingest supported data using the setup guide,
          then refresh.
        </p>
      ) : (
        <>
          <p>
            Detected: {labels.join(", ") || detected.join(", ")}.{" "}
            {preparation.message}
          </p>
          {preparation.jobs.length > 0 && (
            <ul
              className="atlas-quickstart-jobs"
              aria-label="Granted preparation jobs"
            >
              {preparation.jobs.map((name) => (
                <li key={name}>{name}</li>
              ))}
            </ul>
          )}
          {later.length > 0 && (
            <p className="muted">Unlocks later: {later.join(", ")}.</p>
          )}
        </>
      )}
    </section>
  );
}
