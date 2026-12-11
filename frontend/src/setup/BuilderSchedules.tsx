import ButtonExport from "@splunk/react-ui/Button";
import Table from "../SimpleTable";
import { toolkitDefault } from "../app/interop";
import { jobRunAssessment } from "../health";
import type { HealthState } from "../data/healthStatus";
import type { DeploymentSnapshot } from "../data/deploymentHealth";
import { setupReadiness, type SetupSnapshot } from "../data/setupClient";

const Button = toolkitDefault(ButtonExport);

export function BuilderSchedules({
  snapshot,
  deployment,
  health,
  busy,
  prerequisites,
  onEnable,
}: {
  snapshot: SetupSnapshot;
  deployment?: DeploymentSnapshot;
  health?: HealthState;
  busy: boolean;
  prerequisites: boolean;
  onEnable: (name: string) => void;
}) {
  return (
    <>
      <h2>Builder schedules</h2>
      {health?.busy && <p role="status">Checking scheduled run evidence…</p>}
      {health?.error && <p role="alert">{health.error}</p>}
      {health?.report?.warnings.map((warning) => (
        <p role="alert" key={warning}>
          {warning}
        </p>
      ))}
      {!prerequisites && (
        <p className="muted">Needs saved expectations and source macros</p>
      )}
      <p className="muted">Existing cadence · last runs from adm_health_jobs</p>
      <Table horizontalOverflow="scroll" aria-label="Builder schedules">
        <Table.Head>
          <Table.HeadCell>Saved search</Table.HeadCell>
          <Table.HeadCell>Schedule</Table.HeadCell>
          <Table.HeadCell>Run observation</Table.HeadCell>
          <Table.HeadCell>Last run / success (UTC)</Table.HeadCell>
          <Table.HeadCell>Action</Table.HeadCell>
        </Table.Head>
        <Table.Body>
          {snapshot.savedSearches.map((job) => {
            const run = health?.report?.jobs.find(
              (row) => row.name === job.name,
            );
            const runStatus = health?.busy
              ? "Checking scheduled run evidence…"
              : run
                ? jobRunAssessment(
                    run,
                    health?.report?.checkedAt ?? Date.now() / 1000,
                  ).label
                : "Run evidence unavailable";
            const runTime = (value?: number) =>
              value !== undefined && Number.isFinite(value)
                ? new Date(value * 1000).toISOString()
                : "Unknown";
            const jobReady = setupReadiness(
              snapshot,
              deployment ?? { state: "unavailable", canWrite: false },
              job.name,
            );
            const active = job.disabled === false && job.scheduled === true;
            return (
              <Table.Row key={job.name}>
                <Table.Cell>{job.name}</Table.Cell>
                <Table.Cell>
                  {job.error ??
                    (active
                      ? "Enabled"
                      : job.disabled === true
                        ? "Disabled"
                        : job.scheduled === false
                          ? "Not scheduled"
                          : "Unknown")}
                </Table.Cell>
                <Table.Cell>{runStatus}</Table.Cell>
                <Table.Cell>
                  {runTime(run?.lastRun)} / {runTime(run?.lastSuccess)}
                </Table.Cell>
                <Table.Cell>
                  {!jobReady.ready && (
                    <small>{jobReady.missingRequired.join(", ")}</small>
                  )}
                  <Button
                    disabled={
                      busy ||
                      !jobReady.ready ||
                      !snapshot.authorized ||
                      !job.canWrite ||
                      active ||
                      job.disabled === undefined ||
                      job.scheduled === undefined
                    }
                    onClick={() => onEnable(job.name)}
                  >
                    Enable schedule for {job.name}
                  </Button>
                </Table.Cell>
              </Table.Row>
            );
          })}
        </Table.Body>
      </Table>
    </>
  );
}
