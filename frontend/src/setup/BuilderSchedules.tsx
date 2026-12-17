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
  onEnableAll,
}: {
  snapshot: SetupSnapshot;
  deployment?: DeploymentSnapshot;
  health?: HealthState;
  busy: boolean;
  prerequisites: boolean;
  onEnable: (name: string) => void;
  onEnableAll?: (names: string[]) => void;
}) {
  const effectiveDeployment = deployment ?? {
    state: "unavailable" as const,
    canWrite: false,
  };
  const evaluated = snapshot.savedSearches.map((job) => {
    const run = health?.report?.jobs.find((row) => row.name === job.name);
    const runAssessment =
      !health?.busy && run
        ? jobRunAssessment(run, health?.report?.checkedAt ?? Date.now() / 1000)
        : undefined;
    const jobReady = setupReadiness(snapshot, effectiveDeployment, job.name);
    const active = job.disabled === false && job.scheduled === true;
    const canEnable =
      jobReady.ready &&
      snapshot.authorized &&
      job.canWrite &&
      !active &&
      job.disabled !== undefined &&
      job.scheduled !== undefined;
    return { job, run, runAssessment, jobReady, active, canEnable };
  });
  const enableable = evaluated.filter((item) => item.canEnable);
  const runTime = (value?: number) =>
    value !== undefined && Number.isFinite(value)
      ? new Date(value * 1000).toISOString()
      : "Unknown";

  return (
    <>
      {health?.busy && <p role="status">Checking scheduled run evidence…</p>}
      {health?.error && <p role="alert">{health.error}</p>}
      {health?.report?.warnings.map((warning) => (
        <p role="alert" key={warning}>
          {warning}
        </p>
      ))}
      {!prerequisites && (
        <p className="muted">
          Resolve setup requirements before enabling scheduled jobs.
        </p>
      )}
      <div className="admin-schedules-bar">
        <p className="muted">
          Review the existing schedule and last recorded run before enabling a
          job.
        </p>
        {onEnableAll && enableable.length >= 2 && (
          <Button
            appearance="primary"
            disabled={busy}
            onClick={() => {
              onEnableAll(enableable.map((item) => item.job.name));
            }}
          >
            Enable all ready ({enableable.length})
          </Button>
        )}
      </div>
      <Table horizontalOverflow="scroll" aria-label="Builder schedules">
        <Table.Head>
          <Table.HeadCell>Saved search</Table.HeadCell>
          <Table.HeadCell>Schedule</Table.HeadCell>
          <Table.HeadCell>Run observation</Table.HeadCell>
          <Table.HeadCell>Last run / success (UTC)</Table.HeadCell>
          <Table.HeadCell>Action</Table.HeadCell>
        </Table.Head>
        <Table.Body>
          {evaluated.map(
            ({ job, run, runAssessment, jobReady, active, canEnable }) => {
              const scheduleLabel =
                job.error ??
                (active
                  ? "Enabled"
                  : job.disabled === true
                    ? "Disabled"
                    : job.scheduled === false
                      ? "Not scheduled"
                      : "Unknown");
              const scheduleTone = job.error
                ? "error"
                : active
                  ? "ready"
                  : job.disabled === true || job.scheduled === false
                    ? "attention"
                    : "neutral";
              const runLabel = health?.busy
                ? "Checking scheduled run evidence…"
                : runAssessment
                  ? runAssessment.label
                  : "Run evidence unavailable";
              const runTone =
                health?.busy || !runAssessment
                  ? "neutral"
                  : runAssessment.state === "healthy"
                    ? "ready"
                    : runAssessment.state === "attention"
                      ? /failed/i.test(runAssessment.label)
                        ? "error"
                        : "attention"
                      : "neutral";
              return (
                <Table.Row key={job.name}>
                  <Table.Cell>{job.name}</Table.Cell>
                  <Table.Cell>
                    <span className="admin-pill" data-tone={scheduleTone}>
                      {scheduleLabel}
                    </span>
                  </Table.Cell>
                  <Table.Cell>
                    <span className="admin-pill" data-tone={runTone}>
                      {runLabel}
                    </span>
                  </Table.Cell>
                  <Table.Cell>
                    <div className="admin-run-times">
                      <span>{runTime(run?.lastRun)}</span>
                      <span className="muted">{runTime(run?.lastSuccess)}</span>
                    </div>
                  </Table.Cell>
                  <Table.Cell>
                    <div className="admin-schedule-action">
                      {!jobReady.ready && (
                        <small className="admin-missing-req">
                          {jobReady.missingRequired.join(", ")}
                        </small>
                      )}
                      <Button
                        aria-label={
                          active
                            ? `Schedule enabled for ${job.name}`
                            : `Enable schedule for ${job.name}`
                        }
                        disabled={busy || !canEnable}
                        onClick={() => onEnable(job.name)}
                      >
                        {active ? "Enabled" : "Enable"}
                      </Button>
                    </div>
                  </Table.Cell>
                </Table.Row>
              );
            },
          )}
        </Table.Body>
      </Table>
    </>
  );
}
