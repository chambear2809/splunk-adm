import type { ReactNode } from "react";

export const setupTitles = {
  expectations: "Deployment expectations",
  indexes: "Index macros",
  observers: "Observer scope",
  schedules: "Builder schedules",
  integration: "Cisco integration",
} as const;
export type SetupTask = keyof typeof setupTitles;

export function taskForRequirement(issue: string): SetupTask {
  if (issue.startsWith("observer")) return "observers";
  if (issue.startsWith("enable prerequisite")) return "schedules";
  if (issue.startsWith("adm_") || issue.startsWith("summary")) return "indexes";
  return "expectations";
}

export type SetupSectionStatus = "ready" | "attention" | "info" | "neutral";

export function SetupSection({
  task,
  description,
  status,
  expanded,
  onToggle,
  children,
}: {
  task: SetupTask;
  description: string;
  status?: SetupSectionStatus;
  expanded: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  return (
    <section className="admin-task" id={task}>
      <h3>
        <button
          type="button"
          aria-label={setupTitles[task]}
          aria-describedby={task + "-description"}
          aria-expanded={expanded}
          aria-controls={task + "-body"}
          onClick={onToggle}
        >
          {status && (
            <span
              className="admin-task-dot"
              data-status={status}
              aria-hidden="true"
            />
          )}
          <span className="admin-task-title">{setupTitles[task]}</span>
          <span
            id={task + "-description"}
            className="admin-task-description"
            data-status={status}
          >
            {description}
          </span>
        </button>
      </h3>
      <div id={task + "-body"} hidden={!expanded} className="admin-task-body">
        {children}
      </div>
    </section>
  );
}
