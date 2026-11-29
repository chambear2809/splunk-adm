import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Minus,
  Slash,
} from "lucide-react";
import { STATUS_LABELS, type ProtocolStatus } from "../contract";
import { useEffectiveStatus } from "./degradedStatus";

const ICONS = {
  ok: CheckCircle2,
  attention: AlertTriangle,
  not_covered: Slash,
  none_observed: Minus,
  unknown: HelpCircle,
} as const;

export function StatusChip({
  status: declaredStatus,
  label,
  title,
  onClick,
}: {
  status: ProtocolStatus;
  label?: string;
  title?: string;
  onClick?: () => void;
}) {
  const status = useEffectiveStatus(declaredStatus);
  const Icon = ICONS[status];
  const resolvedLabel =
    label &&
    label.trim() &&
    label.trim() !== "—" &&
    !(status !== declaredStatus && label.trim() === STATUS_LABELS.ok)
      ? label
      : STATUS_LABELS[status];
  const content =
    status === "not_covered" ? (
      <>
        <span className="pl-status-hatch-swatch" aria-hidden="true" />
        <span>{resolvedLabel}</span>
      </>
    ) : (
      <>
        <Icon size={13} aria-hidden="true" />
        <span>{resolvedLabel}</span>
      </>
    );
  const className = `pl-status-chip pl-status-${status}`;
  if (onClick) {
    return (
      <button
        type="button"
        className={`${className} pl-status-interactive`}
        title={title}
        aria-label={title ? `${resolvedLabel}: ${title}` : undefined}
        onClick={onClick}
      >
        {content}
      </button>
    );
  }
  return (
    <span
      className={className}
      title={title}
      tabIndex={title ? 0 : undefined}
      aria-label={title ? `${resolvedLabel}: ${title}` : undefined}
    >
      {content}
    </span>
  );
}
