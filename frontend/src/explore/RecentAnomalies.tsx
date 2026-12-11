import { useEffect, useState } from "react";
import {
  ANOMALY_LOOKBACK,
  ANOMALY_SEARCHES,
  parseAnomalyRows,
  type AnomalyKind,
  type AnomalyRow,
} from "./anomalySearch";
import type { SearchClient } from "../data/searchClient";
import { requireNoSearchErrors } from "../data/searchClient";

const KINDS: AnomalyKind[] = [
  "newly_blocked",
  "redundancy_loss",
  "new_dependency",
  "telemetry_blindness",
];

export function RecentAnomalies({
  client,
  enabled,
}: {
  client?: SearchClient;
  enabled: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [rows, setRows] = useState<AnomalyRow[]>([]);
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!enabled || !client || !open) return;
    const controller = new AbortController();
    setBusy(true);
    setError(undefined);
    void Promise.all(
      KINDS.map(async (kind) => {
        const result = await client.search({
          search: `search ${ANOMALY_SEARCHES[kind]}`,
          earliest: ANOMALY_LOOKBACK,
          latest: "now",
          maxRows: 8,
          allowEmpty: true,
          signal: controller.signal,
        });
        requireNoSearchErrors(result, KIND_STATUS[kind]);
        return parseAnomalyRows(kind, result.rows);
      }),
    )
      .then((groups) => {
        if (!controller.signal.aborted) setRows(groups.flat());
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted)
          setError(
            reason instanceof Error ? reason.message : "Anomaly search failed.",
          );
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [client, enabled, open]);
  if (!enabled) return null;
  return (
    <details
      className="atlas-anomalies"
      onToggle={(event) =>
        setOpen((event.currentTarget as HTMLDetailsElement).open)
      }
    >
      <summary>Recent anomalies (24h)</summary>
      {busy && <p role="status">Checking summary drift…</p>}
      {error && <p role="alert">{error}</p>}
      {!busy && !error && rows.length === 0 && (
        <p role="status">No drift patterns in the last 24 hours.</p>
      )}
      {rows.length > 0 && (
        <ul>
          {rows.map((row) => (
            <li key={row.id}>
              <a href={row.href}>
                {row.label}
                {row.src && row.dst ? ` · ${row.src} → ${row.dst}` : ""}
                {row.scope ? ` · ${row.scope}` : ""}
              </a>
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

const KIND_STATUS: Record<AnomalyKind, string> = {
  newly_blocked: "Newly blocked search",
  redundancy_loss: "Redundancy loss search",
  new_dependency: "Unexpected dependency search",
  telemetry_blindness: "Telemetry blindness search",
};
