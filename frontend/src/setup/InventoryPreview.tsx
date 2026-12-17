import { useState } from "react";
import { getDefaultFetchInit } from "@splunk/splunk-utils/fetch";
import { createRESTURL } from "@splunk/splunk-utils/url";

type Decision = { action?: unknown; reason?: unknown };
export type InventoryPreviewSummary = {
  total: number;
  byAction: Record<string, number>;
  byReason: Record<string, number>;
};

function summarize(value: unknown): InventoryPreviewSummary {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Inventory preview returned an invalid response.");
  const payload = value as Record<string, unknown>;
  const decisions = payload.decisions;
  if (
    payload.mode !== "preview" ||
    payload.automatic !== false ||
    payload.incomplete !== false ||
    !Array.isArray(decisions) ||
    decisions.length > 20000
  )
    throw new Error("Inventory preview returned an invalid decision list.");
  const byAction: Record<string, number> = Object.create(null);
  const byReason: Record<string, number> = Object.create(null);
  for (const item of decisions as Decision[]) {
    if (
      !item ||
      typeof item !== "object" ||
      typeof item.action !== "string" ||
      !["verify", "hold", "close", "conflict"].includes(item.action) ||
      typeof item.reason !== "string" ||
      !/^[a-z][a-z_]{0,79}$/.test(item.reason)
    )
      throw new Error("Inventory preview returned an invalid decision.");
    byAction[item.action] = (byAction[item.action] ?? 0) + 1;
    byReason[item.reason] = (byReason[item.reason] ?? 0) + 1;
  }
  return { total: decisions.length, byAction, byReason };
}

export async function requestInventoryPreview(
  fetcher: typeof fetch = (...args) => fetch(...args),
  signal?: AbortSignal,
): Promise<InventoryPreviewSummary> {
  const defaults = getDefaultFetchInit();
  const headers = new Headers(defaults.headers);
  headers.set("Content-Type", "application/json");
  const response = await fetcher(
    createRESTURL("adm/inventory-reconciliation", {
      app: "splunk_adm",
      owner: "nobody",
    }),
    {
      ...defaults,
      method: "POST",
      headers,
      body: "{}",
      signal,
    },
  );
  if (response.status === 401 || response.status === 403)
    throw new Error("Administrator access is required for inventory preview.");
  if (!response.ok) throw new Error("Inventory preview is unavailable.");
  return summarize(await response.json());
}

export function InventoryPreview({ enabled }: { enabled: boolean }) {
  const [summary, setSummary] = useState<InventoryPreviewSummary>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  return (
    <section aria-labelledby="inventory-preview-title">
      <h2 id="inventory-preview-title">Observer inventory preview</h2>
      <p className="muted">
        Preview verified indexed assignments without publishing mappings.
      </p>
      <button
        className="atlas-btn-secondary"
        type="button"
        disabled={!enabled || busy}
        onClick={() => {
          setSummary(undefined);
          setBusy(true);
          setError(undefined);
          void requestInventoryPreview()
            .then(setSummary)
            .catch((reason: unknown) =>
              setError(
                reason instanceof Error
                  ? reason.message
                  : "Inventory preview is unavailable.",
              ),
            )
            .finally(() => setBusy(false));
        }}
      >
        {busy ? "Previewing…" : "Preview observer verification"}
      </button>
      {error && <p role="alert">{error}</p>}
      {enabled && summary && (
        <div role="status">
          <p>{summary.total} assignments evaluated.</p>
          <ul>
            {Object.entries(summary.byAction).map(([action, count]) => (
              <li key={action}>
                {action}: {count}
              </li>
            ))}
          </ul>
          <details>
            <summary>Reasons</summary>
            <ul>
              {Object.entries(summary.byReason).map(([reason, count]) => (
                <li key={reason}>
                  {reason}: {count}
                </li>
              ))}
            </ul>
          </details>
        </div>
      )}
    </section>
  );
}
