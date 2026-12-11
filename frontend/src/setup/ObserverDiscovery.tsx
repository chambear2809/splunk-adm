import { useState } from "react";
import {
  observerMappingClient,
  type ObserverMapping,
} from "../data/observerMappingClient";
import type { SearchClient } from "../data/searchClient";
import {
  draftObserversFromRows,
  OBSERVER_DISCOVERY_SEARCH,
  type DiscoveryRow,
} from "./observerDrafts";

export function ObserverDiscovery({
  search,
  existing,
  disabled,
  onMapped,
  onError,
  onNotice,
}: {
  search?: SearchClient;
  existing: readonly { observer: string }[];
  disabled: boolean;
  onMapped: () => void;
  onError: (message: string) => void;
  onNotice: (message: string) => void;
}) {
  const [drafts, setDrafts] = useState<ObserverMapping[]>([]);
  const [busy, setBusy] = useState(false);
  const discover = async () => {
    if (!search || busy) return;
    setBusy(true);
    try {
      const result = await search.search({
        search: OBSERVER_DISCOVERY_SEARCH,
        earliest: "-4h",
        latest: "now",
        maxRows: 50,
        allowEmpty: true,
        signal: new AbortController().signal,
      });
      const rows = result.rows as DiscoveryRow[];
      const next = draftObserversFromRows(rows, existing);
      setDrafts(next);
      onNotice(
        next.length
          ? `${next.length} draft observer${next.length === 1 ? "" : "s"} found. Assign a scope and save.`
          : "No new exporters were found in the last 4 hours.",
      );
    } catch (reason: unknown) {
      onError(
        reason instanceof Error
          ? reason.message
          : "Observer discovery search failed.",
      );
    } finally {
      setBusy(false);
    }
  };
  const save = async (draft: ObserverMapping, scope: string) => {
    if (!scope.trim() || disabled) return;
    try {
      await observerMappingClient.map({ ...draft, scope: scope.trim() });
      setDrafts((current) =>
        current.filter((row) => row.observer !== draft.observer),
      );
      onNotice(`Mapped ${draft.observer} to ${scope.trim()}.`);
      onMapped();
    } catch (reason: unknown) {
      onError(
        reason instanceof Error
          ? reason.message
          : "Observer mapping could not be stored.",
      );
    }
  };
  return (
    <div className="atlas-observer-discovery">
      <button
        type="button"
        className="atlas-btn-secondary"
        disabled={disabled || busy || !search}
        onClick={() => void discover()}
      >
        Discover observers
      </button>
      {drafts.map((draft) => (
        <DraftRow
          key={`${draft.observer_kind}:${draft.observer}`}
          draft={draft}
          disabled={disabled}
          onSave={save}
        />
      ))}
    </div>
  );
}

function DraftRow({
  draft,
  disabled,
  onSave,
}: {
  draft: ObserverMapping;
  disabled: boolean;
  onSave: (draft: ObserverMapping, scope: string) => void;
}) {
  const [scope, setScope] = useState("");
  return (
    <p>
      {draft.observer_kind} {draft.observer}{" "}
      <input
        aria-label={`Scope for ${draft.observer}`}
        value={scope}
        disabled={disabled}
        onChange={(event) => setScope(event.target.value)}
        placeholder="scope"
        spellCheck={false}
      />{" "}
      <button
        type="button"
        className="atlas-btn-primary"
        disabled={disabled || !scope.trim()}
        onClick={() => onSave(draft, scope)}
      >
        Save mapping
      </button>
    </p>
  );
}
