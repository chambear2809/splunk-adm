import { useId, useState } from "react";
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
import { SuggestionList } from "./setupLists";

export function ObserverDiscovery({
  search,
  existing,
  scopeSuggestions = [],
  disabled,
  onMapped,
  onError,
  onNotice,
}: {
  search?: SearchClient;
  existing: readonly { observer: string }[];
  scopeSuggestions?: readonly string[];
  disabled: boolean;
  onMapped: () => void;
  onError: (message: string) => void;
  onNotice: (message: string) => void;
}) {
  const [drafts, setDrafts] = useState<ObserverMapping[]>([]);
  const [busy, setBusy] = useState(false);
  const listId = `${useId()}-discovery-scopes`;
  const scopeListId = scopeSuggestions.length ? listId : undefined;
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
      <div className="atlas-observer-discovery-bar">
        <button
          type="button"
          className="atlas-btn-secondary"
          disabled={disabled || busy || !search}
          onClick={() => void discover()}
        >
          Discover observers
        </button>
        {drafts.length > 0 && (
          <span className="muted">
            {drafts.length} unmapped{" "}
            {drafts.length === 1 ? "observer" : "observers"} ready to assign
          </span>
        )}
      </div>
      {scopeListId && (
        <SuggestionList id={scopeListId} values={scopeSuggestions} />
      )}
      {drafts.length > 0 && (
        <div className="atlas-observer-drafts">
          {drafts.map((draft) => (
            <DraftRow
              key={`${draft.observer_kind}:${draft.observer}`}
              draft={draft}
              scopeListId={scopeListId}
              disabled={disabled}
              onSave={save}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function DraftRow({
  draft,
  scopeListId,
  disabled,
  onSave,
}: {
  draft: ObserverMapping;
  scopeListId?: string;
  disabled: boolean;
  onSave: (draft: ObserverMapping, scope: string) => void;
}) {
  const [scope, setScope] = useState("");
  return (
    <div className="atlas-observer-draft-row">
      <span className="atlas-observer-draft-id">
        <span className="admin-pill" data-tone="neutral">
          {draft.observer_kind}
        </span>
        <code>{draft.observer}</code>
      </span>
      <input
        aria-label={`Scope for ${draft.observer}`}
        list={scopeListId}
        value={scope}
        disabled={disabled}
        onChange={(event) => setScope(event.target.value)}
        placeholder="Assign scope"
        spellCheck={false}
      />
      <button
        type="button"
        className="atlas-btn-primary"
        disabled={disabled || !scope.trim()}
        onClick={() => onSave(draft, scope)}
      >
        Save mapping
      </button>
    </div>
  );
}
