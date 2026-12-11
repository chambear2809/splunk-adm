import { useEffect, useId, useRef, useState } from "react";
import TextExport from "@splunk/react-ui/Text";
import { toolkitDefault } from "../app/interop";
import { observerMappingClient } from "../data/observerMappingClient";
import { SuggestionList, useInputList } from "./setupLists";

const Text = toolkitDefault(TextExport);

export function ObserverMappingForm({
  disabled,
  onMapped,
  onError,
  onNotice,
  suggestions,
}: {
  suggestions: { kinds: readonly string[]; scopes: readonly string[] };
  disabled: boolean;
  onMapped: () => void;
  onError: (message: string) => void;
  onNotice: (message: string) => void;
}) {
  const [kind, setKind] = useState("");
  const [observer, setObserver] = useState("");
  const [scope, setScope] = useState("");
  const [cluster, setCluster] = useState("");
  const [busy, setBusy] = useState(false);
  const listId = useId();
  const kindListId = suggestions.kinds.length ? `${listId}-kinds` : undefined;
  const scopeListId = suggestions.scopes.length
    ? `${listId}-scopes`
    : undefined;
  const kindRef = useInputList(kindListId);
  const scopeRef = useInputList(scopeListId);
  const submitController = useRef<AbortController | null>(null);
  useEffect(() => () => submitController.current?.abort(), []);
  const canSubmit =
    !disabled &&
    !busy &&
    Boolean(kind.trim() && observer.trim() && scope.trim());
  return (
    <form
      className="atlas-observer-map"
      onSubmit={(event) => {
        event.preventDefault();
        if (!canSubmit) return;
        submitController.current?.abort();
        const controller = new AbortController();
        submitController.current = controller;
        setBusy(true);
        void observerMappingClient
          .map(
            {
              observer_kind: kind.trim().toLowerCase(),
              observer: observer.trim().toLowerCase(),
              scope: scope.trim(),
              ...(cluster.trim() ? { cluster: cluster.trim() } : {}),
            },
            controller.signal,
          )
          .then(() => {
            if (controller.signal.aborted) return;
            setKind("");
            setObserver("");
            setScope("");
            setCluster("");
            onNotice(
              "Observer mapping stored. Insert-only KV does not replace an existing row.",
            );
            onMapped();
          })
          .catch((error) => {
            if (controller.signal.aborted) return;
            onError(
              error instanceof Error
                ? error.message
                : "Observer mapping could not be stored.",
            );
          })
          .finally(() => {
            if (!controller.signal.aborted) setBusy(false);
          });
      }}
    >
      <h3>Map an unmapped observer</h3>
      <p className="muted">
        Insert-only. Reserved unmapped, unknown, or reserved scopes are
        rejected. NetFlow exporters, APIC hosts, FTD devices, clusters and
        Hubble nodes use this form instead of a CSV edit.
      </p>
      <label>
        Observer kind
        <Text
          aria-label="Observer kind"
          inputRef={kindRef}
          value={kind}
          disabled={disabled || busy}
          onChange={(_, { value }) => setKind(value)}
        />
      </label>
      <label>
        Observer
        <Text
          aria-label="Observer"
          value={observer}
          disabled={disabled || busy}
          onChange={(_, { value }) => setObserver(value)}
        />
      </label>
      <label>
        Scope
        <Text
          aria-label="Mapped scope"
          inputRef={scopeRef}
          value={scope}
          disabled={disabled || busy}
          onChange={(_, { value }) => setScope(value)}
        />
      </label>
      <label>
        Cluster (optional)
        <Text
          aria-label="Mapped cluster"
          value={cluster}
          disabled={disabled || busy}
          onChange={(_, { value }) => setCluster(value)}
        />
      </label>
      {kindListId && (
        <SuggestionList id={kindListId} values={suggestions.kinds} />
      )}
      {scopeListId && (
        <SuggestionList id={scopeListId} values={suggestions.scopes} />
      )}
      <button
        type="submit"
        className="secondary-button"
        disabled={
          disabled || busy || !kind.trim() || !observer.trim() || !scope.trim()
        }
      >
        Store mapping
      </button>
    </form>
  );
}
