import { useEffect, useRef, useState } from "react";
import type {
  ControllerApplication,
  ControllerNode,
} from "./data/appDynamicsCatalog";
import { loadAppDynamicsNetwork } from "./data/appDynamicsNetwork";
import type { SearchClient } from "./data/searchClient";
import Table from "./SimpleTable";
import { AppDynamicsObservedMap } from "./AppDynamicsObservedMap";
import type { Theme } from "./theme";

function NodeNetworkRead({
  client,
  node,
  snapshotAt,
  earliest,
  latest,
  theme,
  timezone,
}: {
  client: SearchClient;
  node: ControllerNode;
  snapshotAt: number;
  earliest: string;
  latest: string;
  theme?: Theme;
  timezone?: string;
}) {
  const active = useRef<AbortController>();
  const [result, setResult] =
    useState<Awaited<ReturnType<typeof loadAppDynamicsNetwork>>>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [dropsOnly, setDropsOnly] = useState(false);
  const [view, setView] = useState<"Map" | "Table">("Map");
  useEffect(() => () => active.current?.abort(), []);

  async function inspect() {
    const controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setResult(undefined);
    setError(false);
    setLoading(true);
    try {
      const next = await loadAppDynamicsNetwork(
        client,
        node,
        snapshotAt,
        earliest,
        latest,
        controller.signal,
        timezone,
      );
      if (!controller.signal.aborted) setResult(next);
    } catch {
      if (!controller.signal.aborted) setError(true);
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  const rows =
    result?.state === "observed"
      ? result.observations.filter(
          (row) => !dropsOnly || row.verdict === "DROPPED",
        )
      : [];
  return (
    <>
      <button
        className="primary-button appd-observe-button"
        type="button"
        onClick={() => void inspect()}
        disabled={loading}
      >
        {loading
          ? "Checking Hubble observations…"
          : "Check Hubble observations"}
      </button>
      {error && (
        <p role="status">Hubble evidence is unavailable or incomplete.</p>
      )}
      {result?.state === "identity-unavailable" && (
        <p role="status">
          A unique, verified Kubernetes pod match is unavailable for this
          Controller node.
        </p>
      )}
      {result?.state === "window-unavailable" && (
        <p role="status">
          The selected time range does not overlap the verified pod identity.
        </p>
      )}
      {result?.state === "observed" && (
        <>
          <p>
            Hubble observations for {result.identity.cluster} ·{" "}
            {result.identity.namespace}/{result.identity.pod} ·{" "}
            {result.identity.ip}. Routing scope {result.identity.scope}.{" "}
            {new Date(result.start * 1000).toISOString()} to{" "}
            {new Date(result.end * 1000).toISOString()}.
          </p>
          {result.observations.length === 0 ? (
            <p role="status">
              No matching Hubble records are available in this window. Traffic
              and policy outcomes are unknown.
            </p>
          ) : (
            <>
              <div
                className="adm atlas-appd-controls atlas-appd-network-toolbar"
                data-adm-theme={theme}
              >
                <div
                  className="segmented"
                  role="group"
                  aria-label="Network view"
                >
                  {(["Map", "Table"] as const).map((option) => (
                    <button
                      key={option}
                      type="button"
                      aria-pressed={view === option}
                      onClick={() => setView(option)}
                    >
                      {option}
                    </button>
                  ))}
                </div>
                <label>
                  <input
                    type="checkbox"
                    checked={dropsOnly}
                    onChange={(event) =>
                      setDropsOnly(event.currentTarget.checked)
                    }
                  />
                  Dropped only
                </label>
              </div>
              {result.capped && (
                <p role="status">
                  Showing up to {result.observations.length} records, with drops
                  first.
                </p>
              )}
              {rows.length && view === "Map" && (
                <AppDynamicsObservedMap
                  key={String(dropsOnly)}
                  observations={rows}
                  identity={result.identity}
                  start={result.start}
                  end={result.end}
                  theme={theme}
                />
              )}
              {rows.length > 0 && view === "Table" && (
                <Table
                  aria-label="Observed Hubble traffic"
                  horizontalOverflow="scroll"
                >
                  <Table.Head>
                    <Table.HeadCell>Time (UTC)</Table.HeadCell>
                    <Table.HeadCell>Source</Table.HeadCell>
                    <Table.HeadCell>Destination</Table.HeadCell>
                    <Table.HeadCell>Destination port</Table.HeadCell>
                    <Table.HeadCell>Protocol</Table.HeadCell>
                    <Table.HeadCell>Verdict</Table.HeadCell>
                    <Table.HeadCell>Drop reason</Table.HeadCell>
                  </Table.Head>
                  <Table.Body>
                    {rows.map((row, position) => (
                      <Table.Row key={position}>
                        <Table.Cell>
                          {new Date(row.at * 1000).toISOString()}
                        </Table.Cell>
                        <Table.Cell>{row.source}</Table.Cell>
                        <Table.Cell>{row.destination}</Table.Cell>
                        <Table.Cell>{row.destinationPort ?? "—"}</Table.Cell>
                        <Table.Cell>{row.protocol}</Table.Cell>
                        <Table.Cell>{row.verdict}</Table.Cell>
                        <Table.Cell>{row.reason ?? "—"}</Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table>
              )}
              {rows.length === 0 && (
                <p role="status">
                  No dropped records in the returned Hubble observations.
                </p>
              )}
            </>
          )}
        </>
      )}
    </>
  );
}

export function AppDynamicsNetwork({
  app,
  ...props
}: Omit<Parameters<typeof NodeNetworkRead>[0], "node"> & {
  app: ControllerApplication;
}) {
  const candidates = app.tiers.flatMap((tier) =>
    tier.nodes
      .filter((node) => node.machine && node.addresses.length)
      .map((node) => ({
        id: `${tier.id}:${node.id}`,
        node,
      })),
  );
  const [selected, setSelected] = useState("");
  const node = candidates.find((item) => item.id === selected)?.node;
  const chooser = (
    <label>
      Controller node
      <select
        value={selected}
        onChange={(event) => setSelected(event.currentTarget.value)}
      >
        <option value="">Choose a node</option>
        {candidates.map(({ id, node }) => (
          <option key={id} value={id}>
            {node.name} · {node.id}
          </option>
        ))}
      </select>
    </label>
  );
  return (
    <section aria-label="Network communications">
      <h2>Network communications</h2>
      {candidates.length ? (
        <div className="appd-map-selector">{chooser}</div>
      ) : (
        <p>
          No Controller nodes with a reported machine and IP address are
          available for a pod match.
        </p>
      )}
      {node && (
        <NodeNetworkRead
          key={JSON.stringify([selected, props.earliest, props.latest])}
          {...props}
          node={node}
        />
      )}
    </section>
  );
}
