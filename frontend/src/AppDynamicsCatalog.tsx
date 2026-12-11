import { useEffect, useState } from "react";
import {
  pageURL,
  stateParams,
  writeUrlState,
  type UrlState,
} from "./app/urlState";
import {
  loadControllerCatalog,
  type ControllerApplication,
  type ControllerCatalog,
} from "./data/appDynamicsCatalog";
import { loadControllerApm } from "./data/appDynamicsMetrics";
import type { DevicePathResult } from "./data/devicePathEvidence";
import type { SearchClient } from "./data/searchClient";
import Table from "./SimpleTable";
import { ControllerTopologyCanvas } from "./ControllerTopologyCanvas";
import { AppDynamicsNetwork } from "./AppDynamicsNetwork";
import type { Theme } from "./theme";
import { TimePicker } from "./map/TimePicker";

function useCatalog(client?: SearchClient, live = false) {
  const [catalog, setCatalog] = useState<ControllerCatalog>();
  const [error, setError] = useState<string>();
  useEffect(() => {
    if (!client || !live) return;
    const controller = new AbortController();
    void loadControllerCatalog(client, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setCatalog(value);
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted)
          setError(
            reason instanceof Error
              ? reason.message
              : "Controller inventory unavailable.",
          );
      });
    return () => controller.abort();
  }, [client, live]);
  return { catalog, error };
}

function controllerMapUrl(
  state: UrlState,
  catalog: ControllerCatalog,
  app: ControllerApplication,
) {
  return pageURL(
    "map",
    stateParams({
      ...state,
      appd: {
        applicationId: app.id,
        snapshotId: catalog.snapshotId,
        snapshotAt: String(catalog.snapshotAt),
        authority: catalog.authority,
        scope: catalog.scope,
      },
    }),
  );
}

function ControllerApplicationSelector({
  state,
  catalog,
  currentId = "",
}: {
  state: UrlState;
  catalog: ControllerCatalog;
  currentId?: string;
}) {
  const [selectedId, setSelectedId] = useState(currentId);
  const selected = catalog.applications.find((app) => app.id === selectedId);
  if (!catalog.applications.length)
    return <p role="status">No AppDynamics applications in this snapshot.</p>;
  const canOpen = selected && selected.id !== currentId;
  return (
    <div className="appd-map-selector">
      <label>
        AppDynamics application
        <select
          value={selected?.id ?? ""}
          onChange={(event) => setSelectedId(event.currentTarget.value)}
        >
          <option value="">Choose an application</option>
          {catalog.applications.map((app) => (
            <option key={app.id} value={app.id}>
              {app.name} · {app.id}
            </option>
          ))}
        </select>
      </label>
      {canOpen ? (
        <a
          className="primary-button"
          href={controllerMapUrl(state, catalog, selected)}
        >
          Open on Map
        </a>
      ) : (
        <button className="primary-button" type="button" disabled>
          Open on Map
        </button>
      )}
    </div>
  );
}

export function ControllerMapPicker({
  client,
  state,
}: {
  client: SearchClient;
  state: UrlState;
}) {
  const { catalog, error } = useCatalog(client, state.mode === "live");
  return (
    <section
      id="appd-map-picker"
      className="popover"
      aria-label="AppDynamics applications"
    >
      {error ? (
        <p role="status">Controller inventory unavailable: {error}</p>
      ) : catalog ? (
        <ControllerApplicationSelector state={state} catalog={catalog} />
      ) : (
        <p role="status">Loading Controller inventory…</p>
      )}
    </section>
  );
}

type ControllerApmResult = Awaited<ReturnType<typeof loadControllerApm>>;

const utcMinute = (time: number) =>
  new Date(time * 1000).toISOString().slice(0, 16).replace("T", " ");

export function ControllerApmTable({
  result,
}: {
  result: ControllerApmResult;
}) {
  const { samples, earliest, latest } = result;
  return (
    <>
      <p>
        Sample window (UTC): {utcMinute(earliest)} to {utcMinute(latest)}.
        Measurements are controller aggregates for a transaction and tier.
      </p>
      {samples.length ? (
        <>
          <Table
            aria-label="AppDynamics transaction metrics"
            horizontalOverflow="scroll"
          >
            <Table.Head>
              <Table.HeadCell>Sample minute (UTC)</Table.HeadCell>
              <Table.HeadCell>Tier</Table.HeadCell>
              <Table.HeadCell>Transaction</Table.HeadCell>
              <Table.HeadCell>Calls/min</Table.HeadCell>
              <Table.HeadCell>Average response (ms)</Table.HeadCell>
              <Table.HeadCell>Errors/min</Table.HeadCell>
            </Table.Head>
            <Table.Body>
              {samples.slice(0, 100).map((sample) => (
                <Table.Row
                  key={JSON.stringify([
                    sample.sampleAt,
                    sample.tier,
                    sample.transactionId,
                  ])}
                >
                  <Table.Cell>{utcMinute(sample.sampleAt)}</Table.Cell>
                  <Table.Cell>{sample.tier}</Table.Cell>
                  <Table.Cell
                    title={`Controller transaction ID ${sample.transactionId}`}
                  >
                    {sample.transaction}
                  </Table.Cell>
                  <Table.Cell>{sample.callsPerMinute ?? "—"}</Table.Cell>
                  <Table.Cell>{sample.averageResponseMs ?? "—"}</Table.Cell>
                  <Table.Cell>{sample.errorsPerMinute ?? "—"}</Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
          <p>
            A dash indicates no usable sample.
            {samples.length > 100 && (
              <> Showing the latest 100 of {samples.length} rows.</>
            )}
          </p>
        </>
      ) : (
        <p>
          No AppDynamics metric samples for this application in the selected
          window.
        </p>
      )}
    </>
  );
}

function ControllerApplicationApm({
  client,
  catalog,
  app,
  earliest,
  latest,
  timezone,
}: {
  client: SearchClient;
  catalog: ControllerCatalog;
  app: ControllerApplication;
  earliest: string;
  latest: string;
  timezone?: string;
}) {
  const [result, setResult] = useState<ControllerApmResult>();
  const [unavailable, setUnavailable] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    void loadControllerApm(
      client,
      {
        authority: catalog.authority,
        scope: catalog.scope,
        applicationId: app.id,
        tiers: app.tiers,
        earliest,
        latest,
        timezone,
      },
      controller.signal,
    )
      .then((next) => {
        if (!controller.signal.aborted) setResult(next);
      })
      .catch(() => {
        if (!controller.signal.aborted) setUnavailable(true);
      });
    return () => controller.abort();
  }, [client, catalog, app, earliest, latest, timezone]);
  return (
    <section aria-label="AppDynamics APM">
      <h2>AppDynamics APM</h2>
      {unavailable ? (
        <p role="status">
          APM metrics are unavailable. Check the qualified controller origin,
          index, and search permissions.
        </p>
      ) : result ? (
        <ControllerApmTable result={result} />
      ) : (
        <p role="status">Loading AppDynamics metrics…</p>
      )}
    </section>
  );
}

export function ControllerCatalogSection({
  state,
  client,
}: {
  state: UrlState;
  client?: SearchClient;
}) {
  const { catalog, error } = useCatalog(client, state.mode === "live");
  return (
    <section aria-label="AppDynamics Controller catalog">
      <h2>AppDynamics Controller catalog</h2>
      <p>
        Controller applications are a separate inventory from OpenTelemetry
        Kubernetes services.
      </p>
      {state.mode !== "live" || !client ? (
        <p>
          Available when a qualified Controller source is configured in Splunk.
        </p>
      ) : error ? (
        <p role="status">Controller inventory unavailable: {error}</p>
      ) : !catalog ? (
        <p role="status">Loading Controller inventory…</p>
      ) : (
        <>
          <p>
            Controller authority: {catalog.authority} · Routing scope:{" "}
            {catalog.scope} · Snapshot:{" "}
            {new Date(catalog.snapshotAt * 1000).toISOString()}
          </p>
          <ul>
            {catalog.applications.map((app) => (
              <li key={app.id}>
                <a href={controllerMapUrl(state, catalog, app)}>{app.name}</a> ·
                Controller application ID {app.id} · {app.tiers.length} tiers ·{" "}
                {app.tiers.reduce((n, t) => n + t.nodes.length, 0)} nodes
              </li>
            ))}
          </ul>
          <p>
            Node addresses are point-in-time claims, not historical IP
            ownership.
          </p>
        </>
      )}
    </section>
  );
}

/** The resolver supplies alternatives only when complete qualified attachments exist. */
export function ControllerPath({ result }: { result?: DevicePathResult }) {
  return (
    <section aria-label="Device path evidence">
      <h2>Device path</h2>
      {!result ? (
        <p>
          Unknown: complete, source-qualified attachment evidence is
          unavailable. ACI evidence is quarantined.
        </p>
      ) : (
        <>
          <p>
            Status:{" "}
            {result.status === "candidate" ? "Topology candidates" : "Unknown"}{" "}
            · {result.reason}
          </p>
          <p>Packet traversal is not observed.</p>
          {result.endpoints.map((item, i) => (
            <div key={i}>
              <h3>Endpoint {item.endpoint.address}</h3>
              <p>
                Identity: {item.endpoint.identitySource} /{" "}
                {item.endpoint.identityAuthority} / {item.endpoint.identityId}
              </p>
              {item.owners.length === 0 && <p>Owner evidence unavailable.</p>}
              {item.owners.map((owner, j) => (
                <p key={j}>
                  Owner: {owner.identitySource} / {owner.identityAuthority} /{" "}
                  {owner.identityId} · {owner.provenance.source} /{" "}
                  {owner.provenance.snapshotId} / {owner.provenance.recordId}
                </p>
              ))}
              {item.attachments.length === 0 && (
                <p>Attachment evidence unavailable.</p>
              )}
              {item.attachments.map((attachment, j) => (
                <p key={j}>
                  Attachment: {attachment.device} {attachment.interface} ·{" "}
                  {attachment.provenance.source} /{" "}
                  {attachment.provenance.snapshotId} /{" "}
                  {attachment.provenance.recordId}
                </p>
              ))}
            </div>
          ))}
          {result.issues.length > 0 && (
            <ul>
              {result.issues.map((issue, i) => (
                <li key={i}>{issue.code}</li>
              ))}
            </ul>
          )}
          {result.alternatives.map((path, i) => (
            <div key={i}>
              <h3>Candidate {i + 1}</h3>
              <ul>
                {path.map((hop, j) => (
                  <li key={j}>
                    {hop.device} {hop.interface} → {hop.peerDevice}{" "}
                    {hop.peerInterface} · {hop.provenance.source} /{" "}
                    {hop.provenance.snapshotId} / {hop.provenance.recordId}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </>
      )}
    </section>
  );
}

export function ControllerMap({
  state,
  client,
  theme,
  timezone,
  inSplunk = false,
}: {
  state: UrlState;
  client?: SearchClient;
  theme?: Theme;
  timezone?: string;
  inSplunk?: boolean;
}) {
  const [view, setView] = useState<"Controller topology" | "Network">(
    "Controller topology",
  );
  const [bounds, setBounds] = useState({
    earliest: state.earliest,
    latest: state.latest,
  });
  const currentState = { ...state, ...bounds };
  const { catalog, error } = useCatalog(client, state.mode === "live");
  const selection = state.appd!;
  const same =
    catalog &&
    catalog.authority === selection.authority &&
    catalog.scope === selection.scope &&
    catalog.snapshotId === selection.snapshotId &&
    catalog.snapshotAt === Number(selection.snapshotAt);
  const app = same
    ? catalog.applications.find((a) => a.id === selection.applicationId)
    : undefined;
  return (
    <main className="atlas-page atlas-page-wide">
      <p>
        <a
          href={pageURL(
            "applications",
            stateParams({ ...currentState, appd: undefined }),
          )}
        >
          Applications
        </a>
      </p>
      <h1>
        {app
          ? `${app.name} · Controller application ID ${app.id}`
          : "AppDynamics application"}
      </h1>
      {client && state.mode === "live" && catalog && !error && (
        <div className="atlas-appd-header">
          <ControllerApplicationSelector
            key={JSON.stringify([catalog.snapshotId, app?.id])}
            state={currentState}
            catalog={catalog}
            currentId={app?.id}
          />
          <div className="adm atlas-appd-controls" data-adm-theme={theme}>
            <TimePicker
              {...bounds}
              timezone={timezone}
              live={inSplunk}
              onChange={(earliest, latest) => {
                setBounds({ earliest, latest });
                writeUrlState({ ...state, earliest, latest });
              }}
            />
          </div>
        </div>
      )}
      {!client || state.mode !== "live" ? (
        <p>Controller inventory requires a qualified live source.</p>
      ) : error ? (
        <p role="alert">Controller inventory unavailable: {error}</p>
      ) : !catalog ? (
        <p role="status">Loading Controller inventory…</p>
      ) : !same ? (
        <p role="alert">
          The linked snapshot is no longer current. Select an application to
          open the latest complete snapshot.
        </p>
      ) : !app ? (
        <p role="alert">
          The selected application is absent from this snapshot.
        </p>
      ) : (
        <>
          <details className="atlas-appd-snapshot">
            <summary>Controller snapshot</summary>
            <p>
              Authority: {catalog.authority} · Routing scope: {catalog.scope} ·
              Snapshot {catalog.snapshotId} at{" "}
              {new Date(catalog.snapshotAt * 1000).toISOString()}
            </p>
          </details>
          <div className="adm atlas-appd-controls" data-adm-theme={theme}>
            <div
              className="segmented"
              role="group"
              aria-label="Application Map view"
            >
              {(["Controller topology", "Network"] as const).map((option) => (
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
          </div>
          {view === "Controller topology" ? (
            <ControllerTopologyCanvas
              key={JSON.stringify([catalog.snapshotId, app.id])}
              app={app}
            />
          ) : (
            <AppDynamicsNetwork
              key={JSON.stringify([catalog.snapshotId, app.id])}
              app={app}
              client={client}
              theme={theme}
              snapshotAt={catalog.snapshotAt}
              timezone={timezone}
              {...bounds}
            />
          )}
          <ControllerApplicationApm
            key={JSON.stringify([
              catalog.authority,
              catalog.scope,
              catalog.snapshotId,
              app.id,
              bounds.earliest,
              bounds.latest,
            ])}
            client={client}
            catalog={catalog}
            app={app}
            timezone={timezone}
            {...bounds}
          />
          <ControllerPath />
        </>
      )}
    </main>
  );
}
