import { Box, Database, Layers, X } from "lucide-react";
import { useRef, useState } from "react";
import type {
  ControllerApplication,
  ControllerNode,
  ControllerTier,
} from "./data/appDynamicsCatalog";
import { ControllerCanvasViewport } from "./map/ControllerCanvasViewport";

type Selection =
  | { kind: "Tier"; item: ControllerTier }
  | { kind: "Node"; item: ControllerNode; tier: ControllerTier }
  | { kind: "Backend"; item: ControllerApplication["backends"][number] };

function ControllerTopologyDetails({
  app,
  selection,
  onClose,
}: {
  app: ControllerApplication;
  selection: Selection;
  onClose: () => void;
}) {
  const fields: [string, string][] = [
    ["Application", app.name],
    [`${selection.kind} ID`, selection.item.id],
  ];
  switch (selection.kind) {
    case "Tier":
      fields.push(["Reported nodes", String(selection.item.nodes.length)]);
      break;
    case "Node":
      fields.push(
        ["Tier", selection.tier.name],
        ["Machine", selection.item.machine ?? "Unreported"],
        [
          "Controller addresses",
          selection.item.addresses.join(", ") || "Unreported",
        ],
      );
      break;
    case "Backend":
      fields.push(
        ["Exit point type", selection.item.exitPointType ?? "Unreported"],
        ["Relationship", "Controller-modeled · application scope"],
      );
      break;
  }
  return (
    <aside
      className="controller-topology-inspector"
      aria-label="Topology details"
    >
      <header>
        <h3>Topology details</h3>
        <button
          type="button"
          aria-label="Close topology details"
          onClick={onClose}
        >
          <X size={16} aria-hidden />
        </button>
      </header>
      <h4 aria-live="polite">{selection.item.name}</h4>
      <dl>
        {fields.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </aside>
  );
}

/** Application-scoped Controller relationships are kept out of the traffic graph. */
export function ControllerTopologyCanvas({
  app,
}: {
  app: ControllerApplication;
}) {
  const [selection, setSelection] = useState<Selection>();
  const opener = useRef<HTMLButtonElement>();
  function select(value: Selection, button: HTMLButtonElement) {
    opener.current = button;
    setSelection(value);
  }
  function close() {
    setSelection(undefined);
    opener.current?.focus();
  }
  return (
    <section
      className="controller-topology"
      data-inspecting={!!selection}
      aria-label="AppDynamics topology"
      onKeyDown={(event) => {
        if (event.key === "Escape" && selection) close();
      }}
    >
      <ControllerCanvasViewport>
        <section aria-label="Application tiers and nodes">
          <h3>Application</h3>
          <div className="controller-topology-app">
            <header>
              <Layers size={18} aria-hidden />
              <strong>{app.name}</strong>
            </header>
            {app.tiers.length ? (
              <div className="controller-topology-tiers">
                {app.tiers.map((tier) => (
                  <article key={tier.id} className="controller-topology-card">
                    <header>
                      <Layers size={16} aria-hidden />
                      <div>
                        <h4>
                          <button
                            type="button"
                            aria-pressed={
                              selection?.kind === "Tier" &&
                              selection.item === tier
                            }
                            onClick={(event) =>
                              select(
                                { kind: "Tier", item: tier },
                                event.currentTarget,
                              )
                            }
                          >
                            {tier.name}
                          </button>
                        </h4>
                        <small>Tier ID {tier.id}</small>
                      </div>
                    </header>
                    {tier.nodes.length ? (
                      <ul>
                        {tier.nodes.map((node) => (
                          <li key={node.id}>
                            <Box size={15} aria-hidden />
                            <div>
                              <button
                                type="button"
                                aria-pressed={
                                  selection?.kind === "Node" &&
                                  selection.item === node
                                }
                                onClick={(event) =>
                                  select(
                                    { kind: "Node", item: node, tier },
                                    event.currentTarget,
                                  )
                                }
                              >
                                {node.name}
                              </button>
                              <small>
                                Node ID {node.id}
                                {node.machine && ` · ${node.machine}`}
                              </small>
                              {node.addresses.length > 0 && (
                                <small>{node.addresses.join(", ")}</small>
                              )}
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p>No nodes reported.</p>
                    )}
                  </article>
                ))}
              </div>
            ) : (
              <p>No tiers reported.</p>
            )}
          </div>
        </section>
        <section aria-label="Controller-modeled dependencies">
          <h3>Dependencies</h3>
          {app.backends.length ? (
            <div className="controller-topology-dependencies">
              <p>Controller-modeled · application scope</p>
              <ul>
                {app.backends.map((backend) => (
                  <li key={backend.id} className="controller-topology-card">
                    <header>
                      <Database size={16} aria-hidden />
                      <div>
                        <h4>
                          <button
                            type="button"
                            aria-pressed={
                              selection?.kind === "Backend" &&
                              selection.item === backend
                            }
                            onClick={(event) =>
                              select(
                                { kind: "Backend", item: backend },
                                event.currentTarget,
                              )
                            }
                          >
                            {backend.name}
                          </button>
                        </h4>
                        <small>
                          Backend ID {backend.id}
                          {backend.exitPointType &&
                            ` · ${backend.exitPointType}`}
                        </small>
                      </div>
                    </header>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p>No Controller-modeled dependencies reported.</p>
          )}
        </section>
      </ControllerCanvasViewport>
      {selection && (
        <ControllerTopologyDetails
          app={app}
          selection={selection}
          onClose={close}
        />
      )}
    </section>
  );
}
