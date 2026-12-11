import { useState } from "react";

export type MapPanel =
  | "settings"
  | "help"
  | "warnings"
  | "export"
  | "changes"
  | "saved"
  | "scope"
  | "appd"
  | "filters"
  | "more"
  | "legend"
  | "trace";

/** Toolbar/popover open state for Map. Live maps with empty args start on scope. */
export function useMapPanel(initial: MapPanel | null) {
  const [panel, setPanel] = useState<MapPanel | null>(initial);
  const [findingsOpen, setFindingsOpen] = useState(false);
  const [ownershipOpen, setOwnershipOpen] = useState(false);
  const toggle = (next: MapPanel) =>
    setPanel((current) => (current === next ? null : next));
  return {
    panel,
    setPanel,
    toggle,
    findingsOpen,
    setFindingsOpen,
    ownershipOpen,
    setOwnershipOpen,
  };
}
