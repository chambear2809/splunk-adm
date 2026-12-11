import type { ObserverMapping } from "../data/observerMappingClient";

export const OBSERVER_DISCOVERY_SEARCH =
  '| tstats values(exporter_ip) as exporter_ip where (sourcetype="stream:netflow" OR sourcetype="cisco:dc:aci:class") earliest=-4h by sourcetype | mvexpand exporter_ip | head 50';

export interface DiscoveryRow {
  sourcetype?: string;
  exporter_ip?: string;
  host?: string;
  apic?: string;
  cluster?: string;
}

export function draftObserversFromRows(
  rows: readonly DiscoveryRow[],
  existing: readonly { observer: string }[],
): ObserverMapping[] {
  const seen = new Set(
    existing.map((row) => row.observer.trim().toLowerCase()),
  );
  const drafts: ObserverMapping[] = [];
  for (const row of rows) {
    const observer = (row.exporter_ip || row.host || row.apic || "").trim();
    if (!observer || seen.has(observer.toLowerCase())) continue;
    seen.add(observer.toLowerCase());
    const kind = /aci|apic/i.test(row.sourcetype ?? "")
      ? "apic"
      : row.cluster
        ? "cluster"
        : "exporter";
    drafts.push({
      observer_kind: kind,
      observer: observer.toLowerCase(),
      scope: "",
      mapping_status: "mapped",
    });
  }
  return drafts;
}
