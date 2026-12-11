import { isSafeIdentifier, pageURL } from "../app/urlState";
import { isImpactScope } from "../impact/url";
import type { Row } from "../rows";

export const ANOMALY_LOOKBACK = "-24h";

export type AnomalyKind =
  | "newly_blocked"
  | "redundancy_loss"
  | "new_dependency"
  | "telemetry_blindness";

export interface AnomalyRow {
  id: string;
  kind: AnomalyKind;
  label: string;
  scope?: string;
  src?: string;
  dst?: string;
  href: string;
}

const KIND_LABEL: Record<AnomalyKind, string> = {
  newly_blocked: "Newly blocked",
  redundancy_loss: "Redundancy loss",
  new_dependency: "Unexpected new dependency",
  telemetry_blindness: "Telemetry blindness",
};

export const ANOMALY_SEARCHES: Record<AnomalyKind, string> = {
  newly_blocked: `\`adm_index_summary\` source="adm:conversation" adm_record="conversation" earliest=${ANOMALY_LOOKBACK} latest=now | \`adm_summary_dedup\` | addinfo | eval phase=if(_time>=info_max_time-3600, "now", "then") | stats sum(eval(if(phase=="now" AND coalesce(tonumber(acl_drops), 0)>0, 1, 0))) AS blocked sum(eval(if(phase=="then" AND coalesce(tonumber(acl_drops), 0)>0, 1, 0))) AS prior_blocked by client_ip server_ip server_port scope | where blocked>0 AND prior_blocked=0 | head 8 | eval kind="newly_blocked" | table kind scope client_ip server_ip`,
  redundancy_loss: `\`adm_index_summary\` source="adm:conversation" adm_record="conversation" earliest=${ANOMALY_LOOKBACK} latest=now | \`adm_summary_dedup\` | addinfo | eval phase=if(_time>=info_max_time-3600, "now", "then") | stats dc(eval(if(phase=="then", observer, null()))) AS prior_observers dc(eval(if(phase=="now", observer, null()))) AS observers by client_ip server_ip server_port scope | where prior_observers>=2 AND observers=1 | head 8 | eval kind="redundancy_loss" | table kind scope client_ip server_ip`,
  new_dependency: `\`adm_index_summary\` source="adm:conversation" adm_record="conversation" earliest=${ANOMALY_LOOKBACK} latest=now | \`adm_summary_dedup\` | stats min(_time) AS first by client_ip server_ip server_port scope | addinfo | where first>=info_max_time-4200 | head 8 | eval kind="new_dependency" | table kind scope client_ip server_ip`,
  telemetry_blindness: `\`adm_index_netflow\` sourcetype="stream:netflow" earliest=-70m latest=now | head 1 | eval kind="telemetry_blindness", scope="netflow" | table kind scope`,
};

function token(value: unknown): string | undefined {
  return typeof value === "string" &&
    (isSafeIdentifier(value) || isImpactScope(value))
    ? value
    : undefined;
}

export function anomalyHref(row: {
  kind: AnomalyKind;
  scope?: string;
  src?: string;
  dst?: string;
}): string {
  const params = new URLSearchParams();
  params.set("mode", "live");
  params.set("earliest", ANOMALY_LOOKBACK);
  params.set("latest", "now");
  if (row.scope && isImpactScope(row.scope)) params.set("scope", row.scope);
  if (row.kind === "telemetry_blindness") return pageURL("impact", params);
  if (row.src && isSafeIdentifier(row.src)) params.set("trace_src", row.src);
  if (row.dst && isSafeIdentifier(row.dst)) params.set("trace_dst", row.dst);
  if (row.scope && isImpactScope(row.scope))
    params.set("trace_scope", row.scope);
  return pageURL("map", params);
}

export function parseAnomalyRows(
  kind: AnomalyKind,
  rows: readonly Row[],
): AnomalyRow[] {
  if (kind === "telemetry_blindness") {
    if (rows.length > 0) return [];
    return [
      {
        id: "telemetry-blindness",
        kind,
        label: KIND_LABEL[kind],
        href: anomalyHref({ kind }),
      },
    ];
  }
  const out: AnomalyRow[] = [];
  for (const row of rows) {
    const src = token(row.client_ip);
    const dst = token(row.server_ip);
    const scope = token(row.scope);
    const id = [kind, scope, src, dst].filter(Boolean).join(":");
    if (!id || out.some((item) => item.id === id)) continue;
    out.push({
      id,
      kind,
      label: KIND_LABEL[kind],
      scope,
      src,
      dst,
      href: anomalyHref({ kind, scope, src, dst }),
    });
  }
  return out;
}
