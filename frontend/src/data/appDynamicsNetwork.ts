import type { ControllerNode } from "./appDynamicsCatalog";
import {
  literal,
  normalizeIp,
  routingScope,
  splQuoted,
  validText,
} from "./evidence";
import { requireNoSearchErrors, type SearchClient } from "./searchClient";
import { resolveTime } from "./timeBounds";

const FLOW_LIMIT = 100;
const IDENTITY_LIMIT = 16;
const MAX_WINDOW = 86400;

interface PodIdentity {
  ip: string;
  cluster: string;
  namespace: string;
  pod: string;
  scope: string;
  validFrom: number;
}

export interface AppDynamicsFlowObservation {
  at: number;
  source: string;
  destination: string;
  destinationPort?: number;
  protocol: string;
  verdict: string;
  reason?: string;
}

type NetworkResult =
  | { state: "identity-unavailable" | "window-unavailable" }
  | {
      state: "observed";
      identity: PodIdentity;
      start: number;
      end: number;
      capped: boolean;
      observations: AppDynamicsFlowObservation[];
    };

const readBudget = { serverSeconds: 25, clientMilliseconds: 30000 };

export async function loadAppDynamicsNetwork(
  client: SearchClient,
  node: ControllerNode,
  snapshotAt: number,
  earliest: string,
  latest: string,
  signal: AbortSignal,
  timezone?: string,
): Promise<NetworkResult> {
  const now = Date.now() / 1000;
  if (!Number.isFinite(snapshotAt) || snapshotAt < 0 || snapshotAt > now)
    return { state: "identity-unavailable" };
  const selectedStart = resolveTime(earliest, timezone, now);
  const selectedEnd = resolveTime(latest, timezone, now);
  if (selectedStart === undefined || selectedEnd === undefined)
    return { state: "window-unavailable" };
  const end = Math.min(now, selectedEnd);
  const windowStart = Math.max(selectedStart, end - MAX_WINDOW);
  if (end <= windowStart) return { state: "window-unavailable" };

  if (
    !node.machine ||
    !node.addresses.length ||
    node.addresses.length > IDENTITY_LIMIT
  )
    return { state: "identity-unavailable" };
  const pod = literal(node.name);
  const machine = literal(node.machine);
  const addresses = [...new Set(node.addresses.map(normalizeIp))];
  const byAddress = addresses.map((ip) => `ip=${splQuoted(ip)}`).join(" OR ");
  // Resolve Kubernetes scope independently of the Controller routing scope.
  const identitySearch = `| inputlookup adm_ip_identity where entity_kind="pod" source="k8s_pods" entity_name=${splQuoted(pod)} node=${splQuoted(machine)} (${byAddress})
| eval adm_pod_start=tonumber(valid_from), adm_pod_end=coalesce(tonumber(valid_end),tonumber(valid_to))
| where adm_pod_start<=${snapshotAt} AND (isnull(adm_pod_end) OR adm_pod_end>${now})
| head ${IDENTITY_LIMIT + 1} | fields entity_kind source entity_name node ip entity_id scope cluster namespace scope_mapping_verified adm_pod_start adm_pod_end`;
  const identities = requireNoSearchErrors(
    await client.search({
      search: identitySearch,
      earliest: String(Math.floor(windowStart)),
      latest: String(Math.ceil(end)),
      maxRows: IDENTITY_LIMIT + 1,
      allowEmpty: true,
      budget: readBudget,
      signal,
    }),
    "Kubernetes identity search",
  );
  // Ambiguous or partial identity results cannot establish the workload.
  if (identities.warnings.length || identities.rows.length !== 1)
    return { state: "identity-unavailable" };
  const row = identities.rows[0];
  const validFrom = Number(row.adm_pod_start);
  if (
    row.entity_kind !== "pod" ||
    row.source !== "k8s_pods" ||
    row.entity_name !== pod ||
    row.node !== machine ||
    Number(row.scope_mapping_verified) !== 1 ||
    !validText(row.entity_id, 255) ||
    !validText(row.scope, 253) ||
    !validText(row.cluster, 253) ||
    !validText(row.namespace, 253) ||
    typeof row.ip !== "string" ||
    !addresses.includes(normalizeIp(row.ip)) ||
    row.adm_pod_start == null ||
    row.adm_pod_start === "" ||
    !Number.isFinite(validFrom) ||
    validFrom < 0 ||
    validFrom > snapshotAt ||
    (row.adm_pod_end != null &&
      row.adm_pod_end !== "" &&
      !(Number(row.adm_pod_end) > now))
  )
    return { state: "identity-unavailable" };

  const identity = {
    ip: normalizeIp(row.ip),
    cluster: literal(row.cluster),
    namespace: literal(row.namespace),
    scope: routingScope(row.scope),
    pod,
    validFrom,
  };
  const start = Math.max(windowStart, identity.validFrom);
  if (end <= start) return { state: "window-unavailable" };
  const pair = splQuoted(`${identity.namespace}/${identity.pod}`);
  const address = splQuoted(identity.ip);
  const cluster = splQuoted(identity.cluster);
  const observingMachine = splQuoted(machine);
  const qualifiedMachine = splQuoted(`${identity.cluster}/${machine}`);
  // Use the Hubble path field reader, which admits the native drop and audit
  // verdicts that the forwarded-flow graph deliberately filters out. Cilium's
  // local "default" label needs corroboration from the collector and pod node.
  const flowSearch = `search \`adm_index_hubble\` \`adm_hubble_sourcetypes\` ${address}
| eval adm_kind="hubble"
| \`adm_path_hubble_fields\`
| eval source_ip=\`adm_ip(adm_hp_src)\`, destination_ip=\`adm_ip(adm_hp_dst)\`, observed_at=\`adm_iso_time(adm_hp_time)\`,
    node_path=coalesce(spath(_raw, "flow.node_name"), spath(_raw, "node_name")),
    source_cluster=spath(_raw, "flow.source.cluster_name"), destination_cluster=spath(_raw, "flow.destination.cluster_name")
| eval path_cluster=if(match(node_path, "/"), replace(node_path, "/.*$", ""), null()), collector_cluster='k8s.cluster.name'
| eval flow_cluster=coalesce(collector_cluster, path_cluster), default_is_local=if(collector_cluster==${cluster} AND (node_path==${observingMachine} OR node_path==${qualifiedMachine}), 1, 0)
| where flow_cluster==${cluster} AND (isnull(path_cluster) OR path_cluster==flow_cluster) AND observed_at>=${start} AND observed_at<${end}
| where (source_ip==${address} AND adm_src_pod==${pair} AND (isnull(source_cluster) OR source_cluster==flow_cluster OR (source_cluster=="default" AND default_is_local==1)))
    OR (destination_ip==${address} AND adm_dst_pod==${pair} AND (isnull(destination_cluster) OR destination_cluster==flow_cluster OR (destination_cluster=="default" AND default_is_local==1)))
| where isnotnull(source_ip) AND isnotnull(destination_ip)
| eval drop_first=if(adm_hp_verdict=="DROPPED",1,0)
| sort ${FLOW_LIMIT + 1} - drop_first - observed_at
| fields observed_at source_ip destination_ip flow_cluster collector_cluster node_path source_cluster destination_cluster adm_src_pod adm_dst_pod adm_hp_dport adm_hp_proto adm_hp_verdict adm_hp_reason`;
  const flows = requireNoSearchErrors(
    await client.search({
      search: flowSearch,
      earliest: String(Math.floor(start)),
      latest: String(Math.ceil(end)),
      maxRows: FLOW_LIMIT + 1,
      allowEmpty: true,
      budget: readBudget,
      signal,
    }),
    "Hubble observation search",
  );
  if (flows.warnings.length)
    throw new Error("Hubble observations are incomplete.");
  const qualifiedPod = `${identity.namespace}/${identity.pod}`;
  const observations = flows.rows.slice(0, FLOW_LIMIT).map((flow) => {
    const source = normalizeIp(String(flow.source_ip));
    const destination = normalizeIp(String(flow.destination_ip));
    const at = Number(flow.observed_at);
    const nodePath = typeof flow.node_path === "string" ? flow.node_path : "";
    const pathCluster = nodePath.includes("/") ? nodePath.split("/")[0] : null;
    const localDefault =
      flow.collector_cluster === identity.cluster &&
      (nodePath === machine || nodePath === `${identity.cluster}/${machine}`);
    const sameCluster = (value: unknown) =>
      value == null ||
      value === "" ||
      value === identity.cluster ||
      (value === "default" && localDefault);
    if (
      !Number.isFinite(at) ||
      at < start ||
      at >= end ||
      flow.flow_cluster !== identity.cluster ||
      (flow.collector_cluster != null &&
        flow.collector_cluster !== "" &&
        flow.collector_cluster !== identity.cluster) ||
      (pathCluster !== null && pathCluster !== identity.cluster) ||
      !(
        (source === identity.ip &&
          flow.adm_src_pod === qualifiedPod &&
          sameCluster(flow.source_cluster)) ||
        (destination === identity.ip &&
          flow.adm_dst_pod === qualifiedPod &&
          sameCluster(flow.destination_cluster))
      )
    )
      throw new Error(
        "Hubble observation did not match the selected workload.",
      );
    const port =
      flow.adm_hp_dport == null || flow.adm_hp_dport === ""
        ? undefined
        : Number(flow.adm_hp_dport);
    if (
      port !== undefined &&
      (!Number.isInteger(port) || port < 0 || port > 65535)
    )
      throw new Error("Hubble observation has an invalid destination port.");
    return {
      at,
      source,
      destination,
      destinationPort: port,
      protocol: validText(flow.adm_hp_proto, 24)
        ? flow.adm_hp_proto
        : "Unknown",
      verdict: validText(flow.adm_hp_verdict, 32)
        ? flow.adm_hp_verdict
        : "Unknown",
      reason: validText(flow.adm_hp_reason, 256)
        ? flow.adm_hp_reason
        : undefined,
    };
  });
  return {
    state: "observed",
    identity,
    start,
    end,
    capped: flows.rows.length > FLOW_LIMIT,
    observations,
  };
}
