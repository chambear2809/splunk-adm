import { AGENT_SPAN_PREDICATE, AI_ENDPOINT_SNIS } from "../../agents/signals";
import { validateIndexName } from "../../data/deploymentHealth";
import { optionalJobs } from "../../data/optionalJobs";
import {
  requireNoSearchErrors,
  type SearchClient,
} from "../../data/searchClient";
import {
  MAX_WINDOW_SECONDS,
  PROTOCOL_LENS_IDS,
  type BaseProtocolProfile,
} from "./contract";
import {
  discoveryMetrics,
  matchesDiscoverySource,
  type DiscoveryCard,
} from "./discoveryCatalog";
import { queuedSearchSignal } from "./searchDeadline";
import type { MulticastProfile } from "../../multicast/contract";

export interface Signal {
  index: string;
  source: string;
  count: number;
}
export interface Discovery {
  matches: Map<DiscoveryCard, Signal[]>;
  incomplete: boolean;
}
export interface DiscoveryRequest {
  earliest: number;
  latest: number;
  scope?: string;
  profiles: readonly (BaseProtocolProfile | MulticastProfile)[];
}
// Installation-wide source hints only. Never infer routing scope from an index.
const events =
  "netflow catalyst meraki dcn snmp ftd isovalent k8s traces hubble dns_stream dns_hubble stream_tcp f5 haproxy aws pan ise aruba asa sase wireless infoblox arista sflow win_ddi checkpoint juniper nsx nginx netscaler mcd cloudflare snow configuration_changes fortigate fmc_policy".split(
    " ",
  );
const limit = 500;
const cards: DiscoveryCard[] = [...PROTOCOL_LENS_IDS, "multicast"];
export async function discoverProtocols(
  client: SearchClient,
  request: DiscoveryRequest,
  signal: AbortSignal,
): Promise<Discovery> {
  const { earliest, latest, scope, profiles } = request;
  if (
    !Number.isSafeInteger(earliest) ||
    !Number.isSafeInteger(latest) ||
    earliest < 0 ||
    latest <= earliest ||
    latest - earliest > MAX_WINDOW_SECONDS
  )
    throw new Error("Invalid discovery window.");
  const matches = new Map<DiscoveryCard, Signal[]>();
  let incomplete = false;
  const indexes = new Set(
    profiles
      .filter(
        (p) =>
          scope &&
          p.scope === scope &&
          p.validFrom <= earliest &&
          p.validUntil >= latest &&
          !validateIndexName(p.index),
      )
      .map((p) => p.index),
  );
  function selector(macros: string[]) {
    return [
      ...macros.map((m) => "`adm_index_" + m + "`"),
      ...Array.from(indexes, (i) => "index=" + i),
    ].join(" OR ");
  }
  async function probe(spl: string, metric = false) {
    signal.throwIfAborted();
    const queued = queuedSearchSignal(signal);
    const rows: Signal[] = [];
    try {
      const search =
        spl +
        " | sort " +
        (limit + 1) +
        " -count index " +
        (metric ? "metric_name" : "sourcetype");
      const result = await optionalJobs.run(
        "protocol_discovery",
        JSON.stringify(["protocol_discovery", scope, earliest, latest, search]),
        client,
        {
          search,
          earliest: String(earliest),
          latest: String(latest),
          signal: queued.signal,
          onLifecycle: queued.onLifecycle,
          allowEmpty: true,
          overflow: "truncate",
          maxRows: limit + 1,
        },
      );
      requireNoSearchErrors(result, "protocol_discovery");
      if (
        result.truncated ||
        result.warnings.length ||
        result.rows.length > limit
      )
        incomplete = true;
      for (const row of result.rows.slice(0, limit)) {
        const index = row.index;
        const name = metric ? row.metric_name : row.sourcetype;
        const count = Number(row.count);
        if (
          typeof index !== "string" ||
          validateIndexName(index) ||
          index.startsWith("unconfigured_") ||
          typeof name !== "string" ||
          !/^[-a-zA-Z0-9:_.]{1,200}$/.test(name) ||
          !Number.isSafeInteger(count) ||
          count <= 0
        )
          continue;
        rows.push({ index, source: metric ? "metric:" + name : name, count });
      }
    } catch {
      signal.throwIfAborted();
      incomplete = true;
    } finally {
      queued.dispose();
    }
    return rows;
  }
  function add(card: DiscoveryCard, row: Signal) {
    const list = matches.get(card) ?? [];
    list.push(row);
    matches.set(card, list);
  }
  const inventory = await probe(
    "| tstats count WHERE (" + selector(events) + ") BY index sourcetype",
  );
  const conditions: string[] = [];
  const snis = AI_ENDPOINT_SNIS.map((name) => 'sni="' + name + '"').join(
    " OR ",
  );
  const checks = new Map([
    ["otel:traces", AGENT_SPAN_PREDICATE],
    ["stream:http", "(" + snis + ")"],
    ["stream:netflow", 'dest_ip="224.0.0.0/4"'],
  ]);
  for (const [source, predicate] of checks) {
    const candidates = inventory.filter((r) => r.source === source);
    if (!candidates.length) continue;
    if (candidates.length > 32) incomplete = true;
    const terms = candidates
      .slice(0, 32)
      .map((r) => "index=" + r.index)
      .join(" OR ");
    conditions.push(
      "(" + "(" + terms + ') sourcetype="' + source + '" ' + predicate + ")",
    );
  }
  if (conditions.length) {
    const activity = await probe(
      "search (" +
        conditions.join(" OR ") +
        ") | stats count BY index sourcetype",
    );
    for (const row of activity) {
      if (
        !checks.has(row.source) ||
        !inventory.some((r) => r.index === row.index && r.source === row.source)
      )
        continue;
      add(
        row.source === "stream:netflow" ? "multicast" : "agent_protocols",
        row,
      );
    }
  }
  const metricNames = discoveryMetrics
    .map((m) => 'metric_name="' + m + '"')
    .join(" OR ");
  const metrics = await probe(
    "| mstats count(_value) AS count WHERE (" +
      selector(["netmetrics", "otel_metrics"]) +
      ") AND (" +
      metricNames +
      ") BY index metric_name",
    true,
  );
  for (const row of [...inventory, ...metrics])
    for (const card of cards) {
      if (
        card !== "agent_protocols" &&
        matchesDiscoverySource(card, row.source)
      )
        add(card, row);
    }
  return { matches, incomplete };
}
