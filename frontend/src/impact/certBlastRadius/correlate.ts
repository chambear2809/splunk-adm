import { isObject, normalizeIp } from "../../data/evidence";
import type { GraphEdge, GraphNode } from "../../graph";
import type { ImpactConversation } from "../classify";
import { appsOf } from "../model";
import {
  isIseCertWarningCode,
  normalizeCertRows,
  parseCertCommonName,
} from "./normalize";
import {
  CERT_ISE_IDENTITY_FIELD_NAMES,
  describeUnqualifiedCertSource,
} from "./search";
import type {
  CertBlastRadiusItem,
  CertBlastRadiusResult,
  CertBlastRadiusThresholds,
  CertGraphSlice,
  CertImpactGraphInput,
  CertSeverity,
  CertVipMapping,
  DependentAppImpact,
  NormalizedCertRecord,
  PresentingIdentity,
  UnavailableCertSource,
  UnqualifiedCertSource,
} from "./types";

export const DEFAULT_CERT_THRESHOLDS: CertBlastRadiusThresholds = {
  criticalDays: 14,
  warningDays: 30,
};

const MAX_TRAVERSAL_DEPTH = 6;

const lower = (s?: string) => s?.trim().toLowerCase() ?? "";

function tryNormalizeIp(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  try {
    return normalizeIp(trimmed);
  } catch {
    return undefined;
  }
}

function isNormalizedCertRecord(value: unknown): value is NormalizedCertRecord {
  return (
    isObject(value) &&
    typeof value.id === "string" &&
    typeof value.source === "string" &&
    typeof value.sourcetype === "string" &&
    typeof value.qualified === "boolean" &&
    (value.coverage === "covered" || value.coverage === "not_covered")
  );
}

/**
 * Classifies certificate severity from remaining validity days and coverage.
 * Missing or unqualified telemetry fails closed to `"not_covered"`.
 */
export function classifyCertSeverity(
  cert: Pick<
    NormalizedCertRecord,
    | "source"
    | "qualified"
    | "coverage"
    | "daysRemaining"
    | "expired"
    | "messageCode"
    | "openSslError"
  >,
  thresholds: CertBlastRadiusThresholds = DEFAULT_CERT_THRESHOLDS,
): CertSeverity {
  if (!cert.qualified || cert.coverage !== "covered") {
    return "not_covered";
  }
  if (cert.expired) {
    return "critical";
  }
  if (cert.daysRemaining !== undefined) {
    if (cert.daysRemaining <= thresholds.criticalDays) return "critical";
    if (cert.daysRemaining <= thresholds.warningDays) return "warning";
    return "info";
  }
  if (
    cert.source === "cisco_ise" &&
    (isIseCertWarningCode(cert.messageCode) || Boolean(cert.openSslError))
  ) {
    return "warning";
  }
  return "not_covered";
}

function severityRank(severity: CertSeverity): number {
  switch (severity) {
    case "critical":
      return 3;
    case "warning":
      return 2;
    case "info":
      return 1;
    case "not_covered":
    default:
      return 0;
  }
}

function hostnameMatchesPattern(
  candidate: string | undefined,
  certHostname: string | undefined,
): boolean {
  const host = lower(candidate);
  const pattern = lower(certHostname);
  if (!host || !pattern) return false;
  if (host === pattern) return true;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    if (!suffix) return false;
    return host.endsWith(`.${suffix}`) && host.length > suffix.length + 1;
  }
  return false;
}

function isGraphObject(input: unknown): input is CertGraphSlice {
  return (
    isObject(input) && Array.isArray(input.nodes) && Array.isArray(input.edges)
  );
}

interface UnpackedGraphInput {
  graph?: CertGraphSlice;
  conversations: readonly ImpactConversation[];
  vips: readonly CertVipMapping[];
}

function unpackImpactGraph(input?: CertImpactGraphInput): UnpackedGraphInput {
  if (!input) {
    return { graph: undefined, conversations: [], vips: [] };
  }
  if (Array.isArray(input)) {
    return {
      graph: undefined,
      conversations: input as readonly ImpactConversation[],
      vips: [],
    };
  }
  if (isGraphObject(input)) {
    return { graph: input, conversations: [], vips: [] };
  }
  const bag = input as {
    graph?: CertGraphSlice;
    conversations?: readonly ImpactConversation[];
    vips?: readonly CertVipMapping[];
  };
  return {
    graph: bag.graph,
    conversations: bag.conversations ?? [],
    vips: bag.vips ?? [],
  };
}

function nodeAddresses(node: GraphNode): string[] {
  const out: string[] = [];
  for (const addr of node.addresses ?? []) {
    const ip = tryNormalizeIp(addr);
    if (ip) out.push(ip);
  }
  const attrIp = tryNormalizeIp(node.attributes?.vip ?? node.attributes?.ip);
  if (attrIp && !out.includes(attrIp)) out.push(attrIp);
  return out;
}

function nodeHostnames(node: GraphNode): string[] {
  const candidates = [
    node.label,
    node.attributes?.sni,
    node.attributes?.hostname,
    node.attributes?.fqdn,
    node.attributes?.vip_name,
    node.attributes?.dns_name,
  ];
  return candidates
    .map((c) => c?.trim())
    .filter((c): c is string => Boolean(c));
}

function nodeAppName(node: GraphNode): string | undefined {
  if (node.kind === "service") {
    return node.attributes?.owner ?? node.attributes?.app ?? node.label;
  }
  return (
    node.attributes?.app ??
    node.attributes?.owner ??
    node.attributes?.service ??
    node.attributes?.app_profile
  );
}

function isVipLikeNode(node: GraphNode): boolean {
  const role = lower(node.attributes?.role ?? node.attributes?.kind);
  return (
    node.kind === "service" ||
    node.endpoint_kind === "k8s_service" ||
    node.endpoint_kind === "k8s_node_proxy" ||
    Boolean(node.attributes?.vip) ||
    role.includes("vip") ||
    role.includes("load_balancer") ||
    role.includes("ingress")
  );
}

function buildIncomingEdgeIndex(
  edges: readonly GraphEdge[],
): Map<string, GraphEdge[]> {
  const incoming = new Map<string, GraphEdge[]>();
  for (const edge of edges) {
    if (edge.relationship === "traffic_observation") continue;
    const list = incoming.get(edge.target) ?? [];
    list.push(edge);
    incoming.set(edge.target, list);
  }
  return incoming;
}

function edgeCompatibleWithPort(
  edge: GraphEdge,
  certPort: number | undefined,
): boolean {
  if (certPort === undefined || edge.server_port === undefined) return true;
  return edge.server_port === certPort;
}

function observerMatchesNas(
  observers: readonly string[] | undefined,
  nasIp: string | undefined,
  host: string | undefined,
): boolean {
  if (!observers?.length) return false;
  const targets = [lower(nasIp), lower(host)].filter(Boolean);
  if (!targets.length) return false;
  return observers.some((obs) => {
    const text = lower(obs);
    return targets.some(
      (t) =>
        text === t ||
        text.startsWith(`${t}:`) ||
        text.includes(`:${t}:`) ||
        text.endsWith(`:${t}`),
    );
  });
}

function resolveMatchedNodes(
  cert: NormalizedCertRecord,
  graph: CertGraphSlice,
): Array<{ node: GraphNode; matchKind: "vip" | "sni" | "dest" | "nas" }> {
  const certCn = cert.certCommonName ?? parseCertCommonName(cert.certSubject);
  const matches: Array<{
    node: GraphNode;
    matchKind: "vip" | "sni" | "dest" | "nas";
  }> = [];

  for (const node of graph.nodes) {
    const addrs = nodeAddresses(node);
    const hosts = nodeHostnames(node);
    const vipAttr = tryNormalizeIp(node.attributes?.vip);
    const vipPort = node.attributes?.vip_port
      ? Number(node.attributes.vip_port)
      : undefined;

    if (cert.source === "cisco_ise") {
      if (
        (cert.nasIp && addrs.includes(cert.nasIp)) ||
        (cert.host &&
          (lower(node.label) === lower(cert.host) ||
            lower(node.id) === lower(cert.host)))
      ) {
        matches.push({ node, matchKind: "nas" });
      }
      continue;
    }

    const ipHit = cert.destIp !== undefined && addrs.includes(cert.destIp);
    const portMatches =
      vipPort === undefined ||
      cert.destPort === undefined ||
      vipPort === cert.destPort;
    const sniHit = hosts.some(
      (h) =>
        hostnameMatchesPattern(h, cert.sni) ||
        hostnameMatchesPattern(h, certCn),
    );

    if (
      ipHit &&
      portMatches &&
      (vipAttr === cert.destIp || isVipLikeNode(node))
    ) {
      matches.push({ node, matchKind: "vip" });
    } else if (sniHit) {
      matches.push({ node, matchKind: "sni" });
    } else if (ipHit) {
      matches.push({ node, matchKind: "dest" });
    }
  }

  return matches;
}

function collectGraphDependentApps(
  cert: NormalizedCertRecord,
  graph: CertGraphSlice,
): {
  apps: DependentAppImpact[];
  vips: string[];
  matchedVipLabel?: string;
} {
  const matched = resolveMatchedNodes(cert, graph);
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const incoming = buildIncomingEdgeIndex(graph.edges);

  const byApp = new Map<string, DependentAppImpact>();
  const vipLabels = new Set<string>();
  let matchedVipLabel: string | undefined;

  const recordApp = (
    app: string | undefined,
    nodeId: string,
    basis: DependentAppImpact["basis"],
    vipLabel: string | undefined,
    detail: string,
  ) => {
    const clean = app?.trim();
    if (!clean) return;
    const key = clean.toLowerCase();
    const existing = byApp.get(key);
    if (existing) {
      if (!existing.nodeIds.includes(nodeId)) existing.nodeIds.push(nodeId);
      if (vipLabel && !existing.vips.includes(vipLabel)) {
        existing.vips.push(vipLabel);
      }
      return;
    }
    byApp.set(key, {
      app: clean,
      nodeIds: [nodeId],
      vips: vipLabel ? [vipLabel] : [],
      basis,
      detail,
    });
  };

  for (const { node, matchKind } of matched) {
    const vipLabel =
      matchKind === "vip" || isVipLikeNode(node)
        ? (node.attributes?.vip_name ??
          (node.attributes?.vip
            ? `${node.label} (${node.attributes.vip})`
            : node.label))
        : undefined;
    if (vipLabel) {
      vipLabels.add(vipLabel);
      matchedVipLabel ??= vipLabel;
    }

    const directBasis: DependentAppImpact["basis"] =
      matchKind === "vip"
        ? "vip_target"
        : matchKind === "sni"
          ? "sni_match"
          : matchKind === "nas"
            ? "nas_infrastructure"
            : "dest_endpoint";

    recordApp(
      nodeAppName(node),
      node.id,
      directBasis,
      vipLabel,
      `Directly mapped to ${node.label}`,
    );

    // Traverse incoming edges (callers / proxies / workloads) up to MAX_TRAVERSAL_DEPTH
    const visited = new Set<string>([node.id]);
    const queue: Array<{ id: string; depth: number }> = [
      { id: node.id, depth: 0 },
    ];
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.depth >= MAX_TRAVERSAL_DEPTH) continue;
      for (const edge of incoming.get(current.id) ?? []) {
        if (
          current.depth === 0 &&
          !edgeCompatibleWithPort(edge, cert.destPort)
        ) {
          continue;
        }
        const sourceNode = nodeById.get(edge.source);
        if (!sourceNode) continue;
        const app = nodeAppName(sourceNode);
        recordApp(
          app,
          sourceNode.id,
          directBasis,
          vipLabel,
          `${sourceNode.label} -> ${node.label} via ${edge.relationship}`,
        );
        if (!visited.has(sourceNode.id)) {
          visited.add(sourceNode.id);
          queue.push({ id: sourceNode.id, depth: current.depth + 1 });
        }
      }
    }
  }

  // For Cisco ISE NAS certs/failures, also inspect edges observed by that NAS.
  if (cert.source === "cisco_ise") {
    for (const edge of graph.edges) {
      if (!observerMatchesNas(edge.observers, cert.nasIp, cert.host)) continue;
      const src = nodeById.get(edge.source);
      const dst = nodeById.get(edge.target);
      for (const n of [src, dst]) {
        if (!n) continue;
        recordApp(
          nodeAppName(n),
          n.id,
          "nas_infrastructure",
          undefined,
          `Observed on NAS ${cert.nasIp ?? cert.host}`,
        );
      }
    }
  }

  return {
    apps: [...byApp.values()],
    vips: [...vipLabels],
    matchedVipLabel,
  };
}

function collectConversationDependentApps(
  cert: NormalizedCertRecord,
  conversations: readonly ImpactConversation[],
  existingApps: DependentAppImpact[],
): DependentAppImpact[] {
  const byApp = new Map<string, DependentAppImpact>(
    existingApps.map((a) => [a.app.toLowerCase(), a]),
  );
  const certCn = cert.certCommonName ?? parseCertCommonName(cert.certSubject);

  const addApp = (
    name: string | undefined,
    nodeId: string,
    basis: DependentAppImpact["basis"],
    vipLabel: string | undefined,
    detail: string,
  ) => {
    const clean = name?.trim();
    if (!clean) return;
    const key = clean.toLowerCase();
    const existing = byApp.get(key);
    if (existing) {
      if (!existing.nodeIds.includes(nodeId)) existing.nodeIds.push(nodeId);
      if (vipLabel && !existing.vips.includes(vipLabel)) {
        existing.vips.push(vipLabel);
      }
      return;
    }
    byApp.set(key, {
      app: clean,
      nodeIds: [nodeId],
      vips: vipLabel ? [vipLabel] : [],
      basis,
      detail,
    });
  };

  for (const conv of conversations) {
    if (cert.source === "cisco_ise") {
      if (!observerMatchesNas(conv.observers, cert.nasIp, cert.host)) continue;
      for (const attributed of appsOf(conv)) {
        addApp(
          attributed.name,
          conv.id,
          "nas_infrastructure",
          undefined,
          `Traffic observed via NAS ${cert.nasIp ?? cert.host}`,
        );
      }
      addApp(
        conv.src.app,
        conv.src.key,
        "nas_infrastructure",
        undefined,
        `Client traffic via NAS ${cert.nasIp ?? cert.host}`,
      );
      continue;
    }

    const dstIpMatch =
      cert.destIp !== undefined && tryNormalizeIp(conv.dst.ip) === cert.destIp;
    const portMatch =
      cert.destPort === undefined ||
      conv.port === undefined ||
      conv.port === cert.destPort;
    const dstNameMatch =
      hostnameMatchesPattern(conv.dst.name, cert.sni) ||
      hostnameMatchesPattern(conv.dst.name, certCn);

    if (!((dstIpMatch && portMatch) || dstNameMatch)) continue;
    const vipLabel = conv.dst.name ?? conv.dst.ip;

    for (const attributed of appsOf(conv)) {
      addApp(
        attributed.name,
        conv.dst.key,
        dstIpMatch ? "vip_target" : "sni_match",
        vipLabel,
        `Conversation ${conv.src.name ?? conv.src.key} -> ${vipLabel}`,
      );
    }
    addApp(
      conv.src.app,
      conv.src.key,
      "conversation",
      vipLabel,
      `Caller ${conv.src.app ?? conv.src.key} -> ${vipLabel}`,
    );
    addApp(
      conv.dst.app,
      conv.dst.key,
      dstIpMatch ? "vip_target" : "sni_match",
      vipLabel,
      `Target ${conv.dst.app ?? conv.dst.key}`,
    );
  }

  return [...byApp.values()];
}

function collectExplicitVipApps(
  cert: NormalizedCertRecord,
  vips: readonly CertVipMapping[],
  existingApps: DependentAppImpact[],
  existingVipLabels: string[],
): { apps: DependentAppImpact[]; vips: string[]; vipLabel?: string } {
  if (cert.source === "cisco_ise") {
    return { apps: existingApps, vips: existingVipLabels };
  }
  const byApp = new Map<string, DependentAppImpact>(
    existingApps.map((a) => [a.app.toLowerCase(), a]),
  );
  const vipSet = new Set<string>(existingVipLabels);
  const certCn = cert.certCommonName ?? parseCertCommonName(cert.certSubject);
  let matchedVipLabel: string | undefined;

  for (const vip of vips) {
    const vipIp = tryNormalizeIp(vip.vipIp);
    const ipHit = cert.destIp !== undefined && vipIp === cert.destIp;
    const portHit =
      vip.vipPort === undefined ||
      cert.destPort === undefined ||
      vip.vipPort === cert.destPort;
    const sniHit =
      vip.sni !== undefined &&
      (hostnameMatchesPattern(vip.sni, cert.sni) ||
        hostnameMatchesPattern(vip.sni, certCn));
    if (!((ipHit && portHit) || sniHit)) continue;

    const label =
      vip.vipLabel ??
      `${vip.vipIp}${vip.vipPort ? `:${vip.vipPort}` : ""}${vip.sni ? ` (${vip.sni})` : ""}`;
    vipSet.add(label);
    matchedVipLabel ??= label;

    for (const app of vip.apps) {
      const clean = app.trim();
      if (!clean) continue;
      const key = clean.toLowerCase();
      const existing = byApp.get(key);
      if (existing) {
        if (vip.nodeId && !existing.nodeIds.includes(vip.nodeId)) {
          existing.nodeIds.push(vip.nodeId);
        }
        if (!existing.vips.includes(label)) existing.vips.push(label);
      } else {
        byApp.set(key, {
          app: clean,
          nodeIds: vip.nodeId ? [vip.nodeId] : [],
          vips: [label],
          basis: "vip_target",
          detail: `VIP mapping ${label}`,
        });
      }
    }
  }

  return {
    apps: [...byApp.values()],
    vips: [...vipSet],
    vipLabel: matchedVipLabel,
  };
}

function buildPresentingIdentity(
  cert: NormalizedCertRecord,
  matchedVipLabel?: string,
): PresentingIdentity {
  const subject = cert.certSubject ?? cert.certCommonName;
  if (cert.source === "cisco_ise") {
    const nas = cert.nasIp ?? cert.host;
    if (nas) {
      return {
        kind: "nas",
        label: `NAS ${nas}${cert.nasPortId ? ` (${cert.nasPortId})` : ""}`,
        ip: cert.nasIp,
        nasIp: cert.nasIp,
        nasPortId: cert.nasPortId,
        subject,
      };
    }
    return {
      kind: "subject",
      label: subject ?? "802.1X certificate",
      subject,
    };
  }

  if (matchedVipLabel) {
    return {
      kind: "vip",
      label: matchedVipLabel,
      ip: cert.destIp,
      port: cert.destPort,
      sni: cert.sni,
      subject,
    };
  }
  if (cert.sni) {
    return {
      kind: "sni",
      label: cert.destIp
        ? `${cert.sni} (${cert.destIp}${cert.destPort ? `:${cert.destPort}` : ""})`
        : cert.sni,
      ip: cert.destIp,
      port: cert.destPort,
      sni: cert.sni,
      subject,
    };
  }
  if (cert.destIp) {
    return {
      kind: "dest",
      label: `${cert.destIp}${cert.destPort ? `:${cert.destPort}` : ""}`,
      ip: cert.destIp,
      port: cert.destPort,
      subject,
    };
  }
  return {
    kind: "subject",
    label: subject ?? "observed certificate",
    subject,
  };
}

function buildHonestStatement(
  cert: NormalizedCertRecord,
  identity: PresentingIdentity,
  dependentApps: readonly DependentAppImpact[],
  severity: CertSeverity,
): string {
  const appsTail =
    dependentApps.length > 0
      ? `dependent apps on the map: ${dependentApps.map((a) => a.app).join(", ")}.`
      : "no dependent apps matched on the current map (absence on the map does not prove zero dependents).";

  if (severity === "not_covered") {
    return `Certificate telemetry for ${identity.label} is not covered (missing validity date or unqualified source); cannot determine expiration status.`;
  }

  if (cert.expired) {
    if (cert.daysRemaining !== undefined) {
      if (cert.daysRemaining === 0) {
        return `Certificate observed on ${identity.label} is expired (0 days remaining); ${appsTail}`;
      }
      const ago = Math.abs(cert.daysRemaining);
      const unit = ago === 1 ? "day" : "days";
      return `Certificate observed on ${identity.label} expired ${ago} ${unit} ago; ${appsTail}`;
    }
    return `Expired certificate event observed on ${identity.label}${cert.messageCode ? ` (ISE MESSAGE_CODE ${cert.messageCode})` : ""}; ${appsTail}`;
  }

  if (cert.daysRemaining !== undefined) {
    const unit = cert.daysRemaining === 1 ? "day" : "days";
    return `Certificate observed on ${identity.label} expires in ${cert.daysRemaining} ${unit}; ${appsTail}`;
  }

  return `Certificate warning or handshake error observed on ${identity.label}${cert.messageCode ? ` (ISE MESSAGE_CODE ${cert.messageCode})` : ""}; ${appsTail}`;
}

export interface CorrelateCertBlastRadiusOptions {
  thresholds?: Partial<CertBlastRadiusThresholds>;
  referenceEpoch?: number;
  unqualifiedSources?: readonly UnqualifiedCertSource[];
  unavailableSources?: readonly UnavailableCertSource[];
  capped?: boolean;
}

/**
 * Correlates certificate expiration and handshake-expiry telemetry onto the
 * Application Atlas dependency graph / conversations / VIP mappings.
 *
 * Guarantees:
 * - Missing or unqualified telemetry returns `coverage: "not_covered"`, never a
 *   healthy "no expiry" claim.
 * - ISE user/endpoint identity fields are scrubbed before correlation and never
 *   appear in the returned items.
 * - Statements express clock facts + map membership ("certificate observed on ...
 *   expires in N days; dependent apps on the map: ..."), never claiming a proven outage.
 */
export function correlateCertBlastRadius(
  certs: readonly unknown[],
  impactGraph?: CertImpactGraphInput,
  options: CorrelateCertBlastRadiusOptions = {},
): CertBlastRadiusResult {
  const thresholds: CertBlastRadiusThresholds = {
    criticalDays:
      options.thresholds?.criticalDays ?? DEFAULT_CERT_THRESHOLDS.criticalDays,
    warningDays:
      options.thresholds?.warningDays ?? DEFAULT_CERT_THRESHOLDS.warningDays,
  };

  const normalizedCerts: NormalizedCertRecord[] = [];
  const rawToNormalize: unknown[] = [];

  for (const entry of certs) {
    if (isNormalizedCertRecord(entry)) {
      const scrubbed = { ...entry } as Record<string, unknown>;
      for (const forbidden of CERT_ISE_IDENTITY_FIELD_NAMES) {
        delete scrubbed[forbidden];
      }
      normalizedCerts.push(scrubbed as unknown as NormalizedCertRecord);
    } else {
      rawToNormalize.push(entry);
    }
  }
  if (rawToNormalize.length > 0) {
    normalizedCerts.push(
      ...normalizeCertRows(rawToNormalize, {
        referenceEpoch: options.referenceEpoch,
      }),
    );
  }

  const unqualifiedMap = new Map<string, UnqualifiedCertSource>();
  for (const u of options.unqualifiedSources ?? []) {
    unqualifiedMap.set(u.source, u);
  }
  for (const cert of normalizedCerts) {
    if (!cert.qualified) {
      const known = describeUnqualifiedCertSource(cert.source);
      unqualifiedMap.set(
        cert.source,
        known ?? {
          source: cert.source,
          status: "not_covered",
          reason:
            cert.failureReason ??
            `Certificate source "${cert.source}" is unqualified (not_covered).`,
        },
      );
    }
  }

  const { graph, conversations, vips } = unpackImpactGraph(impactGraph);
  const items: CertBlastRadiusItem[] = [];

  for (const cert of normalizedCerts) {
    const severity = classifyCertSeverity(cert, thresholds);
    const graphMatch = graph
      ? collectGraphDependentApps(cert, graph)
      : { apps: [], vips: [], matchedVipLabel: undefined };
    const withConvApps = collectConversationDependentApps(
      cert,
      conversations,
      graphMatch.apps,
    );
    const withVipApps = collectExplicitVipApps(
      cert,
      vips,
      withConvApps,
      graphMatch.vips,
    );

    const presentingIdentity = buildPresentingIdentity(
      cert,
      withVipApps.vipLabel ?? graphMatch.matchedVipLabel,
    );
    const dependentApps = withVipApps.apps.sort((a, b) =>
      a.app.localeCompare(b.app),
    );
    const dependentVips = withVipApps.vips.sort((a, b) => a.localeCompare(b));
    const statement = buildHonestStatement(
      cert,
      presentingIdentity,
      dependentApps,
      severity,
    );

    items.push({
      cert,
      daysRemaining: cert.daysRemaining,
      presentingIdentity,
      dependentApps,
      dependentVips,
      severity,
      statement,
    });
  }

  items.sort((a, b) => {
    const sevDiff = severityRank(b.severity) - severityRank(a.severity);
    if (sevDiff !== 0) return sevDiff;
    const daysA = a.daysRemaining ?? Number.POSITIVE_INFINITY;
    const daysB = b.daysRemaining ?? Number.POSITIVE_INFINITY;
    if (daysA !== daysB) return daysA - daysB;
    return a.presentingIdentity.label.localeCompare(b.presentingIdentity.label);
  });

  const coveredCount = items.filter((i) => i.severity !== "not_covered").length;
  const notCoveredCount = items.filter(
    (i) => i.severity === "not_covered",
  ).length;
  const unqualifiedSources = [...unqualifiedMap.values()];
  const unavailableSources = [...(options.unavailableSources ?? [])];

  const affectedAppSet = new Set<string>();
  const affectedVipSet = new Set<string>();
  let critical = 0;
  let warning = 0;
  let info = 0;

  for (const item of items) {
    if (item.severity === "critical") critical += 1;
    else if (item.severity === "warning") warning += 1;
    else if (item.severity === "info") info += 1;
    if (item.severity === "critical" || item.severity === "warning") {
      for (const app of item.dependentApps) {
        affectedAppSet.add(app.app.toLowerCase());
      }
      for (const vip of item.dependentVips) {
        affectedVipSet.add(vip.toLowerCase());
      }
    }
  }

  const coverage =
    coveredCount === 0
      ? unavailableSources.length > 0
        ? "unknown"
        : "not_covered"
      : unqualifiedSources.length > 0 ||
          unavailableSources.length > 0 ||
          notCoveredCount > 0 ||
          options.capped === true
        ? "partial"
        : "covered";

  const caveats: string[] = [
    "Expiration days are clock calculations from observed certificate validity timestamps; blast radius reflects dependency-map membership of the presenting VIP, SNI, destination, or NAS, not a proven outage.",
  ];
  if (unqualifiedSources.length > 0) {
    caveats.push(
      `Unqualified certificate sources (not_covered): ${unqualifiedSources.map((u) => u.source).join(", ")}.`,
    );
  }
  if (unavailableSources.length > 0) {
    caveats.push(
      `Unavailable certificate sources (query failed/timed out — status unknown): ${unavailableSources.map((u) => u.source).join(", ")}.`,
    );
  }
  if (items.some((i) => i.cert.source === "cisco_ise")) {
    caveats.push(
      "Cisco ISE 802.1X overview excludes user/endpoint identity fields (row expansion only).",
    );
  }

  const summary =
    coverage === "unknown"
      ? "Certificate expiration telemetry is unknown: qualified certificate source query failed or timed out (cannot determine expiration status)."
      : coverage === "not_covered"
        ? "Certificate expiration telemetry is not covered: no qualified certificate validity events were observed in the selected scope (does not indicate zero expiring certificates)."
        : `Observed ${coveredCount} certificate(s): ${critical} critical (<=${thresholds.criticalDays}d or expired), ${warning} warning (<=${thresholds.warningDays}d), ${info} info; ${affectedAppSet.size} dependent app(s) on the map for critical/warning certificates.`;

  return {
    coverage,
    items,
    unqualifiedSources,
    unavailableSources,
    counts: {
      critical,
      warning,
      info,
      notCovered: notCoveredCount + unqualifiedSources.length,
      affectedApps: affectedAppSet.size,
      affectedVips: affectedVipSet.size,
    },
    summary,
    caveats,
  };
}
