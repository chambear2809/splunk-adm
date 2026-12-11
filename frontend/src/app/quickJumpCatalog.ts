import { createElement, type ReactNode } from "react";
import { isValidFindQuery } from "../data/catalog";
import { isSafeIdentifier, pageURL, type Page } from "./urlState";

export interface QuickJumpItem {
  id: string;
  label: string;
  group: "Recent" | "Pages" | "Protocols" | "Actions";
  subtitle?: string;
  href: string;
  keywords?: string;
}

export const QUICK_JUMP_RECENT_KEY = "splunk_adm:quickjump:v1";

export const QUICK_JUMP_PROTOCOLS: readonly { id: string; title: string }[] = [
  { id: "tcp_tls", title: "TCP Health & TLS" },
  { id: "dns_ops", title: "DNS Operations" },
  { id: "routing", title: "Routing Control Plane" },
  { id: "l2_control", title: "L2 Control Plane" },
  { id: "interface_health", title: "Interface & Link Health" },
  { id: "qos_icmp", title: "QoS/DSCP & ICMP" },
  { id: "enterprise_l7", title: "Enterprise L7" },
  { id: "drops", title: "Blocked Traffic & Drops" },
  { id: "endpoint_mobility", title: "Endpoint Mobility & ARP" },
  { id: "app_transactions", title: "HTTP & DB Transactions" },
  { id: "state_events", title: "State-Change Timeline" },
  { id: "mgmt_plane", title: "Management-Plane Hygiene" },
  { id: "lb_health", title: "Load Balancer Pool Health" },
  { id: "wan_tunnels", title: "WAN Tunnels & SD-WAN SLA" },
  { id: "fabric_congestion", title: "Fabric Congestion & PFC/ECN" },
  { id: "optics_hardware", title: "Optics & Chassis Hardware" },
  { id: "network_access", title: "802.1X / NAC Access" },
  { id: "remote_sase", title: "Remote Access & SASE" },
  { id: "wireless_rf", title: "Wireless RF Health" },
  { id: "evpn_overlay", title: "EVPN Overlay" },
  { id: "ai_fabric", title: "AI Fabric & RDMA" },
  { id: "agent_protocols", title: "AI Agent & MCP Protocols" },
];

const PROTOCOL_KEYWORDS: Record<string, string> = {
  tcp_tls: "tcp tls ssl certificate handshake",
  dns_ops: "dns resolver query",
  routing: "bgp ospf eigrp isis",
  l2_control: "stp lldp lacp vlan",
  interface_health: "link errors crc discards",
  qos_icmp: "dscp qos ping traceroute",
  enterprise_l7: "http https smb nfs",
  drops: "acl deny firewall blocked",
  endpoint_mobility: "arp nd mac move",
  app_transactions: "http sql database",
  state_events: "flap change timeline",
  mgmt_plane: "ssh snmp netconf restconf",
  lb_health: "vip pool member",
  wan_tunnels: "ipsec sdwan sla vpn",
  fabric_congestion: "pfc ecn pause buffer",
  optics_hardware: "sfp transceiver temperature",
  network_access: "802.1x nac radius ise",
  remote_sase: "vpn sase zscaler umbrella",
  wireless_rf: "wifi rf ap client",
  evpn_overlay: "evpn vxlan bgp overlay",
  ai_fabric: "rdma roce gpu infiniband",
  agent_protocols: "mcp agent ai",
};

const PAGES: readonly {
  id: string;
  label: string;
  page: Page;
  keywords: string;
}[] = [
  {
    id: "page-applications",
    label: "Explore",
    page: "applications",
    keywords: "applications catalog services find",
  },
  {
    id: "page-cases",
    label: "Cases",
    page: "cases",
    keywords: "investigations journey",
  },
  {
    id: "page-map",
    label: "Map",
    page: "map",
    keywords: "topology graph",
  },
  {
    id: "page-protocols",
    label: "Protocols",
    page: "protocols",
    keywords: "lenses",
  },
  {
    id: "page-agents",
    label: "Agents",
    page: "agents",
    keywords: "otel mcp",
  },
  {
    id: "page-setup",
    label: "Admin",
    page: "setup",
    keywords: "setup settings",
  },
  {
    id: "page-help",
    label: "Help",
    page: "help",
    keywords: "docs",
  },
];

const GROUP_ORDER: readonly QuickJumpItem["group"][] = [
  "Recent",
  "Pages",
  "Protocols",
  "Actions",
];

function searchParams(search: string): URLSearchParams {
  const raw = search.startsWith("?") ? search.slice(1) : search;
  return new URLSearchParams(raw);
}

function withMode(
  search: string,
  extra: Record<string, string> = {},
): URLSearchParams {
  const params = new URLSearchParams();
  const mode = searchParams(search).get("mode");
  if (mode) params.set("mode", mode);
  for (const [key, value] of Object.entries(extra)) params.set(key, value);
  return params;
}

const ATLAS_PAGE_NAMES = new Set([
  "applications",
  "cases",
  "map",
  "endpoints",
  "multicast",
  "protocols",
  "agents",
  "data_health",
  "setup",
  "help",
  "device",
  "impact",
  "migration",
  "explore",
  "admin",
  "dependency_map",
]);

const RECENT_ID_PREFIX = "recent-";

export function canonicalRecentId(id: string): string {
  let next = id;
  while (next.startsWith(RECENT_ID_PREFIX)) {
    next = next.slice(RECENT_ID_PREFIX.length);
  }
  return next;
}

export function isSafeJumpHref(href: string): boolean {
  if (
    typeof href !== "string" ||
    !href.startsWith("/") ||
    href.startsWith("//")
  )
    return false;
  if (/[\s\\]/.test(href)) return false;
  try {
    const url = new URL(href, "https://atlas.invalid");
    if (url.origin !== "https://atlas.invalid") return false;
    if (url.protocol !== "https:") return false;
    if (url.username || url.password) return false;
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    const splunk =
      /^\/(?:[a-z]{2}(?:-[A-Za-z0-9]+)?\/)?app\/splunk_adm\/([^/]+)$/.exec(
        pathname,
      );
    if (splunk) return ATLAS_PAGE_NAMES.has(splunk[1]);
    const standalone = /^\/([^/]+)$/.exec(pathname);
    return Boolean(standalone && ATLAS_PAGE_NAMES.has(standalone[1]));
  } catch {
    return false;
  }
}

type StoredRecent = { id: string; label: string; href: string };

function parseStoredRecent(raw: string): StoredRecent[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: StoredRecent[] = [];
    const seenHrefs = new Set<string>();
    const seenIds = new Set<string>();
    for (const entry of parsed) {
      if (!entry || typeof entry !== "object") continue;
      const record = entry as Record<string, unknown>;
      const href = typeof record.href === "string" ? record.href : "";
      const label = typeof record.label === "string" ? record.label : "";
      const id = canonicalRecentId(
        typeof record.id === "string" ? record.id : "",
      );
      if (
        !id ||
        !label ||
        !isSafeJumpHref(href) ||
        seenHrefs.has(href) ||
        seenIds.has(id)
      )
        continue;
      seenHrefs.add(href);
      seenIds.add(id);
      out.push({ id, label, href });
      if (out.length >= 5) break;
    }
    return out;
  } catch {
    return [];
  }
}

export function parseRecentItems(raw: string): QuickJumpItem[] {
  return parseStoredRecent(raw).map((entry) => ({
    ...entry,
    id: `${RECENT_ID_PREFIX}${entry.id}`,
    group: "Recent" as const,
  }));
}

export function mergeRecentStored(
  stored: readonly StoredRecent[],
  item: Pick<QuickJumpItem, "id" | "label" | "href">,
): StoredRecent[] {
  const id = canonicalRecentId(item.id);
  return [
    { id, label: item.label, href: item.href },
    ...stored.filter(
      (entry) => entry.href !== item.href && canonicalRecentId(entry.id) !== id,
    ),
  ].slice(0, 5);
}

function readRecent(): QuickJumpItem[] {
  if (typeof localStorage === "undefined") return [];
  try {
    return parseRecentItems(
      localStorage.getItem(QUICK_JUMP_RECENT_KEY) ?? "[]",
    );
  } catch {
    return [];
  }
}

export function rememberQuickJumpItem(
  item: Pick<QuickJumpItem, "id" | "label" | "href">,
): void {
  if (typeof localStorage === "undefined") return;
  if (!isSafeJumpHref(item.href)) return;
  const next = mergeRecentStored(
    parseStoredRecent(localStorage.getItem(QUICK_JUMP_RECENT_KEY) ?? "[]"),
    item,
  );
  try {
    localStorage.setItem(QUICK_JUMP_RECENT_KEY, JSON.stringify(next));
  } catch {
    /* quota / private mode */
  }
}

export function buildQuickJumpItems(
  search: string,
  options: { casesAvailable?: boolean } = {},
): QuickJumpItem[] {
  const pages: QuickJumpItem[] = PAGES.filter(
    (page) => page.page !== "cases" || options.casesAvailable,
  ).map((page) => ({
    id: page.id,
    label: page.label,
    group: "Pages",
    href: pageURL(page.page, withMode(search)),
    keywords: page.keywords,
  }));
  if (!options.casesAvailable) {
    pages.push({
      id: "page-cases",
      label: "Cases",
      group: "Actions",
      subtitle: "Enable investigations to use shared cases",
      href: pageURL("cases", withMode(search)),
      keywords: "investigations journey cases",
    });
  }
  const protocols: QuickJumpItem[] = [
    ...QUICK_JUMP_PROTOCOLS.map((lens) => ({
      id: `protocol-${lens.id}`,
      label: lens.title,
      group: "Protocols" as const,
      subtitle: "Protocol lens",
      href: pageURL("protocols", withMode(search, { p_lens: lens.id })),
      keywords: PROTOCOL_KEYWORDS[lens.id],
    })),
    {
      id: "protocol-multicast",
      label: "Multicast",
      group: "Protocols",
      subtitle: "Multicast workspace",
      href: pageURL("multicast", withMode(search)),
      keywords: "pim igmp msdp",
    },
  ];
  return [...pages, ...protocols];
}

function itemMatches(item: QuickJumpItem, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  const haystack = [item.label, item.subtitle, item.keywords, item.id]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return haystack.includes(needle);
}

function modeFromItems(items: readonly QuickJumpItem[]): string | undefined {
  const explore = items.find((item) => item.id === "page-applications");
  if (!explore) return undefined;
  try {
    return (
      new URL(explore.href, "https://atlas.invalid").searchParams.get("mode") ??
      undefined
    );
  } catch {
    return undefined;
  }
}

function actionItems(
  query: string,
  items: readonly QuickJumpItem[],
): QuickJumpItem[] {
  const trimmed = query.trim();
  const mode = modeFromItems(items);
  const params = (extra: Record<string, string>) => {
    const next = new URLSearchParams();
    if (mode) next.set("mode", mode);
    for (const [key, value] of Object.entries(extra)) next.set(key, value);
    return next;
  };
  const actions: QuickJumpItem[] = [];
  if (isSafeIdentifier(trimmed)) {
    actions.push({
      id: "action-device",
      label: `Open device "${trimmed}"`,
      group: "Actions",
      href: pageURL("device", params({ id: trimmed })),
      keywords: "device lookup",
    });
  }
  if (isValidFindQuery(trimmed)) {
    actions.push({
      id: "action-explore",
      label: "Find in Explore",
      group: "Actions",
      href: pageURL("applications", params({ find: trimmed })),
      keywords: "search catalog",
    });
  }
  return actions;
}

function byGroup(items: readonly QuickJumpItem[]): QuickJumpItem[] {
  const buckets: Record<QuickJumpItem["group"], QuickJumpItem[]> = {
    Recent: [],
    Pages: [],
    Protocols: [],
    Actions: [],
  };
  for (const item of items) buckets[item.group].push(item);
  return GROUP_ORDER.flatMap((group) => buckets[group]);
}

export function filterQuickJumpItems(
  items: readonly QuickJumpItem[],
  query: string,
): QuickJumpItem[] {
  const catalog = items.filter(
    (item) => item.group === "Pages" || item.group === "Protocols",
  );
  const recent = readRecent().filter((item) => itemMatches(item, query));
  const recentHrefs = new Set(recent.map((item) => item.href));
  const matched = [
    ...recent,
    ...catalog.filter(
      (item) => itemMatches(item, query) && !recentHrefs.has(item.href),
    ),
    ...actionItems(query, catalog),
  ];
  return byGroup(matched);
}

export function highlightMatch(label: string, query: string): ReactNode {
  const needle = query.trim();
  if (!needle) return label;
  const index = label.toLowerCase().indexOf(needle.toLowerCase());
  if (index < 0) return label;
  return createElement(
    "span",
    null,
    label.slice(0, index),
    createElement("mark", null, label.slice(index, index + needle.length)),
    label.slice(index + needle.length),
  );
}
