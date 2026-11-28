import { literal } from "../../data/evidence";
import type { IntersightPinSearchOptions } from "./types";

const MAX_BOUNDED_ROWS = 10000;
const MAX_MAC_SELECTORS = 64;
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;

export const INTERSIGHT_FORBIDDEN_SOURCETYPE = "cisco:intersight:fabric";

export const INTERSIGHT_NETWORK_SOURCETYPES = [
  "cisco:intersight:networkobjects",
  "cisco:intersight:networkObjects",
] as const;

export const INTERSIGHT_PROFILE_SOURCETYPE =
  "cisco:intersight:profiles" as const;

export const INTERSIGHT_NETWORK_SOURCES = [
  "adapterHostEthInterface",
  "etherPhysicalPort",
  "etherPortChannel",
] as const;

export const INTERSIGHT_PROFILE_SOURCES = [
  "fabricSwitchProfile",
  "fabricSwitchClusterProfile",
] as const;

/**
 * Strict allowlist of TA-grounded fields projected from Intersight inventory
 * events. Excludes `_raw`, credentials, tokens, cookies, SQL, SNMP communities,
 * `http_url`, `src_user`, `dest_user`, `ClaimedByUserName`, `Owners`, and user
 * identifiers.
 */
export const INTERSIGHT_PROJECTED_FIELDS = [
  "_time",
  "host",
  "source",
  "sourcetype",
  "Moid",
  "ObjectType",
  "AccountMoid",
  "Name",
  "MacAddress",
  "OriginalMacAddress",
  "OperState",
  "ActiveOperState",
  "StandbyOperState",
  "AdminState",
  "Operability",
  "HostEthInterfaceId",
  "VifId",
  "StandbyVifId",
  "Dn",
  "EpDn",
  "VnicDn",
  "PinGroupName",
  "IOMHostInterfaces",
  "SwitchId",
  "SlotId",
  "PortId",
  "AggregatePortId",
  "PortChannelId",
  "Role",
  "Mode",
  "PortType",
  "OperSpeed",
  "OperStateQual",
  "BandWidth",
  "PeerDn",
  "PeerInterface",
  "DeviceMoId",
  "RegisteredDevice.Moid",
  "Parent.Moid",
  "Parent.Dn",
  "Vethernet.Moid",
  "Vethernet.OperState",
  "Vethernet.PinnedInterfaceDn",
  "Vethernet.PinnedInterface.Moid",
  "Vethernet.PinnedInterface.SlotId",
  "Vethernet.PinnedInterface.PortId",
  "Vethernet.NetworkElement.SwitchId",
  "Vethernet.BoundInterface.PortChannelId",
  "AdapterUnit.AdapterId",
  "AdapterUnit.Serial",
  "AdapterUnit.ComputeBlade.Moid",
  "AdapterUnit.ComputeRackUnit.Moid",
  "AdapterUnit.ExtEthIfs.SwitchId",
  "AdapterUnit.ExtEthIfs.SlotId",
  "AdapterUnit.ExtEthIfs.PortId",
  "AdapterUnit.ExtEthIfs.PortChannelId",
  "AdapterUnit.ExtEthIfs{}.SwitchId",
  "AdapterUnit.ExtEthIfs{}.SlotId",
  "AdapterUnit.ExtEthIfs{}.PortId",
  "AdapterUnit.ExtEthIfs{}.PortChannelId",
  "AcknowledgedPeerInterface.SwitchId",
  "AcknowledgedPeerInterface.SlotId",
  "AcknowledgedPeerInterface.PortId",
  "AcknowledgedPeerInterface.PortChannelId",
  "SwitchClusterProfile.Moid",
  "AssignedSwitch.Moid",
  "AssociatedSwitch.Moid",
  "ConfigContext.ConfigState",
  "ConfigContext.OperState",
  "DeployStatus",
  "SwitchProfilesCount",
  "SwitchProfiles.Moid",
  "SwitchProfiles{}.Moid",
  "updated_at",
  "ModTime",
] as const;

const COLON_OR_DASH_MAC_RE = /^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$/;
const CISCO_DOT_MAC_RE = /^([0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$/;

/** Normalize a 6-octet MAC address to lowercase colon-separated `aa:bb:cc:dd:ee:ff`. */
export function normalizeMac(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  let hex: string;
  if (COLON_OR_DASH_MAC_RE.test(trimmed)) {
    hex = trimmed.replace(/[:-]/g, "").toLowerCase();
  } else if (CISCO_DOT_MAC_RE.test(trimmed)) {
    hex = trimmed.replace(/\./g, "").toLowerCase();
  } else {
    return undefined;
  }
  if (hex === "000000000000" || hex === "ffffffffffff") return undefined;
  return hex.match(/.{2}/g)!.join(":");
}

/**
 * Build a bounded, allowlisted SPL query against Cisco Intersight Add-on
 * sourcetypes (`cisco:intersight:networkobjects` / `networkObjects` and
 * `cisco:intersight:profiles`) to pin host vmnic MACs to UCS FI ports and
 * switch profiles. Never queries `cisco:intersight:fabric`.
 */
export function buildIntersightPinSearch(
  options: IntersightPinSearchOptions,
): string {
  const safeIndex = literal(options.index, 128);
  if (safeIndex === "unconfigured_optional" || !INDEX_NAME_RE.test(safeIndex)) {
    throw new Error("Intersight index selector is unconfigured or invalid.");
  }

  if (
    !Number.isFinite(options.earliest) ||
    !Number.isFinite(options.latest) ||
    options.earliest < 0 ||
    options.latest <= options.earliest ||
    options.latest > MAX_EPOCH_SECONDS
  ) {
    throw new Error("Intersight search requires a valid bounded time window.");
  }

  if (
    !Number.isInteger(options.maxRows) ||
    options.maxRows < 1 ||
    options.maxRows > MAX_BOUNDED_ROWS
  ) {
    throw new Error(
      `Intersight maxRows must be an integer between 1 and ${MAX_BOUNDED_ROWS}.`,
    );
  }

  if (!Array.isArray(options.hostMacs) || options.hostMacs.length === 0) {
    throw new Error("At least one host vmnic MAC address is required.");
  }

  const macSet = new Set<string>();
  for (const rawMac of options.hostMacs) {
    const normalized = normalizeMac(rawMac);
    if (!normalized) {
      throw new Error("Invalid host vmnic MAC address.");
    }
    macSet.add(literal(normalized, 17));
  }
  if (macSet.size > MAX_MAC_SELECTORS) {
    throw new Error(
      `At most ${MAX_MAC_SELECTORS} host vmnic MAC addresses may be queried.`,
    );
  }

  const earliest = Math.floor(options.earliest);
  const latest = Math.ceil(options.latest);
  const headLimit = options.maxRows + 1;
  const macList = [...macSet].map((m) => `"${m}"`).join(",");
  const networkSourcetypes = INTERSIGHT_NETWORK_SOURCETYPES.map(
    (s) => `"${s}"`,
  ).join(",");
  const profileSources = INTERSIGHT_PROFILE_SOURCES.map((s) => `"${s}"`).join(
    ",",
  );

  return (
    `search index=${safeIndex} earliest=${earliest} latest=${latest} ` +
    `((sourcetype IN (${networkSourcetypes}) ((source="adapterHostEthInterface" MacAddress IN (${macList})) OR source IN ("etherPhysicalPort","etherPortChannel"))) ` +
    `OR (sourcetype="${INTERSIGHT_PROFILE_SOURCETYPE}" source IN (${profileSources}))) ` +
    `| head ${headLimit} ` +
    `| sort 0 - _time ` +
    `| spath ` +
    `| table ${INTERSIGHT_PROJECTED_FIELDS.join(" ")}`
  );
}
