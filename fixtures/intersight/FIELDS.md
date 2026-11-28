# Intersight Fixture Field Provenance

**Qualification status:** **Unqualified** — every record in `fixtures/intersight/intersight_fi_pinning.ndjson` is synthetic and grounded in the extracted `Splunk_TA_Cisco_Intersight` v3.2.2 package (`research/extracted/cisco-intersight-add-on-for-splunk_322/Splunk_TA_Cisco_Intersight/`). None of these fields have been verified against a live readback from a deployed Intersight feed yet (`docs/operators/INTERSIGHT_VMWARE_LAB_SETUP.md` recorded `intersight`: 0 events due to account state).

Each line in `intersight_fi_pinning.ndjson` is an ndjson HEC `/event` envelope `{time, host, sourcetype, source, event}`.

## Envelope & Sourcetype Grounding

| Field | Provenance (`Splunk_TA_Cisco_Intersight/`) | Notes |
| --- | --- | --- |
| `sourcetype` (`cisco:intersight:networkobjects`, `cisco:intersight:profiles`) | `lib/intersight_helpers/constants.py` (`SOURCE_SOURCETYPE_DICT`), `default/props.conf` (`[cisco:intersight:networkobjects]`, `[cisco:intersight:networkObjects]`, `[cisco:intersight:profiles]`) | `cisco:intersight:fabric` is renamed at search/index time via `rename = cisco:intersight:profiles` in `default/props.conf` and MUST NEVER be queried directly. |
| `source` (`adapterHostEthInterface`, `etherPhysicalPort`, `etherPortChannel`, `fabricSwitchProfile`, `fabricSwitchClusterProfile`) | `lib/intersight_helpers/constants.py` (`SOURCE_SOURCETYPE_DICT`) & `default/props.conf` (`EVAL-source`) | `props.conf` normalizes legacy `switchProfiles` -> `fabricSwitchProfile` and `switchClusterProfiles` -> `fabricSwitchClusterProfile`. |
| `ModTime`, `updated_at`, `account_name` | `lib/intersight_helpers/ingest_helper.py` (`process_events_for_ingestion`) | `updated_at` is set to `ModTime`; `props.conf` sets `TIME_PREFIX = "updated_at":\s*"`. |
| `Moid`, `ObjectType`, `AccountMoid` | `lib/intersight_helpers/ingest_helper.py` (`process_events_for_ingestion`) & `default/collections.conf` | Required base identity fields on all ingested Intersight objects (`ClassId` is stripped by `pop_fields`). |

## `adapterHostEthInterface` (`cisco:intersight:networkobjects`)

| Field | Provenance (`Splunk_TA_Cisco_Intersight/`) | Synthetic value role |
| --- | --- | --- |
| `Name`, `MacAddress`, `OriginalMacAddress`, `OperState`, `ActiveOperState`, `StandbyOperState`, `AdminState`, `Operability`, `HostEthInterfaceId`, `VifId`, `StandbyVifId`, `Dn`, `EpDn`, `VnicDn`, `PinGroupName`, `IOMHostInterfaces`, `RegisteredDevice.Moid` | `default/collections.conf` (`[cisco_intersight_adapter_hostethinterfaces]`), `lib/intersight_helpers/ingest_helper.py` (`modify_host_eth_interface_data`) | Host vNIC identity, MAC address (`00:25:B5:...`), state, and `RegisteredDevice.Moid` scope. |
| `Vethernet.Moid`, `Vethernet.ObjectType`, `Vethernet.OperState`, `Vethernet.OperReason`, `Vethernet.Description`, `Vethernet.PinnedInterfaceDn`, `Vethernet.PinnedInterface.{Moid,ObjectType,SlotId,PortId}`, `Vethernet.NetworkElement.SwitchId`, `Vethernet.BoundInterface.PortChannelId` | `lib/intersight_helpers/ingest_helper.py` (`modify_host_eth_interface_data`) | Reshaped by the TA collector prior to ingestion; links the host vNIC MAC to FI `SwitchId` (`A`/`B`), physical `SlotId`/`PortId`, and `PortChannelId`. |
| `AdapterUnit.AdapterId`, `AdapterUnit.Serial`, `AdapterUnit.ComputeBlade.Moid`, `AdapterUnit.ExtEthIfs[].{PortChannelId,PortId,SlotId,SwitchId,ObjectType}` | `lib/intersight_helpers/ingest_helper.py` (`modify_host_eth_interface_data`) | Adapter hardware context and fallback external Ethernet coordinates when unambiguous. |

## `etherPhysicalPort` (`cisco:intersight:networkobjects`)

| Field | Provenance (`Splunk_TA_Cisco_Intersight/`) | Synthetic value role |
| --- | --- | --- |
| `Dn`, `Rn`, `Name`, `SwitchId`, `SlotId`, `PortId`, `AggregatePortId`, `PortChannelId`, `Mode`, `PortType`, `Role`, `AdminState`, `OperState`, `OperSpeed`, `OperStateQual`, `MacAddress`, `PeerDn`, `PeerInterface`, `AcknowledgedPeerInterface.{PortId,SlotId,PortChannelId,SwitchId}`, `Parent.{Dn,ObjectType,Moid}`, `DeviceMoId`, `RegisteredDevice.Moid` | `default/collections.conf` (`[cisco_intersight_ether_physicalports]`) | Confirms active physical FI server-facing port matching `Vethernet.PinnedInterface`. |

## `etherPortChannel` (`cisco:intersight:networkobjects`)

| Field | Provenance (`Splunk_TA_Cisco_Intersight/`) | Synthetic value role |
| --- | --- | --- |
| `Dn`, `Rn`, `Name`, `SwitchId`, `PortChannelId`, `Role`, `Mode`, `AdminState`, `OperState`, `OperSpeed`, `OperStateQual`, `BandWidth`, `MacAddress`, `Parent.{ObjectType,Dn,Moid,Name}`, `DeviceMoId`, `RegisteredDevice.Moid` | `default/collections.conf` (`[cisco_intersight_ether_portchannels]`) | Confirms active FI port-channel matching `Vethernet.BoundInterface.PortChannelId`. |

## `fabricSwitchProfile` & `fabricSwitchClusterProfile` (`cisco:intersight:profiles`)

| Field | Provenance (`Splunk_TA_Cisco_Intersight/`) | Synthetic value role |
| --- | --- | --- |
| `Name`, `SwitchId`, `Type`, `Action`, `SwitchClusterProfile.Moid`, `AssignedSwitch.Moid`, `AssociatedSwitch.Moid`, `ConfigContext.{ConfigState,OperState}` | `default/collections.conf` (`[cisco_intersight_fabric_switchprofiles]`) | Maps FI `SwitchId` (`A`/`B`) and `network.Element` `Moid` to human-readable FI profile name (`ucs-fi-a`, `ucs-fi-b`). |
| `Name`, `DeployStatus`, `SwitchProfilesCount`, `SwitchProfiles[].Moid` | `default/collections.conf` (`[cisco_intersight_fabric_switchclusterprofiles]`) | Links individual FI switch profiles to the UCS FI cluster profile (`ucs-dc1-fi-cluster`). |

## Omitted / Excluded Sensitive Fields

Per Atlas data-minimization and privacy rules, `_raw`, `ClaimedByUserName`, `Owners`, credentials, tokens, cookies, SQL text, SNMP communities/varbinds, `http_url`, `src_user`, `dest_user`, and user identifiers are never projected or emitted.
