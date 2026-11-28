# `wireless_rf` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/wireless_rf/` are grounded in extracted vendor TAs under `research/extracted/`, SC4S `cisco:ios` operational syslog conventions, and `LENS_FIELD_ALLOWLISTS.wireless_rf` (`frontend/src/protocols/shared/fields.ts`).

## 1. Cisco Meraki Wireless (`meraki_wireless.ndjson`)

Grounded in `research/extracted/cisco-meraki-add-on-for-splunk_350/Splunk_TA_cisco_meraki/default/props.conf`, `default/data/ui/views/wireless_data.xml`, `default/data/ui/views/air_marshal.xml`, `default/data/ui/views/wireless_packet_loss_by_device.xml`, and `bin/cisco_meraki_connect.py` (`KV_MODE = JSON`).

- **`meraki:wirelessdevicespacketlossbydevice`**:
  - Grounded keys: `serial`, `name`, `network.id`, `network.name`, `downstream.total`, `downstream.lost`, `downstream.lossPercentage`, `upstream.total`, `upstream.lost`, `upstream.lossPercentage`.
  - Projected onto allowlisted `serial`, `ap`, `ap_name`, `device`, `wlc`, `packet_loss`, `status`, `descr`.
  - RSSI, SNR, retry percentage, and airtime are **not collected** (`Not covered`).
- **`meraki:airmarshal`**:
  - Grounded keys: `ssid`, `channels{}` (`channels`), `lastSeen`, `type`.
  - Unverified nested JSON keys (grounded in Meraki Dashboard API v1 `getNetworkWirelessAirMarshal` shape, not yet verified in a live feed): `bssids[].bssid`, `bssids[].contained`, `bssids[].wiredMacs[]`, `bssids[].detectedBy[].device`, `bssids[].detectedBy[].rssi`.
  - Projected onto allowlisted `ssid`, `channel`, `mac` (BSSID operational key, never user identity), `serial`, `rogue`, `status`, `ap`, `ap_name`, `device`, `descr` (detector RSSI stays in `descr` / native details only and is never mapped into `rssi` / AP signal health).
  - Air Marshal lists every foreign SSID observed in RF range; entries are treated as active rogues only when `wiredMacs` is non-empty (wired-LAN sighting) and `contained` is false. Unverified entries without `wiredMacs` surface as advisory (`not_covered`) rather than `attention`.
- **`meraki:wirelesscontroller*`**:
  - `meraki:wirelesscontrolleravailabilitieschangehistory`: `props.conf` aliases `changes{}.status AS status`; `serial`, `name`, `changes{}.ts`.
  - `meraki:wirelesscontrollerdevicesinterfacesusagehistorybyinterval`: `props.conf` aliases `serial AS dvc` and `intervals{}.overall.usage.{total,recv,send}`; `name`.
  - `meraki:wirelesscontrollerdevicesinterfacespacketsoverviewbydevice`: `props.conf` aliases `serial AS dvc` and `interfaces{}.readings{}.{total,recv,send}`; `name`, `interfaces{}.name`.
  - `meraki:wirelessdeviceswirelesscontrollersbydevice`: `serial`, `name`, `network.name`; unverified nested controller key `controller.serial` / `controllers[].serial`.

## 2. Cisco Catalyst Center (`dnac_wireless.ndjson`)

Grounded in `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/default/props.conf`, `default/savedsearches.conf`, `bin/cisco_catalyst_dnac_clienthealth.py`, and `bin/cisco_catalyst_dnac_ap_positions.py` (`INDEXED_EXTRACTIONS = JSON`, `KV_MODE = none`).

- **`cisco:dnac:clienthealth`**:
  - Grounded keys: `siteId`, `clientType`, `scoreType`, `clientCount`, `clientUniqueCount`, `scoreValue`, `starttime`, `endtime`, `cisco_catalyst_host`.
  - `clientType="WIRED"` rows are excluded; `scoreType="POOR"` with `clientCount > 0` matches `savedsearches.conf` line 145 (`PoorClients`).
  - RSSI, SNR, packet loss, and retry percentage are **not collected** (`Not covered`).
- **`cisco:dnac:ap:position`**:
  - Grounded keys: `ap_id`, `ap_mac_address`, `ap_model`, `ap_name`, `ap_type`, `position_type`, `floor_name`, `site_hierarchy`, `radios`, `cisco_catalyst_host`, `collection_time`.
  - Unverified nested `radios[]` subkeys: `radios[].slotId`, `radios[].bands[]`, `radios[].channel` (grounded in Catalyst Center `/dna/intent/api/v2/floors/{floorId}/accessPointPositions`, pending live feed verification).

## 3. Catalyst 9800 WLC Syslog (`wlc_syslog.ndjson`)

Grounded in SC4S `cisco:ios` operational parsing (`frontend/src/protocols/shared/adapters/nxosSyslog.ts`).

- Restricted strictly to operational wireless categories (`CAPWAP`, `CAPWAPAC_SMGR_TRACE_MESSAGE`, `LWAPP`, `DOT11`, `RRM`, `RRM_MGR`, `RADIO`, `DFS`, `CLEANAIR`, `EWLC`, `EWLC_INFRA`, `WLC`, `WNCD`).
- Config-change mnemonics and AAA/auth/login categories (`AUTH`, `AUTHPRIV`, `AAA`, `DAEMON`, `VSHD`, `SEC_LOGIN`, `SSH`) are explicitly excluded in both SPL and client normalization.

## 4. HPE Aruba (`4668`) — UNQUALIFIED (`aruba_rf_unverified.ndjson`)

- **Qualification status**: **UNQUALIFIED** (Splunkbase `4668`, `Aruba Networks Add-on for Splunk`, target `1.1.2`, `pending_authenticated_download` in `research/package-manifest.json`).
- **Pinned vendor documentation**: https://splunkbase.splunk.com/app/4668
- **Opt-in & WAN boundary**: Excluded from `sourceKind: "auto"`. Only processes Wi-Fi RF telemetry (`aruba_rf`), strictly rejecting WAN/uplink/VPN tunnel SLA events (`tunnel_name`, `latency_ms`, `jitter_ms`, `loss_pct`), which belong to `wan_tunnels` (`aruba_wan`).

### Excluded Fields

`_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `user`, `src_user`, `dest_user`, `calling_station_id`, `payload`, and WAN tunnel SLA fields are never projected (`buildAllowedFieldsClause("wireless_rf", ...)` and `projectRowToLensAllowlist("wireless_rf", ...)`).
