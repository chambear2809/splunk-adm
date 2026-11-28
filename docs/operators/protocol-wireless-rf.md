# Operator Guide: Wireless RF (`wireless_rf`)

Status: **Staged** (Aruba `4668` path is **Unqualified**, opt-in only)

The **Wireless RF** lens troubleshoots AP disconnects, wireless packet loss, co-channel interference, high channel utilization, DFS radar switches, 802.11r / 4-way handshake roaming failures, sticky clients (poor RSSI/SNR/retries), and Air Marshal rogue AP alerts across strictly isolated wireless domains.

## 1. Supported Data Sources & Domain Isolation

| Domain (`sourceKind`)                   | Sourcetype(s)                                                                                                                                                                                                                                                                                                         | Collector / TA                                                            | Signals & Qualification                                                                                                                                                                                                                                                                                                 |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Meraki Wireless** (`meraki_wireless`) | `meraki:wirelessdevicespacketlossbydevice`, `meraki:airmarshal`, `meraki:wirelesscontrolleravailabilitieschangehistory`, `meraki:wirelesscontrollerdevicesinterfacesusagehistorybyinterval`, `meraki:wirelesscontrollerdevicesinterfacespacketsoverviewbydevice`, `meraki:wirelessdeviceswirelesscontrollersbydevice` | Cisco Meraki Add-on (`3.5.0`, `KV_MODE=JSON`)                             | Packet loss (`downstream`/`upstream`), Air Marshal rogue BSSIDs/channels, WLC availability changes, and AP-to-WLC mapping. Nested JSON keys (`bssids{}.*`, `controller.serial`, `intervals{}.*`, `interfaces{}.*`) are pending live feed verification. RSSI/SNR remain **Not covered** where absent.                    |
| **Catalyst Center** (`dnac_client`)     | `cisco:dnac:clienthealth`, `cisco:dnac:ap:position`                                                                                                                                                                                                                                                                   | Cisco Enterprise Networking Add-on (`4.0.60`, `INDEXED_EXTRACTIONS=JSON`) | Wireless client health scores (`scoreType="POOR"` with `clientCount`, excluding `clientType="WIRED"`) and AP floor-map inventory (`ap_name`, `ap_mac_address`, `radios[]`). Nested `radios[]` subkeys (`slotId`, `bands[]`, `channel`) are pending live feed verification; RSSI/SNR/packet loss remain **Not covered**. |
| **9800 WLC Syslog** (`wlc_syslog`)      | `cisco:ios`                                                                                                                                                                                                                                                                                                           | SC4S (`cisco_ios`) via `nxosSyslog`                                       | Operational wireless categories only (`CAPWAP`, `CAPWAPAC_SMGR_TRACE_MESSAGE`, `LWAPP`, `DOT11`, `RRM`, `RRM_MGR`, `RADIO`, `DFS`, `CLEANAIR`, `EWLC`, `EWLC_INFRA`, `WLC`, `WNCD`). AAA/auth/login and config-change mnemonics are excluded.                                                                           |
| **Aruba RF** (`aruba_rf`, opt-in)       | `aruba:syslog`                                                                                                                                                                                                                                                                                                        | HPE Aruba Networks Add-on (`4668`, target `1.1.2`)                        | **UNQUALIFIED** — Splunkbase `4668` archive is `pending_authenticated_download`. Excluded from `sourceKind: "auto"`. Strictly filters Wi-Fi RF telemetry and excludes WAN/uplink/VPN tunnel SLA events (owned by `wan_tunnels` `aruba_wan`).                                                                            |

## 2. Profile Configuration (`adm_protocol_profiles`)

Use `source: "protocol_wireless_rf"` and `lens: "wireless_rf"`. In `sourceKind: "auto"` (default), the lens dispatches Meraki, Catalyst Center, and 9800 WLC syslog as isolated searches without cross-joins (`aruba_rf` requires explicit opt-in).

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "wireless-rf-campus-meraki",
      "source": "protocol_wireless_rf",
      "lens": "wireless_rf",
      "scope": "prod:campus",
      "index": "cisco_meraki",
      "observer": "meraki-org-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "meraki_wireless",
        "rssiWarnDbm": -75,
        "lossWarnPct": 5,
        "retryWarnPct": 20
      }
    }
  ]
}
```

### Validated `extra` Keys (`validateWirelessRfExtra`)

| Key            | Type                                                                         | Default  | Allowed Range                                                                    |
| -------------- | ---------------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------- |
| `sourceKind`   | `"auto" \| "meraki_wireless" \| "dnac_client" \| "wlc_syslog" \| "aruba_rf"` | `"auto"` | Exact enum only                                                                  |
| `sourcetype`   | string                                                                       | —        | 1–80 chars (`[A-Za-z0-9:._-]`); custom sourcetypes require explicit `sourceKind` |
| `rssiWarnDbm`  | integer (dBm)                                                                | `-75`    | `[-110, -20]`                                                                    |
| `lossWarnPct`  | integer (%)                                                                  | `5`      | `[1, 100]`                                                                       |
| `retryWarnPct` | integer (%)                                                                  | `20`     | `[1, 100]`                                                                       |

Unknown keys or out-of-range values fail closed at validation time.

## 3. Honest Absence & Privacy Boundaries

- **Missing metrics stay `Not covered`:** Sources without RSSI/SNR (such as `meraki:wirelessdevicespacketlossbydevice` or `cisco:dnac:clienthealth`) render **`Not covered`** rather than `0 dBm` or `0 dB`.
- **Degraded / blocked searches:** `blocked`, `unavailable`, and `capped` zero-row outcomes resolve to `Unknown`, never `None observed`.
- **Field allowlist:** Strictly bounded to `LENS_FIELD_ALLOWLISTS.wireless_rf` (`| head <maxRows + 1>` before `| table ...`). `mac` is treated strictly as an AP/BSSID operational key; `user`, `src_user`, `dest_user`, `login`, `password`, and `_raw` are never projected.
