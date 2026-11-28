# Operator Guide: WAN Tunnels & SLA (`wan_tunnels`)

Status: **Staged** (HPE Aruba EdgeConnect `6302` and Aruba `4668` paths are **Unqualified**)

The **WAN Tunnels & SLA** lens answers _"which WAN sites, uplinks, or overlay tunnels are breaching loss, latency, jitter, or flap thresholds?"_ across Cisco Catalyst SD-WAN, Cisco Meraki MX/uplink telemetry, Palo Alto PAN-OS VPN syslog, Fortinet FortiGate IPsec/SD-WAN operational logs, and (unqualified) HPE Aruba EdgeConnect SD-WAN / opt-in Aruba controller WAN events.

## 1. Supported Data Sources & Vendor Authority Boundaries

Each vendor runs as an isolated bounded search (`| head <maxRows + 1>` before `| table ...`) and preserves its own `sourceFamily`, site/tunnel identity, and SLA authority. Aruba loss/latency metrics are **never** merged into Catalyst SD-WAN TLOCs or another vendor's tunnel rows.

| Source Label                        | Sourcetype(s)                                                                                                                           | Collector / TA                                                    | Native Fields Projected                                                                                                                                                               | Qualification                                                             |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| **Catalyst SD-WAN**                 | `cisco:sdwan:tunnelhealth`, `cisco:sdwan:linkhealth`, `cisco:sdwan:sitehealth`, `cisco:sdwan:ssetunnelhealth`, `cisco:sdwan:ssetunnels` | Cisco Enterprise Networking Add-on (`TA_cisco_catalyst`, `7538`)  | `site_id`, `vdevice_name`, `vdevice_host_name`, `local_system_ip`, `remote_system_ip`, `color`, `tunnel_name`, `state`, `loss_percentage`, `latency`, `jitter`, `bytes`, `packets`    | Grounded in `TA_cisco_catalyst` `4.0.60`                                  |
| **Meraki**                          | `meraki:devicesuplinkslossandlatency`, `meraki:appliancesdwanstatistics`, `meraki:appliancesdwanstatuses`                               | Splunk Add-on for Cisco Meraki (`Splunk_TA_cisco_meraki`, `5580`) | `networkId`, `site`, `serial`, `device`, `uplink`, `peer`, `ip`, `status`, `lossPercent`, `latencyMs`, `jitter_ms`                                                                    | Grounded in `Splunk_TA_cisco_meraki` `3.5.0`                              |
| **PAN-OS VPN**                      | `pan:system`                                                                                                                            | **SC4S (Splunk Connect for Syslog)**                              | `subtype` (`vpn` only), `eventid` (`mnemonics`), `severity_id`, `interface`, `neighbor_ip`, `vrf`, `syslog_msg`                                                                       | Grounded in `multiVendorSyslog.ts`                                        |
| **FortiGate SD-WAN**                | `fortigate_event`, `fgt_event`                                                                                                          | **SC4S (Splunk Connect for Syslog)**                              | `logid` (`01010371*` IPsec, `01130229*` SD-WAN SLA only), `logdesc`, `subtype`, `severity_id`, `interface`, `vd`, `tunnelip`                                                          | Grounded in `multiVendorSyslog.ts`                                        |
| **Aruba EdgeConnect (Unqualified)** | `aruba:sdwan:tunnel`                                                                                                                    | HPE Aruba Networking EdgeConnect SD-WAN (`6302`, target `1.1.2`)  | `site`, `site_id`, `device`, `serial`, `local_system_ip`, `remote_system_ip`, `transport`, `tunnel_name`, `state`, `loss_pct`, `latency_ms`, `jitter_ms`, `flaps`, `bytes`, `packets` | **UNQUALIFIED** — Splunkbase `6302` archive pending download              |
| **Aruba WAN (Unqualified, opt-in)** | `aruba:syslog` _(WAN/uplink/VPN filter only)_                                                                                           | Aruba Networks Add-on (`4668`, target `1.1.2`)                    | `site`, `device`, `interface`, `uplink`, `transport`, `tunnel_name`, `peer`, `neighbor_ip`, `tunnelip`, `vrf`, `state`, `subtype`, `mnemonics`, `logdesc`, `syslog_msg`               | **UNQUALIFIED** — Splunkbase `4668` archive pending download; opt-in only |

## 2. Collector Setup

### Cisco Catalyst SD-WAN

1. Configure `TA_cisco_catalyst` inputs `cisco_catalyst_sdwan_site_and_tunnel_health` (`tunnel_health`, `site_health`, `sse_tunnels`) and `cisco_catalyst_sdwan_health` (`link_health`, `sse_tunnel_health`).
2. Route events into your scope's SD-WAN index (for example, `cisco_sdwan` or `cisco_catalyst`).
3. **Explicit exclusion — SD-WAN TLOC option correlation:** `wan_tunnels` intentionally excludes SD-WAN TLOC option parsing (`tloc`, `tloc_tunnel_proto`, preference/weight attributes) and does not join TLOC option records to NetFlow/IPFIX overlay sessions or infer ordered tunnel topology from them.

### Cisco Meraki

1. In `Splunk_TA_cisco_meraki`, enable `cisco_meraki_devices_uplinks_loss_and_latency` (`meraki:devicesuplinkslossandlatency`) for primary uplink loss/latency SLA measurement, plus `meraki:appliancesdwanstatistics` and `meraki:appliancesdwanstatuses` if AutoVPN metrics/statuses are required.
2. Note that `meraki:appliancesdwanstatuses` reports connectivity state only (`online`/`active`/`offline`) without loss, latency, or jitter numbers. Healthy status-only rows are reported as **Not covered** for SLA rather than **OK**.

### Palo Alto PAN-OS & Fortinet FortiGate (SC4S Recommended)

For syslog-backed firewall WAN telemetry (`pan:system`, `fortigate_event`, `fgt_event`), **SC4S (Splunk Connect for Syslog)** is the primary recommended collector so syslog headers are stripped and TA sourcetypes are assigned consistently before search-time extraction.

- **PAN-OS (`pan:system`):** Only `subtype="vpn"` (`lower(subtype) IN ("vpn")`) is queried and normalized; `routing`, `ha`, `general`, `auth`, and `config` subtypes are excluded so routing/HA events are not miscounted as WAN tunnel flaps and admin logins never enter operational views.
- **FortiGate (`fortigate_event` / `fgt_event`):** Only `logid` prefixes `01010371` (IPsec phase-1/2 state) and `01130229` (SD-WAN SLA health-check) are queried. FortiGate `msg` is **never** projected (`logdesc` only) because free-form `msg` strings can carry user identifiers.
- **Local IP (`src`) filter coverage:** `pan_vpn`, `fortigate_sdwan`, and `aruba_wan` do not report a `local_system_ip`; when a Local IP (`src`) filter is active, those families are skipped (not searched) and surfaced as **Not covered** / partial instead of scanning unfiltered events.

### HPE Aruba EdgeConnect SD-WAN (`6302`) & Aruba (`4668`) — UNQUALIFIED

Both Splunkbase `6302` (`HPE Aruba Networking EdgeConnect SD-WAN Security App for Splunk`, target `1.1.2`) and Splunkbase `4668` (`Aruba Networks Add-on for Splunk`, target `1.1.2`) remain **UNQUALIFIED** until the authenticated Splunkbase archives are downloaded, extracted under `research/extracted/`, and verified against live telemetry.

- **`aruba_edgeconnect` (`6302`):** **Opt-in only** (`sourceKind: "aruba_edgeconnect"`, excluded from `"auto"`). Searches `sourcetype="aruba:sdwan:tunnel"` in isolation and maps loss, latency, jitter, flaps, and tunnel state onto allowlisted `wan_tunnels` fields via `eval` without fabricating `0` when SLA metrics are missing.
- **`aruba_wan` (`4668`):** **Opt-in only** (`sourceKind: "aruba_wan"`, excluded from `"auto"`). Because `4668` primarily carries Aruba Wi-Fi controller and campus logs (which belong to `wireless_rf`), `aruba_wan` restricts `sourcetype="aruba:syslog"` strictly to WAN/uplink/VPN/tunnel events, explicitly excludes Wi-Fi RF fields (`rssi`, `snr`, `ssid`, `wlan`, `802.11`), and treats status-only rows without primary SLA metrics as **Not covered** (`not_covered`) rather than **OK**.

## 3. Profile Configuration (`adm_protocol_profiles`)

Configure one or more `wan_tunnels` profiles per scope in `adm_protocol_profiles`:

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "wan-sdwan-prod",
      "source": "protocol_wan_tunnels",
      "lens": "wan_tunnels",
      "scope": "prod:dc1",
      "index": "cisco_sdwan",
      "observer": "vmanage-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "catalyst_sdwan",
        "lossWarnPct": 2,
        "latencyWarnMs": 100,
        "jitterWarnMs": 30,
        "flapWarnCount": 1
      }
    },
    {
      "id": "wan-meraki-prod",
      "source": "protocol_wan_tunnels",
      "lens": "wan_tunnels",
      "scope": "prod:dc1",
      "index": "meraki",
      "observer": "meraki-org-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "meraki"
      }
    },
    {
      "id": "wan-aruba-edgeconnect-prod",
      "source": "protocol_wan_tunnels",
      "lens": "wan_tunnels",
      "scope": "prod:dc1",
      "index": "aruba_sdwan",
      "observer": "orchestrator-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "aruba_edgeconnect"
      }
    }
  ]
}
```

### Validated `extra` Keys (Fail-Closed)

| Key             | Type                                                                                                             | Default  | Allowed Values              |
| --------------- | ---------------------------------------------------------------------------------------------------------------- | -------- | --------------------------- |
| `sourceKind`    | `"auto" \| "catalyst_sdwan" \| "meraki" \| "pan_vpn" \| "fortigate_sdwan" \| "aruba_edgeconnect" \| "aruba_wan"` | `"auto"` | Exact enum only             |
| `lossWarnPct`   | number                                                                                                           | `2`      | `> 0` and `<= 100` (`%`)    |
| `latencyWarnMs` | number                                                                                                           | `100`    | `> 0` and `<= 60000` (`ms`) |
| `jitterWarnMs`  | number                                                                                                           | `30`     | `> 0` and `<= 10000` (`ms`) |
| `flapWarnCount` | integer                                                                                                          | `1`      | `1` – `1000000`             |

Unknown keys or out-of-range values fail closed at profile validation time.

## 4. Field Grounding & Security Boundaries

- **Server-side bounding & projection:** Every search emits `| head <maxRows + 1>` before `| table <allowlisted fields>`, dropping `_raw` at the indexers.
- **No synthetic SLA zeros:** Missing `loss`, `latency`, `jitter`, or `flaps` fields remain unset and render **Not covered** (`not_covered`). Status-only sources without SLA metrics never display `"0%"` or `"OK"` unless a failure/flap breach is observed.
- **Truthful absence vs. coverage:** Zero observed events with complete sources reports **None observed**. Any `blocked`, `unavailable`, or `capped` outcome degrades coverage and never reports **None observed**.
- **Sensitive fields:** `_raw`, FortiGate `msg`, SD-WAN TLOC option fields, Wi-Fi RF fields (`rssi`, `snr`, `ssid`), and global `FORBIDDEN_SENSITIVE_FIELDS` (`cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `src_user`, `dest_user`, `src_content`, `dest_content`) are never projected.

## 5. Verification Checklist

1. Confirm WAN telemetry exists in the target index (`index=cisco_sdwan sourcetype="cisco:sdwan:tunnelhealth" | head 5 | table _time site_id local_system_ip remote_system_ip color loss_percentage latency jitter`).
2. Open **Application Atlas → Protocols → WAN Tunnels & SLA**, choose scope and UTC window, and click **Investigate**.
3. Verify breached tunnels sort first, `HeatMatrix` shows `Site × Transport` SLA status, `SwimlaneTimeline` plots flaps/state transitions, and the detail drawer shows individual `<CopyableIp>` controls and a bounded raw-events Splunk link.
