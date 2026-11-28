# Operator Guide: Remote Access & SASE (`remote_sase`)

The **Remote & SASE** protocol workbench diagnoses hybrid and remote connectivity issues—SASE/ZTA policy blocks, VPN gateway flaps and packet loss, split-tunnel posture, and Cisco Network Visibility Module (NVM) process-to-flow attribution—while keeping user identifiers strictly out of overview tables and matrices.

## 1. Supported Collectors & Sourcetypes

| Source (`extra.sourceKind`) | Splunkbase TA                                                                                                          | Version  | Sourcetype(s)                                                      | Qualification                                                   |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------- | -------- | ------------------------------------------------------------------ | --------------------------------------------------------------- |
| `umbrella`                  | [Cisco Secure Access Add-on (`7569`)](https://splunkbase.splunk.com/app/7569)                                          | `1.0.57` | `cisco:secure:access*`, `cisco:umbrella*`                          | **UNQUALIFIED** (pending archive & live feed)                   |
| `zscaler`                   | [Zscaler TA (`3865`)](https://splunkbase.splunk.com/app/3865) / [App (`3866`)](https://splunkbase.splunk.com/app/3866) | `3.0.22` | `zscaler:zscalernss`, `zscaler:zia`, `zscaler:zpa`, `zscalernss-*` | **UNQUALIFIED** (pending archive & live feed)                   |
| `asa_vpn`                   | [Splunk Add-on for Cisco ASA (`1620`)](https://splunkbase.splunk.com/app/1620)                                         | `6.1.2`  | `cisco:asa` (AnyConnect / SVC / IKEv2 session & tunnel IDs only)   | **UNQUALIFIED** (TA `1620` pending archive)                     |
| `globalprotect`             | [Splunk Add-on for Palo Alto Networks (`7523`)](https://splunkbase.splunk.com/app/7523)                                | `4.0.0`  | `pan:globalprotect`, `pan:system` (`subtype="vpn"`)                | **UNQUALIFIED** (pending archive & live feed)                   |
| `nvm`                       | [Cisco Security Cloud (`7404`)](https://splunkbase.splunk.com/app/7404)                                                | `3.7.2`  | `cisco:nvm:flowdata:v2`                                            | **TA-extracted** (synthetic fixture only; live feed unverified) |

### Index Configuration (`adm_index_sase` & Index Splitting)

- `adm_index_sase` in `default/macros.conf` defaults to `index=unconfigured_optional` (fail-closed) until configured.
- **Split indexes recommended:** Operators should route distinct SASE, VPN, and NVM feeds into separate indexes and configure one `remote_sase` profile per index with an explicit `extra.sourceKind`.
- When `extra.sourceKind` is `"auto"` (default), the lens dispatches isolated bounded searches for all five source families on the profile index—prefer explicit `sourceKind` per profile if sourcetypes or hostnames collide.

## 2. Privacy Boundary (Per-Lens Row-Expansion Only)

- **Overview & Matrix:** Aggregate strictly by **gateway, tunnel/VPN, action, and reason**—never by user. Identity fields in `LENS_ROW_EXPANSION_ONLY_FIELDS.remote_sase` (`user`, `user_name`, `username`, `src_user_name`) are never projected in Overview/Matrix SPL (`buildAllowedFieldsClause("remote_sase", ...)` without `includeRowExpansion`) and never rendered in Overview/Matrix cells.
- **ASA AnyConnect VPN (`cisco:asa`):** Unlike `state_events` (which excludes remote-access VPN messages containing `Username`), `remote_sase` inspects documented ASA VPN session/tunnel message IDs (`113019`, `113039`, `602303`, `602304`, `713049`, `713050`, `713120`, `713228`, `716001`, `716002`, `716038`, `716039`, `722022`, `722023`, `722028`–`722037`, `722051`, `751025`) without projecting usernames or raw `syslog_msg` into Overview/Matrix. Never uses `IN ("LOGIN")`.
- **Opt-In Single-Row Expansion:** Only when the operator selects one row in the Detail Drawer and explicitly clicks **Expand row identity** does `fetchRemoteSaseRowExpansion` run a bounded (`head 33`) search with `includeRowExpansion: true` for that gateway and tunnel.
- **Globally Forbidden Fields:** `src_user`, `dest_user`, `_raw`, `cookie`, `form_data`, `uri_query`, `login`, `password`, `authorization`, and NVM cmdline arguments (`parg`, `pparg`, `ppath`, `pppath`) are never selected or projected even during row expansion. Process names containing flags or paths are stripped.
- **Missing Latency:** Sources that do not emit request/tunnel latency (`asa_vpn`, `nvm`, or events omitting latency) render **`Not covered`**, never `0 ms`.

## 3. Profile Configuration (`adm_protocol_profiles`)

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "remote-sase-umbrella",
      "source": "protocol_remote_sase",
      "lens": "remote_sase",
      "scope": "prod:remote",
      "index": "sase_umbrella",
      "observer": "umbrella-hec-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "umbrella",
        "blockWarnCount": 1,
        "latencyWarnMs": 250
      }
    }
  ]
}
```

### Supported `extra` Keys (`validateRemoteSaseExtra`)

- `sourceKind`: `"auto" | "umbrella" | "zscaler" | "asa_vpn" | "globalprotect" | "nvm"` (default `"auto"`).
- `blockWarnCount`: integer `1..100000` (default `1`).
- `flapWarnCount`: integer `1..100000` (default `1`).
- `latencyWarnMs`: integer `1..60000` (default `250`).
- Unknown keys and non-integer thresholds are rejected fail-closed.

## 4. Verification Checklist

1. Confirm SASE, VPN, or `cisco:nvm:flowdata:v2` events arrive in the configured index and `adm_protocol_profiles` maps `(remote_sase, scope)` to that index.
2. Click **Investigate** on **Remote & SASE**; verify KPIs (`Blocked Sessions`, `VPN Flaps`, `Gateways w/ Loss`, `NVM Flows`), Overview rows, and `Gateway × action / reason` matrix show no user identifiers and render `Not covered` for missing latency.
3. Open a row in the Detail Drawer, verify `Status` is first, click **Expand row identity** to inspect single-row identities on demand, and confirm `blocked`, `unavailable`, or capped zero-row searches report `Unknown` (never `None observed`).
