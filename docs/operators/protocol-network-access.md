# Operator Guide: Network Access (802.1X / MAB / RADIUS / NAC) (`network_access`)

The **Network Access (ISE)** protocol workbench diagnoses 802.1X, MAB, EAP-TLS certificate, and RADIUS authentication failures across NAS switches and ports without exposing user or endpoint identities in overview tables or matrices.

## 1. Supported Collectors & Sourcetypes

| Collector | Sourcetype(s) | Role | Notes |
| --- | --- | --- | --- |
| **SC4S (Splunk Connect for Syslog)** | `cisco:ise:syslog` | **Primary recommended collector** | SC4S `netauth` / `cisco_ise` parser handles ISE multi-line syslog aggregation and routes events over HEC before indexing. |
| **Cisco Enterprise Networking Add-on (`TA_cisco_catalyst` 4.0.60)** | `cisco:ise:monitoring`, `cisco:ise:pxgrid` | Optional API inputs | Read-only Monitoring REST (`monitoring_auth_status`, `monitoring_failure_reasons`) and pxGrid RADIUS failures (`pxgrid_radius_failures`). |

Excluded ISE inputs (never queried by `network_access`): `cisco:ise:guest`, `cisco:ise:vulnerability`, `cisco:ise:threat`, `cisco:ise:dataconnect`, and audit/config-change payloads (`ConfigChangeData`, `OpenApiResponse`, `MESSAGE_CODE` `52001`).

### Index Configuration (`adm_index_ise`)

`adm_index_ise` in `default/macros.conf` defaults to `index=unconfigured_optional` (fail-closed) until configured. Point `adm_index_ise` at your ISE index (commonly `netauth` under SC4S), and set each `network_access` profile's `index` in `adm_protocol_profiles` to that same ISE index.

## 2. Privacy Boundary (Identity Separation)

- **Overview & Matrix:** Aggregate strictly by **NAS switch, port, and `FailureReason`**. Identity fields in `LENS_ROW_EXPANSION_ONLY_FIELDS.network_access` (`user`, `user_name`, `user-name`, `src_user_name`, `x_user`, `username`, `originalusername`, `admin`, `adminname`, `portaluser`, `src_mac`, `src_ip`) and `calling_station_id` are never projected in Overview/Matrix SPL (`buildAllowedFieldsClause("network_access", ...)` without `includeRowExpansion`) and never rendered in Overview/Matrix cells.
- **Opt-In Single-Row Expansion:** After selecting one row in the Detail Drawer, operators with index access can explicitly click **Expand row identity** to run a bounded (`head 33`) query with `includeRowExpansion: true` for that single NAS switch, port, and failure code.
- **Globally Forbidden Fields:** `src_user` (present in Catalyst TA `EVAL-src_user`), `dest_user`, `_raw`, `cookie`, `form_data`, `uri_query`, `login`, `password`, and `authorization` are blocked globally and are **never** projected even during single-row expansion.

## 3. Profile Configuration (`adm_protocol_profiles`)

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "network-access-campus",
      "source": "protocol_network_access",
      "lens": "network_access",
      "scope": "prod:campus",
      "index": "netauth",
      "observer": "sc4s-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "auto",
        "failWarnCount": 1
      }
    }
  ]
}
```

### Supported `extra` Keys (`validateNetworkAccessExtra`)

- `sourceKind`: `"auto" | "ise_syslog" | "ise_monitoring"` (default `"auto"`). `"auto"` runs `ise_syslog` (`cisco:ise:syslog`) and `ise_monitoring` (`cisco:ise:monitoring` / `cisco:ise:pxgrid`) as parallel bounded searches.
- `failWarnCount`: integer `1..100000` (default `1`). Unknown keys are rejected fail-closed.

## 4. Verification Checklist

1. Confirm SC4S `netauth` (or Catalyst TA `cisco:ise:syslog`) events are arriving in the target ISE index:
   ```spl
   search `adm_index_ise` sourcetype="cisco:ise:syslog" (MESSAGE_CODE IN ("5200","5400","5411","12508","12514","12516"))
   | head 25
   | table _time host Device_IP_Address NetworkDeviceName NAS_Port_Id MESSAGE_CODE FailureReason AuthenticationMethod EapAuthentication
   ```
2. Verify `adm_protocol_profiles` has a `network_access` profile whose `index` matches the ISE index and whose `[validFrom, validUntil]` covers the investigation window.
3. Click **Investigate** on the **Network Access (ISE)** lens; confirm Overview/Matrix render NAS × Reason posture without user or MAC identifiers, and verify **Expand row identity** loads single-row identities only on explicit click.
4. Confirm `blocked`, `unavailable`, or capped zero-row searches report `Unknown` (never `None observed`).
