# Operator Guide: Blocked Traffic & Drops (`drops`)

Status: **Staged**

The **Blocked Traffic & Drops** lens answers *"why can't A reach B?"* across heterogeneous enforcement points while preserving every source's **native** rule, policy, layer, contract, verdict, or drop reason without conflating vendor policy semantics.

## 1. Supported Data Sources

| Enforcer Label | Sourcetype(s) | Collector / TA | Qualification | Native Fields Projected |
| --- | --- | --- | --- | --- |
| **FTD** | `cisco:sfw:estreamer` | Cisco Security Cloud (`7404`, `sbg_fw_estreamer_input`) | **Qualified** (live verified) | `AC_RuleAction` (`Block`, `Block with reset`, `Drop`, `Reset`), `AccessControlRuleName`, `InitiatorIP`/`Port`, `ResponderIP`/`Port`, `Protocol`, `Device`, `DeviceIP`, `IngressZone`, `EgressZone`, `Application`, packet/byte counts. |
| **Hubble** | `cilium:hubble:flow` | Cilium Hubble static exporter + OTel filelog receiver | **Qualified** | `flow.verdict="DROPPED"`, `drop_reason_desc` (e.g., `POLICY_DENIED`), `drop_reason`, `src_ip`/`dest_ip`, `src_port`/`dest_port`, `src_namespace`/`src_pod`, `dest_namespace`/`dest_pod`, `node`. |
| **Nexus Dashboard** | `cisco:dc:nd:flows` | Cisco DC Networking (`7777`, `cisco_dc_nd_collector`) | **Qualified** | `srcIp`, `dstIp`, `srcPort`, `dstPort`, `protocolName`, `dropPktCount`, `dropReasons`, `fabricName`, `nd_host`, `node`. |
| **ACI** | `cisco:dc:aci:class` (`acllogDropL3Pkt`), `cisco:dc:aci:syslog` | Cisco DC Networking (`7777`) or SC4S | **Qualified** | `src_ip`/`srcIp`, `dest_ip`/`dstIp`, `src_port`/`srcPort`, `dest_port`/`dstPort`, `protocol`, `drop_reason`, `contract_name`, `tenant`, `vrf`, `dn`, `descr`, `node`, `device`, `pktLen` (`bytes`). |
| **Juniper SRX** | `juniper:junos:firewall`, `juniper:junos:firewall:structured`, `netscreen:firewall` | Splunk Add-on for Juniper (`2847`, v1.7.0) or SC4S | **UNQUALIFIED** (pending TA archive) | `action` (`deny`, `drop`, `reject`, `block`, `RT_FLOW_SESSION_DENY`), `policy_name`, `rule_name`, `reason`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`. |
| **Check Point** | `cp_log`, `cp_log:syslog`, `checkpoint:firewall`, `checkpoint:syslog` | CCX Unified Splunk Add-on for Checkpoint (`5402`, v2.1.3) or Log Exporter / SC4S | **UNQUALIFIED** (pending TA archive) | `action` (`Drop`, `Reject`, `Block`, `deny`), `rule_name`, `policy_name`, `layer_name`, `layer_uuid`, `src_zone`, `dest_zone`, `reason`, `packets`, `bytes`, `device`. |
| **VMware NSX DFW** | `vmware:nsx:dfw`, `vmware:nsx:firewall`, `vmware:nsx:syslog`, `nsx:dfw` | VMware NSX add-on (`6805`, v1.0.5) | **UNQUALIFIED** (pending TA archive) | `action`/`verdict` (`DROP`, `DENY`, `REJECT`), `dfw_rule_id`, `rule_name`, `policy_name`, `zone`, `vni`, `reason`, `packets`, `bytes`, `device`. |
| **PAN-OS** | `pan:traffic` | Splunk Add-on for Palo Alto Networks (`7523`, v4.0.0; legacy `2757`) or SC4S | **UNQUALIFIED** (TA `7523` pending archive) | `vendor_action`/`action` (`deny`, `drop`, `reset-both`, `reset-client`, `reset-server`), `rule_name`, `reason`, `subtype`, `vsys`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`. |
| **FortiGate** | `fortigate_traffic`, `fgt_traffic` | Fortinet FortiGate Add-On (`2846`, v1.6.10) or SC4S | **UNQUALIFIED** (pending TA archive) | `action="deny"` only (excludes `accept`, `close`, `timeout`, `client-rst`, `server-rst`), `policy_name`, `logid`, `logdesc`, `subtype`, `vd`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`. |
| **Cloudflare** | `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:json`, `cloudflare:http` | Cloudflare App for Splunk (`4501`, v2.3.1) / Logpush | **UNQUALIFIED** (pending TA archive) | `waf_action`/`WAFAction` (`block`, `drop`, `challenge`, `managed_challenge`, `jschallenge`, `interactive_challenge`, `deny`), `rule_name` (`WAFRuleID`), `reason`, `zone` (`ZoneName`/`cdn_colo`), `bytes`, `device`. Never projects `http_url`. |
| **Cisco Multicloud Defense** | `cisco:multicloud:defense:*`, `cisco:multicloud:defense` | Cisco Security Cloud (`7404`, v3.7.2) | **Props extracted** (live drops feed unverified) | `vendor_action`/`action` (`DENY`, `blocked`, `drop`), `rule_name` (`signature`/`signature_id`), `reason` (`category`/`statusText`), `src_zone` (`availabilityZone`), `device` (`gatewayName`/`dvc`), `packets`, `bytes`. |
| **Firewall** | `aws:cloudwatchlogs:vpcflow`, `mscs:vnet:flow`, `google:gcp:compute:vpc_flows`, or custom CIM Network Traffic | Cloud vendor TAs / custom firewall TAs | Staged (synthetic fixture-verified) | `src_ip`, `dest_ip`, `src_port`, `dest_port`, `transport`, `action` (`block`, `deny`, `drop`, `reject`, `reset`), `reason`, `rule_name`, `acl_name`, `policy_name`, `packets`, `bytes`, `device`, `exporter_ip`. |

## 2. Collector Setup

### Cisco Secure Firewall (FTD eStreamer)

1. Configure the **Cisco Security Cloud** app's FTD eStreamer input (`sbg_fw_estreamer_input`) against FMC and route to `cisco_secure_fw` (the TA default).
2. Ensure `ConnectionEvent` logging is enabled on Access Control Policy rules that `Block`, `Block with reset`, or `Drop` traffic.

### Cilium Hubble

1. Enable Hubble static export (`/var/run/cilium/hubble/events.log`) and ship via the OTel agent `logsCollection.extraFileLogs` pipeline with `sourcetype="cilium:hubble:flow"` into `cilium_hubble`.
2. Ensure drop events (`flow.verdict="DROPPED"`) are not filtered out at the Cilium exporter.

### Cisco Nexus Dashboard & ACI ACL Drops

1. In **Cisco DC Networking** (`cisco_dc_networking_app_for_splunk`), enable the `cisco:dc:nd:flows` input and the `classInfo_fvRsCEpToPathEp` input (`acllogDropL3Pkt`) into `cisco_dc`.
2. On APIC contracts where explicit deny visibility is required, enable `directives=log` on the deny subject (`vzRsSubjFiltAtt`). Note that APIC leaf buffers re-report `acllogDropL3Pkt` across 5-minute polls; Atlas deduplicates identical record DNs client-side.

### Multi-Vendor Firewalls, DFW & Edge WAF (UNQUALIFIED TAs)

Each vendor runs an **isolated** search and retains its native action vocabulary and enforcer label without cross-vendor joins or conflation into generic `Firewall`:

- **Juniper SRX (`2847`, UNQUALIFIED):** Install **Splunk Add-on for Juniper** (`2847`) or route via **SC4S** (`juniper:junos:firewall`, `juniper:junos:firewall:structured`, `netscreen:firewall`). Only deny/drop/reject actions (`RT_FLOW_SESSION_DENY`) are matched; PAN `reset-*` tokens are excluded.
- **Check Point (`5402`, UNQUALIFIED):** Install **CCX Unified Splunk Add-on for Checkpoint** (`5402`) or Check Point Log Exporter (`cp_log`, `cp_log:syslog`). Preserves native `layer_name`, `layer_uuid`, `rule_name`, and `Drop`/`Reject`/`Block` actions.
- **VMware NSX DFW (`6805`, UNQUALIFIED):** Install **VMware NSX add-on** (`6805`) for DFW deny/drop events (`vmware:nsx:dfw`, `vmware:nsx:firewall`, `vmware:nsx:syslog`, `nsx:dfw`). Isolated from `stream:netflow` (`vmware_nsx_ipfix`). Preserves `dfw_rule_id`, `rule_name`, `policy_name`, and `vni`.
- **PAN-OS v4 (`7523`, UNQUALIFIED):** Install **Splunk Add-on for Palo Alto Networks** (`7523` v4.0.0; or legacy `2757`) on the search head for `pan:traffic` (`vendor_action` / `action`). Matches `deny`, `drop`, `reset-both`, `reset-client`, `reset-server` only and preserves `vsys`, `subtype`, `src_zone`, and `dest_zone`.
- **FortiGate (`2846`, UNQUALIFIED):** Install **Fortinet FortiGate Add-On for Splunk** (`2846`) or route via SC4S (`fortigate_traffic` / `fgt_traffic`). Matches `action="deny"` strictly (never `accept`, `close`, `timeout`, `client-rst`, or `server-rst`), preserves `vd`, `logid`, `logdesc`, and never projects `msg`.
- **Cloudflare WAF (`4501`, UNQUALIFIED):** Route Logpush / **Cloudflare App for Splunk** (`4501`) WAF events (`cloudflare:waf`, `cloudflare:firewall`, `cloudflare:json`, `cloudflare:http`). Matches `block`, `drop`, `challenge`, `managed_challenge`, `jschallenge`, `interactive_challenge`, `deny`. Never selects or projects `http_url`, `url`, `uri_query`, or request URIs.
- **Cisco Multicloud Defense (`7404`, Cisco Security Cloud `3.7.2`):** Enable `cisco:multicloud:defense:*` inputs in Cisco Security Cloud. Maps `mcd_action`/`vendor_action`/`action` (`DENY`, `blocked`, `drop`) and `mcd_rule`/`signature` onto allowlisted `drops` fields (`verdict`, `action`, `rule_name`, `reason`, `src_zone`, `device`, `vendor`) via `eval`.
- **Cloud Flow Logs & Generic Firewalls (`firewall`):** Route `aws:cloudwatchlogs:vpcflow`, `mscs:vnet:flow`, and `google:gcp:compute:vpc_flows` via their Splunk Add-ons. In `auto` mode, the generic `firewall` search excludes all dedicated vendor sourcetypes so they are never double-counted under `Firewall`.

## 3. Profile Configuration (`adm_protocol_profiles`)

Configure one or more `drops` profiles per scope in `adm_protocol_profiles`. Operators with many independent indexes or high event volumes should configure explicit per-vendor `sourceKind` profiles rather than relying on `auto`:

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "drops-ftd-prod",
      "source": "protocol_drops",
      "lens": "drops",
      "scope": "prod:dc1",
      "index": "cisco_secure_fw",
      "observer": "ftd-edge",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "ftd",
        "dropWarnCount": 1
      }
    },
    {
      "id": "drops-hubble-prod",
      "source": "protocol_drops",
      "lens": "drops",
      "scope": "prod:dc1",
      "index": "cilium_hubble",
      "observer": "prod-k8s",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "hubble"
      }
    },
    {
      "id": "drops-pan-prod",
      "source": "protocol_drops",
      "lens": "drops",
      "scope": "prod:dc1",
      "index": "pan",
      "observer": "pa-fw-01",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "panos",
        "sourcetype": "pan:traffic",
        "dropWarnCount": 1
      }
    },
    {
      "id": "drops-mcd-edge",
      "source": "protocol_drops",
      "lens": "drops",
      "scope": "prod:dc1",
      "index": "cisco_security",
      "observer": "mcd-gw-us-east-1",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "mcd",
        "dropWarnCount": 1
      }
    }
  ]
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Values |
| --- | --- | --- | --- |
| `sourceKind` | enum string | `"auto"` | `"ftd"`, `"hubble"`, `"nd"`, `"aci"`, `"firewall"`, `"juniper_srx"`, `"checkpoint"`, `"nsx_dfw"`, `"panos"`, `"fortigate"`, `"cloudflare_waf"`, `"mcd"`, `"auto"` |
| `sourcetype` | string | omitted | Optional sourcetype selector (`^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$`) |
| `dropWarnCount` | integer | `1` | `1` – `1000000` |

Unknown keys or out-of-range values fail closed at profile validation time.

## 4. Field Grounding & Security Boundaries

- **Server-side bounding & projection:** Every search emits `| head <maxRows + 1>` before `| table <allowlisted fields>` (with `| spath` after `| head` for Hubble JSON and Nexus Dashboard `stats{}` arrays), dropping `_raw` at the indexers.
- **Unquoted dotted search predicates:** Hubble base searches use unquoted `flow.verdict="DROPPED"` predicates so Splunk JSON field matching functions accurately.
- **Truthful absence vs. coverage:** Zero observed drops reports **None observed** (`"No drops observed in configured sources."`) and never claims traffic was delivered. Capped-empty or blocked searches (`rows.length === 0 && capped` or `blocked`) report **Unknown / Partial / Blocked** instead of **None observed**. Missing service/port or packet counters render **Not covered** rather than `"—"` or `0`.
- **Sensitive fields:** Global `FORBIDDEN_SENSITIVE_FIELDS` (`_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `src_content`, `dest_content`, `src_user`, `dest_user`), `http_url`/`url`, FortiGate `msg`, NAT user identities, and row-expansion user identifiers are never projected.

## 5. Verification Checklist

1. Confirm drop events exist in the target index (`index=cisco_secure_fw sourcetype="cisco:sfw:estreamer" AC_RuleAction="*Block*" | head 5 | table _time Device InitiatorIP ResponderIP ResponderPort AC_RuleAction AccessControlRuleName`).
2. Open **Application Atlas → Protocols → Blocked Traffic & Drops**, choose scope and UTC window, and click **Investigate**.
3. Verify each source displays its native enforcer (`FTD`, `Hubble`, `Nexus Dashboard`, `ACI`, `Juniper SRX`, `Check Point`, `VMware NSX DFW`, `PAN-OS`, `FortiGate`, `Cloudflare`, `Cisco Multicloud Defense`, `Firewall`) and native policy/rule/layer/reason, `HeatMatrix` shows `Source × Destination` drops, and clicking a row opens the detail drawer with a bounded raw-events Splunk link.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (FTD, ND)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** `44 of 44` blocked flows attributed (`FTD Block`, `243` drop events, `1.2k` dropped packets) from live `cisco:sfw:estreamer` (`fmcv01.pseudo.co`). Nexus Dashboard `stats{}.dropPktCount>0` brace-field SPL is also lab-verified (`tests/splunk/test_protocol_lenses.py::test_drops_nd_brace_field_search_returns_only_drop_rows`).
- **Unverified feeds:** `juniper_srx` (`2847`), `checkpoint` (`5402`), `nsx_dfw` (`6805`), `panos` (`7523`), `fortigate` (`2846`), `cloudflare_waf` (`4501`), and `mcd` (`7404` drops) remain synthetic fixture-verified only pending live feed qualification.
