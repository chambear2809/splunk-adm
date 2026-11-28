# `drops` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/drops/` are grounded in `fixtures/raw/FIELDS.md`, `fixtures/raw-aci/FIELDS.md`, `LENS_FIELD_ALLOWLISTS.drops` (`frontend/src/protocols/shared/fields.ts`), `frontend/src/ecosystem/firewallTrafficEvidence.ts`, `research/package-manifest.json`, and the extracted vendor TAs (`cisco-dc-networking_2010`, Cisco Security Cloud `3.7.2`, Cilium `flow.proto`).

## `ftd_drops.ndjson` (`cisco:sfw:estreamer` — Qualified)

Grounded in `fixtures/raw/FIELDS.md` (`cisco:sfw:estreamer`) and Cisco FMC ConnectionEvent field definitions (`HeaderFieldSet`, `ConnectionKeySet`, `DetailFieldSet`, `Device`, `DeviceIP`, `AccessControlRuleName`):

| Field | Grounding | Meaning in `drops` |
| --- | --- | --- |
| `_time` | `FirstPacketSecond` (epoch seconds) | Event timestamp |
| `host`, `Device`, `DeviceIP` | `cisco:sfw:estreamer` `props.conf` | Reporting FMC / FTD device identity |
| `sourcetype` | `cisco:sfw:estreamer` | Cisco Secure Firewall eStreamer sourcetype |
| `InitiatorIP`, `InitiatorPort` | `ConnectionKeySet` | Client/initiator source IP and port |
| `ResponderIP`, `ResponderPort` | `ConnectionKeySet` | Server/responder destination IP and port |
| `Protocol` | `ConnectionKeySet` | IP transport (`TCP`, `UDP`) |
| `AC_RuleAction` | `DetailFieldSet` | Native FTD verdict (`Block`, `Block with reset`, `Drop`, `Reset`; `Allow` excluded) |
| `AccessControlRuleName` | `DetailFieldSet` | Native FTD access control policy rule name |
| `IngressZone`, `EgressZone` | `DetailFieldSet` | Security zone pair |
| `Application` | `DetailFieldSet` | Detected application protocol |
| `InitiatorBytes`, `ResponderBytes`, `InitiatorPackets`, `ResponderPackets` | `DetailFieldSet` | Byte and packet counters |

## `hubble_drops.ndjson` (`cilium:hubble:flow` — Qualified)

Grounded in `fixtures/raw-aci/FIELDS.md` (`cilium:hubble:flow`, Cilium `flow.proto` protojson `UseProtoNames: true`) and `tests/splunk/test_live_scenario_gaps.py`:

| Field | Grounding | Meaning in `drops` |
| --- | --- | --- |
| `_time` | `flow.time` / envelope `time` | Observation timestamp |
| `host`, `node_name`, `flow.node_name` | `<cluster>/<node>` | Observing Kubernetes / Cilium node |
| `sourcetype` | `cilium:hubble:flow` | Hubble flow export sourcetype |
| `flow.verdict` | `"DROPPED"` (`"FORWARDED"` ignored) | Native Cilium verdict; `buildDropsHubbleSearch` filters `flow.verdict="DROPPED"` (unquoted dotted field) before `\| head` and `\| spath` |
| `flow.drop_reason`, `flow.drop_reason_desc` | Cilium drop reason enum (e.g. `133`, `POLICY_DENIED`) | Projected via `\| spath` into allowlisted `drop_reason` and `drop_reason_desc` |
| `flow.IP.source`, `flow.IP.destination` | `flow.IP` | Projected into `src_ip` and `dest_ip` |
| `flow.l4.TCP` / `flow.l4.UDP` | `source_port`, `destination_port` | Projected into `src_port`, `dest_port`, and `transport` |
| `flow.source`, `flow.destination` | `namespace`, `pod_name` | Projected into `src_namespace`, `src_pod`, `dest_namespace`, `dest_pod` |

## `nd_aci_drops.ndjson` (`cisco:dc:nd:flows`, `cisco:dc:aci:class`, `cisco:dc:aci:syslog` — Qualified)

- **Nexus Dashboard (`cisco:dc:nd:flows`)**: Grounded in `research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/data/ui/views/nd_flow_overview.xml` and `fixtures/raw/nd_flows.ndjson`. Extracts `srcIp`, `dstIp`, `srcPort`, `dstPort`, `protocolName`, `fabricName`, `nd_host`, `stats{}.dropPktCount`, `stats{}.dropReasons{}`, and `stats{}.nodeNames{}` via `| spath` after `| head`. Flows with `dropPktCount > 0` and empty `dropReasons` surface as unattributed drops.
- **ACI (`cisco:dc:aci:class` `acllogDropL3Pkt` and `cisco:dc:aci:syslog`)**: Grounded in `fixtures/raw-aci/aci_class.ndjson` and `splunk_app/splunk_adm/default/macros.conf` (`adm_flows_acllog`). Normalizes `srcIp`/`src_ip`, `dstIp`/`dest_ip`, `srcPort`/`src_port`, `dstPort`/`dest_port`, `protocol`, `dn`, `drop_reason`, `contract_name`, `tenant`, `vrf`, `node`, `device`, `descr`, and `pktLen` (`bytes`). Duplicate `acllogDropL3Pkt` DNs re-reported across 5-minute APIC polls are deduplicated client-side so a single logged drop is counted once.

## Multi-Vendor Firewall & Edge WAF Feeds (UNQUALIFIED Pending TA Extraction / Live Feed Verification)

Per `research/package-manifest.json`, the following add-ons are **`pending_authenticated_download`** and have **not** been extracted under `research/extracted/`:

- **Splunkbase `2847`** (`Splunk Add-on for Juniper`, target `1.7.0`) — https://splunkbase.splunk.com/app/2847 — **UNQUALIFIED**
- **Splunkbase `5402`** (`CCX Unified Splunk Add-on for Checkpoint`, target `2.1.3`) — https://splunkbase.splunk.com/app/5402 — **UNQUALIFIED**
- **Splunkbase `6805`** (`VMware NSX add-on`, target `1.0.5`) — https://splunkbase.splunk.com/app/6805 — **UNQUALIFIED**
- **Splunkbase `7523`** (`Splunk Add-on for Palo Alto Networks`, target `4.0.0`) — https://splunkbase.splunk.com/app/7523 — **UNQUALIFIED**
- **Splunkbase `2846`** (`Fortinet FortiGate Add-On for Splunk`, target `1.6.10`) — https://splunkbase.splunk.com/app/2846 — **UNQUALIFIED**
- **Splunkbase `4501`** (`Cloudflare App for Splunk`, target `2.3.1`) — https://splunkbase.splunk.com/app/4501 — **UNQUALIFIED**

All builders fail closed to `LENS_FIELD_ALLOWLISTS.drops`, map vendor keys onto allowlisted `drops` fields after `| head`, preserve each vendor's native action vocabulary, and never merge or conflate vendors into generic `"Firewall"`.

### `juniper_srx_drops.ndjson` (`2847` — UNQUALIFIED)

- **Sourcetypes:** `juniper:junos:firewall`, `juniper:junos:firewall:structured`, `netscreen:firewall`.
- **Actions:** `deny`, `drop`, `reject`, `block` (and `RT_FLOW_SESSION_DENY`); `allow` / `permit` ignored.
- **Projected allowlisted fields:** `src_ip`, `dest_ip`, `src_port`, `dest_port`, `transport`, `protocol`, `action`, `reason`, `drop_reason`, `policy_name`, `rule_name`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`.

### `checkpoint_drops.ndjson` (`5402` — UNQUALIFIED)

- **Pinned sourcetypes:** `cp_log`, `cp_log:syslog`, `checkpoint:firewall`, `checkpoint:syslog` (`cp_log` / `cp_log:syslog` aligned with repo `checkpoint_log_exporter` pack; `5402` TA sourcetypes unverified pending archive extraction).
- **Actions:** `Drop`, `Reject`, `Block` (`drop`, `reject`, `block`, `deny`); `Accept` / `Allow` ignored.
- **Projected allowlisted fields:** `src_ip`, `dest_ip`, `src_port`, `dest_port`, `transport`, `protocol`, `action`, `reason`, `drop_reason`, `rule_name`, `policy_name`, `layer_name`, `layer_uuid`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`.

### `nsx_dfw_drops.ndjson` (`6805` — UNQUALIFIED)

- **Pinned sourcetypes:** `vmware:nsx:dfw`, `vmware:nsx:firewall`, `vmware:nsx:syslog`, `nsx:dfw` (strictly isolated from `stream:netflow` `vmware_nsx_ipfix`).
- **Actions:** `DROP`, `DENY`, `REJECT`; `PASS` / `ALLOW` ignored.
- **Projected allowlisted fields:** `src_ip`, `dest_ip`, `src_port`, `dest_port`, `transport`, `protocol`, `action`, `verdict`, `reason`, `drop_reason`, `dfw_rule_id`, `rule_name`, `policy_name`, `zone`, `vni`, `packets`, `bytes`, `device`.

### `panos_fortigate_drops.ndjson` (`7523` v4.0 & `2846` v1.6.10 — UNQUALIFIED)

- **PAN-OS (`pan:traffic`, `7523` — UNQUALIFIED):** Accepts strictly PAN-OS deny/drop actions (`deny`, `drop`, `reset-both`, `reset-client`, `reset-server`) via `vendor_action` / `action`. Excludes `allow`. Projects `vsys`, `subtype`, `rule_name`, `reason`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`.
- **FortiGate (`fortigate_traffic`, `fgt_traffic`, `2846` — UNQUALIFIED):** Accepts strictly FortiGate `action="deny"` (never `accept`, `close`, `timeout`, `client-rst`, `server-rst`, or PAN `reset-*`). Projects `logid`, `logdesc`, `subtype`, `policy_name`, `rule_name`, `vd`, `src_zone`, `dest_zone`, `packets`, `bytes`, `device`. FortiGate `msg` is never projected.

### `cloudflare_mcd_drops.ndjson` (`4501` UNQUALIFIED; `7404` Cisco Security Cloud `3.7.2` Extracted)

- **Cloudflare WAF (`4501` — UNQUALIFIED):**
  - **Pinned sourcetypes:** `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:json`, `cloudflare:http` (matching `lb_health` and Logpush/Cloudflare App `4501`).
  - **Actions:** `WAFAction` / `waf_action` / `action` in `block`, `drop`, `challenge`, `managed_challenge`, `jschallenge`, `interactive_challenge`, `deny` (`allow` ignored).
  - **Projected allowlisted fields:** `src_ip`, `dest_ip`, `src_port`, `dest_port`, `transport`, `action`, `rule_name`, `reason`, `zone`, `bytes`, `device`. **`http_url`, `url`, `uri_query`, `ClientRequestURI`, and `ClientRequestUserAgent` are never selected or projected.**
- **Cisco Multicloud Defense (`cisco:multicloud:defense:*`, `7404` CiscoSecurityCloud `3.7.2`):**
  - **Extraction status:** Props/transforms grounded in `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/default/props.conf` (`vendor_action`, `action`, `signature`, `category`, `availabilityZone`, `gatewayName`, `dvc`, `egressDestIp`, `egressDestPort`, `ingressSrcPort`); live MCD drop feed in `drops` remains unverified in the lab.
  - **Mapping:** `mcd_action` / `vendor_action` / `action` and `mcd_rule` / `signature` / `signature_id` / `rule.id` are mapped via SPL `eval` onto allowlisted `drops` fields (`verdict`, `action`, `rule_name`, `reason`, `src_zone`, `device`, `vendor`) without projecting `mcd_action` or `mcd_rule` directly.

### Excluded Fields

`_raw`, `src_content`, `dest_content`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `passwd`, `authorization`, `raw_packet`, `payload`, `http_url`, `url`, `msg`, `user`, `src_user`, `dest_user`, `ssl_session_id`, and row-expansion user identifiers are never projected (`buildAllowedFieldsClause("drops", ...)` and `projectRowToLensAllowlist("drops", ...)`).
