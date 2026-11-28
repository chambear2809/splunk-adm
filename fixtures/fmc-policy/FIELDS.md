# Cisco FMC Policy Intent Fixture Provenance (`fixtures/fmc-policy/`)

**Qualification status:** **Unqualified** (`adm_fmc_policy_schema_qualified=0`). Every event in `fixtures/fmc-policy/fmc_access_policy.ndjson` is synthetic. None of the rule-level fields have been verified against a live readback from a deployed Cisco FMC / Cisco Security Cloud `sbg_sfw_api_input` feed.

All IPv4 addresses are RFC 5737 documentation space (`198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 lab space (`10.20.0.0/16`, `10.30.0.0/16`). Hostnames use `.example.invalid`.

## 1. Local Extracted TA Provenance (`CiscoSecurityCloud` 3.7.2)

Inspected static sources under `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/`:

| Artifact / Field | Local Provenance | Verified Behavior |
| --- | --- | --- |
| `sourcetype = cisco:sfw:policy`, `index = cisco_sfw_api`, `interval = 300`, stanza `[sbg_sfw_api_input]` | `default/inputs.conf:60-64` | Modular input defaults for FMC policy polling. |
| `policy/accesspolicies`, `policy/intrusionpolicies`, `policy/filepolicies`, `type = "AccessPolicy"`, `items`, `id`, `paging.next[0]` | `bin/CiscoSecurityCloud/fmc_api/collect_events.py:42-135` | Collector deletes existing events (`search index=... source=... type=AccessPolicy \| delete`) before fetching list + detail GETs and writing raw response JSON via `smi.Event(...)` without an explicit event timestamp. |
| No `[cisco:sfw:policy]` `props.conf` stanza | `default/props.conf` | Cisco Security Cloud 3.7.2 defines `[cisco:sfw:estreamer]` (`props.conf:985`), `[cisco:ftd:syslog]`, and `[cisco:asa]`, but defines **no** `props.conf` extraction stanza for `cisco:sfw:policy`. Search queries must apply `\| spath` or rely on search-time JSON projection. |

## 2. Primary Vendor & Atlas References

- [Cisco FMC 7.7.0 REST API Quick Start Guide — Objects in the REST API](https://www.cisco.com/c/en/us/td/docs/security/firepower/770/API/REST/secure_firewall_management_center_rest_api_quick_start_guide_770/Objects_In_The_REST_API.html)
- `docs/change-correlation/sources/fmc.md` (documents `sbg_sfw_api_input` `| delete`-before-fetch gap, receipt `_time`, and absence of a native child `accessrules` response sample in TA 3.7.2).
- `config/deployment-health.json` (`fmc_policy.requiredFields`: `policy_name`, `rule_name`, `action`).
- `splunk_app/splunk_adm/default/macros.conf` (`[adm_index_fmc_policy]` fail-closed to `index=unconfigured_optional`; `[adm_fmc_policy_schema_qualified]` defaulted to `0`).

## 3. Field-Level Provenance & Qualification Table

| Field(s) | Provenance Status | Role in Fixture / Adapter |
| --- | --- | --- |
| `sourcetype`, `source`, `host`, `_time`, `_indextime`, `index` | **TA-verified** (`inputs.conf`, `collect_events.py`) | Metadata envelope. `_time` is Splunk receipt time because `collect_events.py` omits `time=` on `smi.Event`. |
| `type` (`"AccessPolicy"`), `id` | **TA-verified** (`collect_events.py` delete filter & list detail path) | Identifies policy category and policy UUID. |
| `name`, `defaultAction.action`, `defaultAction.id`, `defaultAction.type`, `domain_uuid` | **FMC REST API documented / Unverified in live feed** | Policy display name, default action (`BLOCK`), and domain UUID. |
| `policy_id`, `policy_name`, `rule_id`, `rule_name`, `rule_index`, `section`, `enabled`, `action`, `source_zones`, `destination_zones`, `source_networks`, `destination_networks`, `destination_ports`, `protocol`, `log_begin`, `log_end`, `send_events_to_fmc` | **Unverified in live feed** (Atlas normalized rule projection & `deployment-health.json` `requiredFields`) | Represents Access Control Rule intent (`ALLOW`, `BLOCK`, `TRUST`, `MONITOR`), ordinal `rule_index` for top-down shadowing, and network/port selectors. Note: `sbg_sfw_api_input` in TA 3.7.2 fetches `/policy/accesspolicies/{id}`; whether child rules are embedded or exported by a separate normalized projection must be confirmed before setting `adm_fmc_policy_schema_qualified=1`. |

## 4. Honest Evidence Boundaries

- **Configured intent only:** `cisco:sfw:policy` records never prove packet forwarding, packet drops, or active deployment to FTD appliances. Runtime enforcement requires `cisco:sfw:estreamer` or FTD syslog.
- **Not an immutable archive:** Because `sbg_sfw_api_input` runs `| delete` before each poll, failed or partial polls can leave gaps, and successive refreshes cannot be treated as complete audit history.
- **Excluded sensitive fields:** `_raw`, credentials, tokens, cookies, SQL text, SNMP communities/varbinds, `http_url`, URL filter lists, and user-identity fields (`users`, `lastUser`, `src_user`, `dest_user`) are omitted from all fixtures and SPL `| table` allowlists.
