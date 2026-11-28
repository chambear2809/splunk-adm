# Cisco FMC Access Control Policy Intent (`cisco:sfw:policy`)

This guide explains how Application Atlas models Cisco Secure Firewall Management Center (FMC) Access Control Policy snapshots (`cisco:sfw:policy`) in `frontend/src/segmentation/fmcPolicy/` to flag shadowed rules, unhit rules, overly broad `Any` rules, and pre-migration wave blockers.

> **UI & Search Wiring Status:** `buildFmcPolicySearch()`, `parseFmcPolicyRows()`, `conversationsFromMovePlan()`, and `evaluateFmcRuleCoverage()` are **library/lab-verified only** and are **not yet wired to live app search dispatch**. `PolicyWorkbench` accepts an optional `fmcPolicyRules` prop to render a policy-intent summary when passed programmatically, but no production app page currently populates `fmcPolicyRules` or invokes `buildFmcPolicySearch()`, and Move Groups does not yet render FMC wave blockers in the UI.

## Honest Evidence Boundary: Configured Intent vs. Runtime Enforcement

FMC policy snapshots (`cisco:sfw:policy`) represent **configured intent only**. They **never** prove packet forwarding, packet drops, policy deployment success on FTD devices, or observed runtime enforcement.

- **Configured intent (`cisco:sfw:policy`):** Collected via the Cisco Security Cloud Add-on (`3.7.2`) FMC API modular input (`sbg_sfw_api_input`).
- **Observed runtime enforcement (`cisco:sfw:estreamer`):** Collected separately via the FTD eStreamer connection input (`sbg_fw_estreamer_input`); see [Firewall and security team (Cisco FTD / FMC)](firewall-security.md).

Atlas keeps these two sourcetypes strictly separate. Zero hits against a rule in `evaluateFmcRuleCoverage()` does not prove the rule is unused outside the inspected scope or time window, and a matching `ALLOW` rule in `cisco:sfw:policy` does not prove traffic was forwarded.

## Collector Behavior and `| delete` Caveats (`sbg_sfw_api_input`)

In Cisco Security Cloud Add-on for Splunk `3.7.2` (`default/inputs.conf` and `bin/CiscoSecurityCloud/fmc_api/collect_events.py`):

- **`sbg_sfw_api_input`** defaults to `sourcetype = cisco:sfw:policy`, `index = cisco_sfw_api`, `interval = 300`.
- **Pre-fetch `| delete`:** Before querying FMC `/api/fmc_config/v1/domain/{domain_uuid}/policy/{accesspolicies,intrusionpolicies,filepolicies}`, the collector runs `search index=... source=... type=AccessPolicy | delete`. A failed or partial refresh can remove prior events before replacements arrive, so `cisco:sfw:policy` is **not an immutable archive** or audit log; see [FMC and FTD evidence](../change-correlation/sources/fmc.md).
- **Arrival `_time`:** `collect_events.py` writes `smi.Event` without an explicit event timestamp, so Splunk assigns `_time` from data arrival time.
- **No `props.conf` stanza:** Cisco Security Cloud `3.7.2` defines `[cisco:sfw:estreamer]` in `default/props.conf` but defines no extraction stanza for `cisco:sfw:policy`. Atlas runs `| head <maxRows+1> | spath | eval ... | table <allowlist>` with `_raw` and sensitive fields excluded (reducing URL and user/ISE identity conditions to boolean presence flags).

## Fail-Closed Index & Schema Qualification Gates

Both `adm_index_fmc_policy` and `adm_fmc_policy_schema_qualified` in `splunk_app/splunk_adm/default/macros.conf` ship **fail-closed**:

```ini
[adm_index_fmc_policy]
definition = index=unconfigured_optional

[adm_fmc_policy_schema_qualified]
definition = 0
```

1. **Index configuration:** Set `adm_index_fmc_policy` in `local/macros.conf` to your reviewed literal index (for example `index=cisco_sfw_api`). `buildFmcPolicySearch()` rejects `unconfigured_optional`, wildcard indexes, and invalid names, and quotes every index using `literal()`.
2. **Authority mapping (`adm_observer_scope`):** Register the FMC host (`observer_kind = "fmc"`, `mapping_status = "mapped"`) in `adm_observer_scope` for its routing scope.
3. **Schema qualification (`adm_fmc_policy_schema_qualified`):** Cisco Security Cloud `3.7.2` fetches `/policy/accesspolicies/{id}`, and no live FMC rule response has been qualified in Atlas yet. Inspect a sanitized sample from your target FMC release to verify `policy_name`, `rule_name`, `rule_index`, `action`, and network/port fields before setting `adm_fmc_policy_schema_qualified = 1`.

## Library Evaluation Model (`evaluateFmcRuleCoverage`)

- **Three-valued endpoint placement (`inside` / `outside` / `unknown`):** Matching `Match` semantics in `frontend/src/segmentation/model.ts`, endpoints with unresolved identity, empty addresses, mixed inside/outside addresses, unexpanded FMC named network/port objects, or missing conversation zones against zone-scoped rules remain `unknown` and are never silently placed.
- **Fail-closed unmodelled match conditions:** `buildFmcPolicySearch()` projects non-sensitive condition metadata (`applications`, `vlanTags`, `timeRangeObjects`, `sourcePorts`, Security Group Tags / `sgt`, and `unmodelled_conditions`) and reduces sensitive URL and user/ISE identity fields (`urls`, `users`, `sourceUsers`, `destinationUsers`, `iseAttributes`) in SPL via `| eval` into boolean presence flags (`adm_has_url_condition`, `adm_has_user_condition`) without projecting raw URLs or user identifiers. When a rule carries any unmodelled condition (`unmodelledConditions`), a matching 5-tuple/zone evaluates to `unknown` (`unknown_placement`) naming the unmodelled condition(s), never `allow_intent`, and the rule never shadows later rules. Intrusion (`ipsPolicy`) and file (`filePolicy`) policies on a rule do not alter packet-match criteria and are not treated as unmodelled conditions.
- **Unknown and missing actions vs. `MONITOR`:** `MONITOR` rules log without terminating and do not shadow later rules. Rules with `other` or missing actions (`rawAction = "MISSING"`, with a parser warning and `actionReason`) fail closed on `inside` or `unknown` matches (`unknown_placement`) instead of falling through to later `ALLOW` rules.
- **Address-family-scoped `Any`:** `any-ipv4` / `0.0.0.0/0` (IPv4-only) and `any-ipv6` / `::/0` (IPv6-only) are kept distinct from universal `any`. An opposite-family address evaluates to `outside`, and shadow coverage respects address family (`any-ipv4` never shadows `any-ipv6` or universal `any`).
- **Rule order and snapshot deduplication:** Flat rows missing `rule_index` / `ruleIndex` are marked `unordered`; any conversation evaluation for a policy containing unordered rules fails closed to `unknown_placement` and suppresses shadowing within that policy. Nested `rules[]` and flattened `rules{}.*` multivalue arrays are both supported (misaligned `rules{}.*` array lengths fail closed and reject the event with a reason). Duplicate snapshots are deduplicated per `(authority, policyId)` by event time and by `ruleId`, surfacing a warning when differing snapshots appeared in the window.
- **Independent per-policy evaluation:** Rules are evaluated top-down by `ruleIndex` **within each `policyId` independently** (or for a caller-selected `policyId`); terminating matches never skip unrelated policies and `ruleIndex` values are never compared across policies. Flags conflicting actions (such as an earlier `BLOCK` shadowing a later `ALLOW`). `PolicyWorkbench` reports `Unknown placement` alongside allow/deny/no-matching-rule and labels multi-policy totals as per-policy evaluations (with an optional single-policy scope selector).
- **Unhit rules:** Reports enabled rules that received zero definite conversation hits in the evaluated window, noting whether the rule is shadowed or had `unknown` candidate conversations.
- **Overly broad `Any` rules:** Flags enabled rules using `Any`, `any-ipv4`, `any-ipv6`, `0.0.0.0/0`, or `::/0` as source, destination, or both.
- **Pre-migration wave blockers:** Given Move Group conversations (`conversationsFromMovePlan()`), flags cross-group conversations that hit a configured `BLOCK` intent (`intent_deny`), match no configured allow rule (`no_permit_intent`), depend on an overly broad `Any` permit (`broad_permit_masking`), or cannot be placed (`unknown_placement`).
