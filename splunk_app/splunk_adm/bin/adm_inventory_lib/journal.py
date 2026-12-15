"""Build and publish one revision of managed inventory decisions."""

import json

from adm_kv_lib.ledger import SLACK, RecordLedger, digest
from adm_kv_lib.store import MAX_SCAN_LIMIT, SplunkCollectionStore
from adm_settings_lib.rest import SplunkStore, content

from .reconcile import InventoryError, preview
from .search import APP, SplunkInventorySearch


_EXCEPTION_REASONS = {
    "assignment_evidence_stale": "stale_feed",
    "fresh_telemetry_missing": "absent_telemetry",
    "conflicting_assignments": "conflict",
    "manual_mapping_conflict": "conflict",
}


def _grant_binding(grant):
    """Return only non-secret grant identity fields for journal records."""
    return {
        key: grant[key]
        for key in (
            "authority",
            "producer",
            "scope",
            "observer_kind",
            "inventory_index",
            "inventory_source",
            "telemetry_index",
            "telemetry_source",
            "telemetry_issuer",
            "telemetry_observer_kind",
        )
        if isinstance(grant.get(key), str) and grant[key]
    }


def _exception_state(grants, decisions, previous, now):
    bindings = {
        (
            grant.get("authority"),
            grant.get("producer"),
            grant.get("scope"),
            grant.get("observer_kind"),
        ): grant
        for grant in grants
    }
    grouped = {}
    for decision in decisions:
        reason = decision.get("reason")
        issue = _EXCEPTION_REASONS.get(reason)
        if not issue:
            continue
        row = decision.get("assignment") or {}
        binding = bindings.get(
            (
                row.get("authority"),
                row.get("producer"),
                row.get("scope"),
                row.get("observer_kind"),
            )
        )
        if binding is None:
            continue
        safe_binding = _grant_binding(binding)
        owner = (
            binding.get("owner")
            if isinstance(binding.get("owner"), str)
            else binding.get("producer")
        )
        identity = {"issue": issue, "owner": owner, "binding": safe_binding}
        issue_key = digest(identity)
        item = grouped.setdefault(
            issue_key,
            {
                "schema_version": 1,
                "issue_key": issue_key,
                "issue": issue,
                "owner": owner,
                "binding": safe_binding,
                "reason": reason,
                "assignments": [],
                "first_seen": now,
                "last_seen": now,
                "status": "open",
            },
        )
        assignment_id = row.get("assignment_id")
        if isinstance(assignment_id, str) and assignment_id not in item["assignments"]:
            item["assignments"].append(assignment_id)
    prior = {
        item.get("issue_key"): item
        for item in (previous or {}).get("exceptions", [])
        if isinstance(item, dict) and isinstance(item.get("issue_key"), str)
    }
    for key, item in grouped.items():
        old = prior.get(key)
        if old:
            item["first_seen"] = old.get("first_seen", now)
            if old.get("status") == "open":
                item["last_seen"] = old.get("last_seen", now)
    # Keep resolved issues in immutable journal state so a recovered feed does
    # not erase the audit trail, while active issues remain deduplicated.
    for key, old in prior.items():
        if old.get("status") == "resolved":
            grouped.setdefault(key, old)
            continue
        if key in grouped:
            continue
        resolved = dict(old)
        resolved["status"] = "resolved"
        resolved["resolved_at"] = now
        grouped[key] = resolved
    return sorted(grouped.values(), key=lambda item: item["issue_key"])


MAX_DECISION_RECORDS = MAX_SCAN_LIMIT - SLACK - 1


def _manual_mapping_snapshot(search, now):
    manual = search.request(
        "GET",
        APP + "/storage/collections/data/adm_observer_scope",
        query={"limit": 10001, "sort": "_key:1"},
    )
    if not isinstance(manual, list) or len(manual) >= 10001:
        raise InventoryError("Existing observer decisions could not be read completely")
    active = []
    for item in manual:
        if item.get("mapping_status") not in ("mapped", "verified"):
            continue
        if (item.get("valid_from") is None or float(item["valid_from"]) <= now) and (
            item.get("valid_end") is None or float(item["valid_end"]) > now
        ):
            active.append(item)
    return active


def evaluate(search, previous=None):
    grants = search.grants()
    rows, telemetry, capped, now = search.preview_inputs(grants=grants)
    if capped:
        raise InventoryError("Incomplete evidence. No decisions published.")
    max_age = int(search.macro("adm_observer_inventory_stale_after_seconds"))
    if not 1 <= max_age <= 86400:
        raise InventoryError("Invalid inventory freshness setting")
    previous_state = previous or {}
    prior = (
        previous_state.get("decisions", [])
        if previous_state.get("grant_revision") == digest(grants)
        else []
    )
    # Retain the last known revision through outages and out-of-order replay.
    # A previously revoked grant cannot contribute evidence to a new rule.
    allowed = {
        (g["authority"], g["producer"], g["scope"], g["observer_kind"]) for g in grants
    }
    for decision in prior:
        row = decision["assignment"]
        if (
            row["authority"],
            row["producer"],
            row["scope"],
            row["observer_kind"],
        ) in allowed:
            rows.append({"schema_version": 1, **row})
    if len(rows) > 20000:
        raise InventoryError("Inventory evidence exceeds the supported batch size")
    decisions = preview(
        rows,
        authorities={g["authority"] for g in grants},
        now=now,
        telemetry=telemetry,
        max_age_seconds=max_age,
    )
    previous_decisions = {
        digest(item.get("assignment", {})): item
        for item in prior
        if isinstance(item, dict) and isinstance(item.get("assignment"), dict)
    }
    manual = _manual_mapping_snapshot(search, now)
    manual_scopes = {}
    for item in manual:
        key = item["observer_kind"].lower(), item["observer"].lower()
        manual_scopes.setdefault(key, set()).add(item["scope"])
    for decision in decisions:
        row = decision["assignment"]
        existing = manual_scopes.get(
            (row["observer_kind"].lower(), row["observer"].lower()), set()
        )
        if existing - {row["scope"]}:
            decision.update(
                action="conflict", reason="manual_mapping_conflict", verified_until=None
            )
        old = previous_decisions.get(digest(row))
        if old and decision["action"] != "verify":
            last_verified = old.get("last_verified_until", old.get("verified_until"))
            if last_verified is not None:
                decision["last_verified_until"] = last_verified
        decision.pop("idempotency_key")
        decision["idempotency_key"] = digest(decision)
    if digest(_manual_mapping_snapshot(search, now)) != digest(manual):
        raise InventoryError("Existing observer decisions changed during evaluation")
    if search.grants() != grants:
        raise InventoryError("Authority grants changed during evaluation")
    return {
        "schema_version": 1,
        "grant_revision": digest(grants),
        "decisions": decisions,
        "exceptions": _exception_state(grants, decisions, previous_state, now),
    }, now


def publish(ledger, status, state, now):
    prior = status.get("payload") or {}
    if prior.get("state") == state:
        return "unchanged"
    document = {"state": state, "decision_time": now}
    if len(json.dumps(document).encode()) > 2_000_000:
        raise InventoryError("Decision history batch exceeds the storage limit")
    ledger.write(document, status["revision"], digest([status["revision"], state]))
    return "published"


def run_scheduled(token):
    search = SplunkInventorySearch(token)
    settings = SplunkStore(token)

    def installation_grant():
        return content(
            settings.request(
                "GET",
                APP + "/configs/conf-adm_settings/inventory_reconciliation",
                query={"output_mode": "json"},
            )
        )

    grant = installation_grant()
    if str(grant.get("enabled")) != "1":
        raise InventoryError("Automatic inventory decisions are disabled")
    namespace = settings.persistence()
    if grant.get("qualified_namespace") != namespace:
        raise InventoryError(
            "Inventory writer has no grant for this installed namespace"
        )
    actor = content(
        settings.request(
            "GET",
            "/services/authentication/current-context",
            query={"output_mode": "json"},
        )
    )
    if (
        not grant.get("writer")
        or actor.get("username") != grant["writer"]
        or "admin_all_objects" in actor.get("capabilities", [])
    ):
        raise InventoryError(
            "Inventory writer identity does not match the installation grant"
        )
    store = SplunkCollectionStore(token, "adm_inventory_decisions")
    if not store.allows_write("search"):
        raise InventoryError("The inventory writer cannot publish decisions")
    ledger = RecordLedger(store, "inventory", max_records=MAX_DECISION_RECORDS)
    status = ledger.read()
    state, now = evaluate(search, (status.get("payload") or {}).get("state"))
    if installation_grant() != grant or settings.persistence() != namespace:
        raise InventoryError("Installation grant changed during evaluation")
    return publish(ledger, status, state, now)
