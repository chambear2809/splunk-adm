"""Bounded, side-effect-free inventory reconciliation preview.

Automatic publication is intentionally disabled until the installed writer is
qualified. The evaluator is shared by the future scheduled writer.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, asdict
import re
from hashlib import sha256
import json
from typing import Any, Iterable, Mapping

SCHEMA_VERSION = 1
MAX_TIME = 253402300799
FIELDS = frozenset(
    {
        "schema_version",
        "authority",
        "producer",
        "assignment_id",
        "revision",
        "observer_kind",
        "observer",
        "scope",
        "valid_from",
        "valid_to",
        "evidence_at",
        "snapshot_id",
        "snapshot_at",
        "snapshot_complete",
        "removed",
    }
)


class InventoryError(ValueError):
    pass


def _text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 512
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise InventoryError(f"{field} is invalid")
    return value


def _time(value: Any, field: str, optional: bool = False) -> float | None:
    if value is None and optional:
        return None
    if isinstance(value, bool):
        raise InventoryError(f"{field} is invalid")
    try:
        value = float(value)
    except (TypeError, ValueError) as exc:
        raise InventoryError(f"{field} is invalid") from exc
    if (
        value < 0
        or value > MAX_TIME
        or value != value
        or value in (float("inf"), float("-inf"))
    ):
        raise InventoryError(f"{field} is invalid")
    return value


def _bool(value: Any, field: str) -> bool:
    if value in (True, 1, "1", "true"):
        return True
    if value in (False, 0, "0", "false"):
        return False
    raise InventoryError(f"{field} is invalid")


@dataclass(frozen=True)
class Assignment:
    authority: str
    producer: str
    assignment_id: str
    revision: int
    observer_kind: str
    observer: str
    scope: str
    valid_from: float
    valid_to: float | None
    evidence_at: float
    snapshot_id: str
    snapshot_at: float
    snapshot_complete: bool
    removed: bool

    @property
    def key(self):
        return self.authority, self.assignment_id

    @property
    def observer_key(self):
        return self.observer_kind, self.observer

    @property
    def fingerprint(self):
        return sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


def parse_record(row: Mapping[str, Any]) -> Assignment:
    unknown = set(row) - FIELDS
    if unknown:
        raise InventoryError("unknown inventory fields: " + ", ".join(sorted(unknown)))
    if str(row.get("schema_version")) != str(SCHEMA_VERSION):
        raise InventoryError("unsupported inventory schema version")
    revision = row.get("revision")
    if type(revision) not in (str, int) or not re.fullmatch(
        r"0|[1-9][0-9]{0,15}", str(revision)
    ):
        raise InventoryError("revision is invalid")
    try:
        revision = int(revision)
    except (TypeError, ValueError) as exc:
        raise InventoryError("revision is invalid") from exc
    if revision < 0:
        raise InventoryError("revision is invalid")
    valid_from = _time(row.get("valid_from"), "valid_from")
    valid_to = _time(row.get("valid_to"), "valid_to", True)
    evidence_at = _time(row.get("evidence_at"), "evidence_at")
    snapshot_at = _time(row.get("snapshot_at"), "snapshot_at")
    assert (
        valid_from is not None and evidence_at is not None and snapshot_at is not None
    )
    if valid_to is not None and valid_to <= valid_from:
        raise InventoryError("valid_to must be after valid_from")
    if evidence_at > snapshot_at:
        raise InventoryError("inventory times are inconsistent")
    removed = _bool(row.get("removed", False), "removed")
    if removed and valid_to is None:
        raise InventoryError("removed assignments require valid_to")
    return Assignment(
        _text(row.get("authority"), "authority"),
        _text(row.get("producer"), "producer"),
        _text(row.get("assignment_id"), "assignment_id"),
        revision,
        _text(row.get("observer_kind"), "observer_kind"),
        _text(row.get("observer"), "observer"),
        _text(row.get("scope"), "scope"),
        valid_from,
        valid_to,
        evidence_at,
        _text(row.get("snapshot_id"), "snapshot_id"),
        snapshot_at,
        _bool(row.get("snapshot_complete"), "snapshot_complete"),
        removed,
    )


def preview(
    records: Iterable[Mapping[str, Any]],
    *,
    authorities: Iterable[str],
    now: float,
    telemetry: Iterable[tuple[str, str, str, str, float]] = (),
    max_age_seconds: float = 900,
) -> list[dict[str, Any]]:
    """Evaluate the newest revision for each assignment against its issuer's evidence."""
    _time(now, "evaluation time")
    if not 0 < max_age_seconds <= 31 * 86400:
        raise InventoryError("Invalid freshness interval")
    allowed = set(authorities)
    by_key = defaultdict(list)
    for raw in records:
        row = parse_record(raw)
        if row.authority in allowed:
            by_key[row.key].append(row)

    latest = []
    disputed = set()
    for versions in by_key.values():
        revision = max(row.revision for row in versions)
        choices = {row.fingerprint: row for row in versions if row.revision == revision}
        latest.extend(choices.values())
        if len(choices) > 1:
            disputed.update(row.observer_key for row in choices.values())

    evidence = {}
    for authority, scope, kind, observer, at in telemetry:
        observed = _time(at, "telemetry time")
        if now - max_age_seconds < observed <= now:
            key = authority, scope, kind, observer
            evidence[key] = max(observed, evidence.get(key, 0))

    # Group before checking intervals. Independent observers never compete.
    active_claims = defaultdict(set)
    for row in latest:
        if row.valid_from <= now < (row.valid_to or MAX_TIME):
            active_claims[row.observer_key].add((row.authority, row.scope))
    disputed.update(key for key, claims in active_claims.items() if len(claims) > 1)

    result = []
    for row in sorted(latest, key=lambda row: (row.key, row.fingerprint)):
        observed = evidence.get((row.authority, row.scope, *row.observer_key))
        until = None
        if not row.snapshot_complete:
            action, reason = "hold", "incomplete_inventory_snapshot"
        elif row.snapshot_at > now or row.evidence_at > now:
            action, reason = "hold", "future_inventory"
        elif row.observer_key in disputed:
            action, reason = "conflict", "conflicting_assignments"
        elif row.removed and row.valid_to <= now:
            action, reason = "close", "authority_removed"
        elif row.valid_from > now or (row.valid_to is not None and row.valid_to <= now):
            action, reason = "hold", "outside_assignment_interval"
        elif observed is None or observed < row.valid_from:
            action, reason = "hold", "fresh_telemetry_missing"
        elif row.evidence_at + max_age_seconds <= now:
            action, reason = "hold", "assignment_evidence_stale"
        else:
            action, reason = "verify", "authoritative_assignment"
            until = min(
                row.valid_to or MAX_TIME,
                observed + max_age_seconds,
                row.evidence_at + max_age_seconds,
            )
        decision = {
            "action": action,
            "reason": reason,
            "assignment": asdict(row),
            "observed_at": observed,
            "verified_until": until,
        }
        decision["idempotency_key"] = sha256(
            json.dumps(decision, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        result.append(decision)
    return result
