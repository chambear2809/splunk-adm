"""Development import for the shipped inventory reconciler."""

import sys
from pathlib import Path
from dataclasses import dataclass

_bin = Path(__file__).resolve().parents[1] / "splunk_app/splunk_adm/bin"
sys.path.insert(0, str(_bin))
from adm_inventory_lib import reconcile as _module  # noqa: E402

InventoryError = _module.InventoryError


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    idempotency_key: str
    assignment: dict
    observed_at: float | None
    verified_until: float | None


def preview(records, *, authorities, now, telemetry=(), max_age_seconds=900):
    return [
        Decision(**row)
        for row in _module.preview(
            records,
            authorities=authorities,
            now=now,
            telemetry=telemetry,
            max_age_seconds=max_age_seconds,
        )
    ]


def reconcile_inventory(
    records, *, authorities, now, telemetry=(), max_age_seconds=900, automatic=False
):
    decisions = preview(
        records,
        authorities=authorities,
        now=now,
        telemetry=telemetry,
        max_age_seconds=max_age_seconds,
    )
    return {
        "mode": "automatic" if automatic else "preview",
        "automatic": False,
        "decisions": decisions,
        "apply": [d for d in decisions if d.action in {"verify", "close"}]
        if automatic
        else [],
    }
