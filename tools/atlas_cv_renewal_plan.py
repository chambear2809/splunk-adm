"""Pure guard for renewing the verified CV scope and protocol profiles.

The caller supplies Cloud readback rows and an independently verified freshness
gate. This module has no network, scheduler, or Splunk client.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Iterable, Mapping

HORIZON_SECONDS = 28 * 24 * 60 * 60
FORCED_HORIZON_SECONDS = 35 * 24 * 60 * 60
RENEW_BEFORE_SECONDS = 7 * 24 * 60 * 60
CV_SCOPE = "CV"
CV_CLUSTER = "k8-fabrix-ai"
CV_APIC = "10.110.7.110"
CV_EXPORTERS = frozenset(
    {"10.110.253.11", "10.110.253.13", "10.110.253.14", "10.110.5.2", "10.110.5.3"}
)

EXPECTED_PROFILES: dict[str, dict[str, Any]] = {
    "cv-drops-hubble": {
        "source": "protocol_drops",
        "lens": "drops",
        "scope": CV_SCOPE,
        "index": "k8s",
        "observer": CV_CLUSTER,
        "extra": {"sourceKind": "hubble"},
    },
    "cv-drops-aci": {
        "source": "protocol_drops",
        "lens": "drops",
        "scope": CV_SCOPE,
        "index": "cisco_aci",
        "observer": CV_APIC,
        "extra": {"sourceKind": "aci"},
    },
    "cv-qos-icmp-stream-netflow": {
        "source": "protocol_qos_icmp",
        "lens": "qos_icmp",
        "scope": CV_SCOPE,
        "index": "netflow",
        "observer": "cv-stream",
        "extra": {"sourceKind": "stream_netflow"},
    },
    "cv-tcp-tls-stream-netflow": {
        "source": "protocol_tcp_tls",
        "lens": "tcp_tls",
        "scope": CV_SCOPE,
        "index": "netflow",
        "observer": "cv-stream",
        "extra": {"sourceKind": "stream_netflow", "sourcetype": "stream:netflow"},
    },
    "cv-app-transactions-otel": {
        "source": "protocol_app_transactions",
        "lens": "app_transactions",
        "scope": CV_SCOPE,
        "index": "otel_traces",
        "observer": CV_CLUSTER,
        "extra": {"sourceKind": "otel"},
    },
    "cv-interface-health-aci-class": {
        "source": "protocol_interface_health",
        "lens": "interface_health",
        "scope": CV_SCOPE,
        "index": "cisco_aci",
        "observer": CV_APIC,
        "extra": {"sourceKind": "aci_class"},
    },
    "cv-state-events-aci-faults": {
        "source": "protocol_state_events",
        "lens": "state_events",
        "scope": CV_SCOPE,
        "index": "cisco_aci",
        "observer": CV_APIC,
        "extra": {"sourceKind": "aci_faults", "includeChangeMarkers": False},
    },
    "cv-endpoint-mobility-aci-fvcep": {
        "source": "protocol_endpoint_mobility",
        "lens": "endpoint_mobility",
        "scope": CV_SCOPE,
        "index": "cisco_aci",
        "observer": CV_APIC,
        "extra": {"sourceKind": "aci_fvcep"},
    },
}


class RenewalRefused(ValueError):
    """Readback failed a renewal safety gate."""


def _s(value: Any) -> str:
    return str(value or "").strip().lower()


def _n(row: Mapping[str, Any], key: str) -> float:
    try:
        value = float(row[key])
    except (KeyError, TypeError, ValueError) as exc:
        raise RenewalRefused(f"{key} must be numeric") from exc
    if value != value or value in (float("inf"), float("-inf")):
        raise RenewalRefused(f"{key} must be finite")
    return value


def _profile_immutable(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: deepcopy(row.get(key))
        for key in ("source", "lens", "scope", "index", "observer", "extra")
    }


def verify_source_mappings(
    observer_rows: Iterable[Mapping[str, Any]], *, now: float
) -> None:
    wanted = {("cluster", CV_CLUSTER), ("apic", CV_APIC)} | {
        ("exporter", ip) for ip in CV_EXPORTERS
    }
    seen = set()
    for row in observer_rows:
        key = (_s(row.get("observer_kind")), _s(row.get("observer")))
        if key not in wanted:
            continue
        if (
            key in seen
            or _s(row.get("scope")) != _s(CV_SCOPE)
            or row.get("mapping_status") != "mapped"
        ):
            raise RenewalRefused("Duplicate, unmapped, or conflicting CV authority.")
        seen.add(key)
        if key[0] == "exporter":
            # The deployed V1 observer mappings for these Stream exporters have no validity bounds.
            if row.get("valid_from") is not None or row.get("valid_end") is not None:
                raise RenewalRefused(
                    "A CV exporter now has time bounds that require review."
                )
            continue
        if (
            (row.get("cluster") and _s(row["cluster"]) != CV_CLUSTER)
            or _n(row, "valid_from") > now
            or _n(row, "valid_end") <= now
        ):
            raise RenewalRefused("A CV observer mapping is incompatible or expired.")
    if seen != wanted:
        raise RenewalRefused(
            "The CV observer registry is missing an expected authority."
        )


def verify_profiles(rows: Iterable[Mapping[str, Any]], *, now: float) -> None:
    seen: set[str] = set()
    for row in rows:
        profile_id = str(row.get("id", ""))
        if profile_id not in EXPECTED_PROFILES:
            continue
        if profile_id in seen:
            raise RenewalRefused(f"duplicate profile: {profile_id}")
        seen.add(profile_id)
        if _profile_immutable(row) != EXPECTED_PROFILES[profile_id]:
            raise RenewalRefused(f"immutable profile fields changed: {profile_id}")
        if _n(row, "validFrom") > now or _n(row, "validUntil") <= now:
            raise RenewalRefused(f"profile is not currently valid: {profile_id}")
    missing = set(EXPECTED_PROFILES) - seen
    if missing:
        raise RenewalRefused(f"missing vetted profiles: {sorted(missing)}")


def plan_renewal(
    observer_rows: Iterable[Mapping[str, Any]],
    configuration: Mapping[str, Any],
    *,
    now: float,
    sources_verified: bool,
    horizon_seconds: int = HORIZON_SECONDS,
    renew_before_seconds: int = RENEW_BEFORE_SECONDS,
    force: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Return changed observer rows and a new profile document, or no-op.

    Only the end dates of the approved observers and profiles may change.
    """
    if not sources_verified:
        raise RenewalRefused("freshness/source detection gate is not verified")
    if horizon_seconds <= 0 or renew_before_seconds < 0:
        raise RenewalRefused("invalid renewal horizon")
    observers = [dict(row) for row in observer_rows]
    if configuration.get("version") != 1 or not isinstance(
        configuration.get("profiles"), list
    ):
        raise RenewalRefused("The active Protocols document has an unexpected format.")
    profiles = [dict(row) for row in configuration["profiles"]]
    verify_source_mappings(observers, now=now)
    verify_profiles(profiles, now=now)
    target = int(now + (FORCED_HORIZON_SECONDS if force else horizon_seconds))
    wanted = {("cluster", CV_CLUSTER), ("apic", CV_APIC)}
    scope_rows = [
        row
        for row in observers
        if (_s(row.get("observer_kind")), _s(row.get("observer"))) in wanted
    ]
    cv_profiles = [row for row in profiles if row.get("id") in EXPECTED_PROFILES]
    earliest_end = min(
        *(_n(row, "valid_end") for row in scope_rows),
        *(_n(row, "validUntil") for row in cv_profiles),
    )
    if earliest_end >= target or (
        not force and earliest_end - now > renew_before_seconds
    ):
        return [], None

    observer_updates = [
        {**row, "valid_end": target}
        for row in scope_rows
        if _n(row, "valid_end") < target
    ]
    amended_profiles = [
        {**row, "validUntil": target}
        if row.get("id") in EXPECTED_PROFILES and _n(row, "validUntil") < target
        else row
        for row in profiles
    ]
    new_document = (
        {**configuration, "profiles": amended_profiles}
        if amended_profiles != profiles
        else None
    )
    return observer_updates, new_document
