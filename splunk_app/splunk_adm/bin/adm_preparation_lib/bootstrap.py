"""Validation and claim-once planning for first-use source preparation."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Mapping

INDEX = re.compile(r"[a-z][a-z0-9_-]{0,79}\Z")
MAX_BUDGET = 16
SUPPORTED_BUILDERS = frozenset(
    {
        "ADM - Identity builder",
        "ADM - Network client history builder",
        "ADM - Service binding",
        "ADM - Interface inventory",
        "ADM - Conversation rollup",
        "ADM - Conversation rollup v2",
        "ADM - Traffic observation rollup v2",
        "ADM - Identity snapshot",
    }
)


class PreparationError(ValueError):
    pass


@dataclass(frozen=True)
class PreparationGrant:
    input_indexes: tuple[str, ...]
    output_index: str
    builders: tuple[str, ...]
    budget: int


def disabled_preparation_config() -> dict[str, object]:
    return {
        "enabled": False,
        "indexes": [],
        "jobs": [],
        "server_seconds": 1,
        "max_jobs": 1,
        "output_index": "",
    }


def parse_preparation_config(value: Mapping[str, object]) -> dict[str, object]:
    """Normalize the app setting and fail closed on any malformed grant."""
    try:
        enabled = str(value.get("enabled", "")).lower()
        if enabled not in {"true", "false", "0", "1"}:
            raise PreparationError("enabled must be boolean")
        if enabled in {"false", "0"}:
            # Disabled installations do not expose partially parsed settings.
            return disabled_preparation_config()
        raw_indexes = value.get("indexes", "")
        raw_jobs = value.get("jobs", "")
        indexes = [x.strip() for x in str(raw_indexes).split(",") if x.strip()]
        jobs = [x.strip() for x in str(raw_jobs).split(",") if x.strip()]
        raw_seconds = value.get("server_seconds", 30)
        raw_max_jobs = value.get("max_jobs", 3)
        for raw, label in ((raw_seconds, "server_seconds"), (raw_max_jobs, "max_jobs")):
            if isinstance(raw, bool) or (
                not isinstance(raw, int)
                and not (isinstance(raw, str) and raw.isdecimal())
            ):
                raise PreparationError(f"{label} must be an integer")
        output = value.get("output_index", "")
        grant = validate_grant(
            {
                "input_indexes": indexes,
                "output_index": output,
                "builders": jobs,
                "budget": int(raw_max_jobs),
                "qualified": True,
            }
        )
        seconds = int(raw_seconds)
        if not 1 <= seconds <= 30:
            raise PreparationError("server_seconds is outside its bound")
        return {
            "enabled": True,
            "indexes": list(grant.input_indexes),
            "jobs": list(grant.builders),
            "server_seconds": seconds,
            "max_jobs": grant.budget,
            "output_index": grant.output_index,
        }
    except (TypeError, ValueError, PreparationError):
        return disabled_preparation_config()


def _indexes(values: Iterable[str], field: str) -> tuple[str, ...]:
    values = tuple(values)
    if (
        not values
        or len(values) > 16
        or any(
            not isinstance(value, str) or not INDEX.fullmatch(value) for value in values
        )
    ):
        raise PreparationError(f"{field} must contain literal index names")
    if len(set(values)) != len(values):
        raise PreparationError(f"{field} contains duplicate indexes")
    return values


def validate_grant(config: Mapping[str, object]) -> PreparationGrant:
    try:
        inputs = _indexes(config["input_indexes"], "input_indexes")
        output = config["output_index"]
        builders = tuple(config["builders"])
        raw_budget = config["budget"]
        # Avoid silently truncating floats or accepting booleans as a job count.
        if isinstance(raw_budget, bool) or (
            not isinstance(raw_budget, int)
            and not (isinstance(raw_budget, str) and raw_budget.isdecimal())
        ):
            raise PreparationError("budget must be an integer")
        budget = int(raw_budget)
        qualified = config["qualified"] in (True, 1, "1", "true")
    except (KeyError, TypeError, ValueError) as exc:
        raise PreparationError("Invalid preparation grant") from exc
    if not isinstance(output, str) or not INDEX.fullmatch(output):
        raise PreparationError("output_index must be a literal index name")
    if output in inputs:
        raise PreparationError("output_index must be separate from input_indexes")
    if (
        not builders
        or len(builders) > MAX_BUDGET
        or any(
            not isinstance(name, str) or name not in SUPPORTED_BUILDERS
            for name in builders
        )
    ):
        raise PreparationError("builders are invalid")
    if len(set(builders)) != len(builders):
        raise PreparationError("builders contain duplicates")
    if budget < 1 or budget > MAX_BUDGET or budget < len(builders):
        raise PreparationError("budget must cover the allowed builders")
    if not qualified:
        raise PreparationError("preparation topology is not qualified")
    return PreparationGrant(inputs, output, builders, budget)
