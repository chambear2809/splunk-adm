"""Semantic version floor for Atlas persistence, cases, and recovery gates.

Admission uses ``meets_version_floor``, not membership in QUALIFIED_VERSIONS.
QUALIFIED_VERSIONS remains the historical qualification target set so recovery
and settings continue to share one constant.
"""

import re

MINIMUM_VERSION = (10, 6, 0)
# Historical qualification target. Runtime admission is the floor above.
QUALIFIED_VERSIONS = frozenset({"10.6.0.5"})
_VERSION = re.compile(r"\A[0-9]+(?:\.[0-9]+){1,4}\Z")


def parse_version(value):
    """Return a comparable tuple, or None when the string is not a version."""
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        return None
    parts = tuple(int(part) for part in value.split("."))
    if len(parts) < 3:
        parts = parts + (0,) * (3 - len(parts))
    return parts


def meets_version_floor(value, floor=MINIMUM_VERSION):
    """True when value is a Splunk version string at or above the floor."""
    parsed = parse_version(value)
    return parsed is not None and parsed >= floor
