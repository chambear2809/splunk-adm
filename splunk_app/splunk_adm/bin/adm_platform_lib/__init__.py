"""Shared Splunk platform version and capability probes."""

from .version import (
    MINIMUM_VERSION,
    QUALIFIED_VERSIONS,
    meets_version_floor,
    parse_version,
)

__all__ = [
    "MINIMUM_VERSION",
    "QUALIFIED_VERSIONS",
    "meets_version_floor",
    "parse_version",
]
