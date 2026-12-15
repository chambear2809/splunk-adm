#!/usr/bin/env python3
"""Scheduled inventory decision publication under the saved search owner's session."""

import json
import sys

from adm_inventory_lib.journal import run_scheduled


def main():
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        return 1
    payload = json.loads(raw)
    if (
        payload.get("app") != "splunk_adm"
        or payload.get("search_name") != "ADM - Inventory reconciliation"
    ):
        return 1
    token = payload.get("session_key")
    if not isinstance(token, str) or not token:
        return 1
    print(json.dumps({"status": run_scheduled(token)}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        # The owner session and the search response must stay out of action logs.
        print(
            "Inventory reconciliation could not publish a verified batch.",
            file=sys.stderr,
        )
        sys.exit(1)
