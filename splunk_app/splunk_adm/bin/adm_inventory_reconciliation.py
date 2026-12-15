"""Authenticated administrator endpoint for bounded inventory preview."""

from pathlib import Path
import json
import sys
import time

from splunk.persistconn.application import PersistentServerConnectionApplication

APP_BIN = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_BIN))
from adm_inventory_lib.reconcile import InventoryError  # noqa: E402
from adm_inventory_lib.journal import evaluate, MAX_DECISION_RECORDS  # noqa: E402
from adm_kv_lib.ledger import RecordLedger  # noqa: E402
from adm_kv_lib.store import SplunkCollectionStore  # noqa: E402
from adm_inventory_lib.search import SplunkInventorySearch  # noqa: E402
from adm_log_lib import log_response  # noqa: E402

HANDLER = "adm_inventory_reconciliation"
MAX_BODY = 256 * 1024
HEADERS = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


class InventoryReconciliationHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line, _command_arg):
        super().__init__()

    def handle(self, in_string):
        started = time.monotonic()
        try:
            if not isinstance(in_string, (str, bytes)):
                raise InventoryError("Invalid inventory request envelope.")
            raw = in_string.encode() if isinstance(in_string, str) else in_string
            if len(raw) > MAX_BODY:
                raise InventoryError("Inventory request exceeds maximum size.")
            request = json.loads(raw)
            if (
                not isinstance(request, dict)
                or request.get("method", "POST").upper() != "POST"
            ):
                raise InventoryError("Only POST preview requests are supported.")
            session = request.get("session")
            token = session.get("authtoken") if isinstance(session, dict) else None
            if not isinstance(token, str) or not token:
                raise InventoryError("Authentication is required.")
            payload = request.get("payload", request)
            if isinstance(payload, str):
                payload = json.loads(payload)
            if not isinstance(payload, dict):
                raise InventoryError("Inventory preview payload is required.")
            if (
                "records" in payload
                or "authorities" in payload
                or "telemetry" in payload
            ):
                raise InventoryError(
                    "Inventory preview reads the configured indexed sources."
                )
            scope = payload.get("scope")
            if scope is not None and (not isinstance(scope, str) or not scope):
                raise InventoryError("Scope must be a non-empty string.")
            search = SplunkInventorySearch(token)
            if scope is not None:
                context = search.request(
                    "GET",
                    "/services/authentication/current-context",
                    query={"output_mode": "json"},
                )
                capabilities = context.get("capabilities", [])
                if isinstance(context.get("entry"), list) and context["entry"]:
                    capabilities = (
                        context["entry"][0]
                        .get("content", {})
                        .get("capabilities", capabilities)
                    )
                if "admin_all_objects" not in capabilities:
                    raise InventoryError(
                        "Scope projection requires administrator access."
                    )
            state = RecordLedger(
                SplunkCollectionStore(token, "adm_inventory_decisions"),
                "inventory",
                max_records=MAX_DECISION_RECORDS,
            ).read()
            evaluated, _ = evaluate(search, (state.get("payload") or {}).get("state"))
            result = [
                decision
                for decision in evaluated["decisions"]
                if scope is None or decision["assignment"]["scope"] == scope
            ]
            return {
                "status": 200,
                "payload": {
                    "mode": "preview",
                    "automatic": False,
                    "incomplete": False,
                    "decisions": result,
                },
                "headers": HEADERS,
            }
        except (InventoryError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return {
                "status": 400,
                "payload": {"code": "invalid", "error": str(exc)},
                "headers": HEADERS,
            }
        except Exception as exc:
            return log_response(
                HANDLER,
                {
                    "status": 503,
                    "payload": {
                        "code": "unavailable",
                        "error": "Inventory preview is unavailable.",
                    },
                    "headers": HEADERS,
                },
                started=started,
                error=exc,
            )
