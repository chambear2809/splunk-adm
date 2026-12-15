"""Splunk request adapter. All calls retain the authenticated caller's token."""

import json
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from adm_platform_lib.version import (  # noqa: F401
    QUALIFIED_VERSIONS,
    meets_version_floor,
)

from . import SettingsError, SettingsService, canonical, digest
from adm_preparation_lib.bootstrap import parse_preparation_config

APP = "/servicesNS/nobody/splunk_adm"
COLLECTION = APP + "/storage/collections/data/adm_deployment_settings"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_SCAN_LIMIT = 4097


def content(value):
    entries = value.get("entry") if isinstance(value, dict) else None
    if not isinstance(entries, list) or len(entries) != 1:
        raise SettingsError(
            503, "unavailable", "Configuration evidence is unavailable."
        )
    result = entries[0].get("content")
    if not isinstance(result, dict):
        raise SettingsError(
            503, "unavailable", "Configuration evidence is unavailable."
        )
    return result


def flag(value):
    if value is True or (type(value) is int and value == 1) or value == "1":
        return True
    if value is False or (type(value) is int and value == 0) or value == "0":
        return False
    return None


class SplunkStore:
    def __init__(self, session_key):
        self.session_key = session_key

    def request(self, method, path, body=None, query=None):
        import splunk.rest

        if query:
            path += "?" + urlencode(query)
        response, data = splunk.rest.simpleRequest(
            path,
            sessionKey=self.session_key,
            method=method,
            jsonargs=canonical(body) if body is not None else None,
            rawResult=True,
            raiseAllErrors=True,
        )
        if int(response.status) >= 300:
            raise SettingsError(503, "unavailable", "Splunk settings request failed.")
        raw_len = len(data.encode("utf-8")) if isinstance(data, str) else len(data)
        if raw_len > MAX_RESPONSE_BYTES:
            raise SettingsError(
                503, "unavailable", "Splunk settings response exceeds size limit."
            )
        return json.loads(data)

    def preparation_grant(self):
        """Read the explicit installation grant, failing closed on bad config."""
        try:
            value = content(
                self.request(
                    "GET",
                    APP + "/configs/conf-adm_settings/preparation",
                    query={"output_mode": "json"},
                )
            )
            parsed = parse_preparation_config(value)
            return {
                "enabled": parsed["enabled"],
                "indexes": parsed["indexes"],
                "jobs": parsed["jobs"],
                "serverSeconds": parsed["server_seconds"],
                "maxJobs": parsed["max_jobs"],
            }
        except (TypeError, ValueError, SettingsError):
            return {
                "enabled": False,
                "indexes": [],
                "jobs": [],
                "serverSeconds": 1,
                "maxJobs": 1,
            }

    def scan(self, limit):
        if type(limit) is not int or not 1 <= limit <= MAX_SCAN_LIMIT:
            raise SettingsError(
                503, "unavailable", "Unsupported deployment settings scan limit."
            )
        # A server-side query cap can masquerade as a short complete result.
        # Shift the sorted query by one row: an actual final page must shrink
        # by exactly its first row. Never infer completeness from length alone.
        for _attempt in range(2):
            rows = self.request(
                "GET", COLLECTION, query={"limit": limit, "skip": 0, "sort": "_key:1"}
            )
            if not isinstance(rows, list) or len(rows) > limit:
                raise SettingsError(
                    503, "unavailable", "Deployment settings scan is malformed."
                )
            keys = [row.get("_key") if isinstance(row, dict) else None for row in rows]
            if not all(isinstance(key, str) and key for key in keys) or keys != sorted(
                set(keys)
            ):
                raise SettingsError(
                    503,
                    "unavailable",
                    "Deployment settings scan is not uniquely ordered.",
                )
            if len(rows) == limit:
                # The caller requests its history bound plus one. This is
                # already an explicit overflow, never a usable snapshot.
                return rows
            shifted = self.request(
                "GET", COLLECTION, query={"limit": limit, "skip": 1, "sort": "_key:1"}
            )
            if shifted == rows[1:]:
                return rows
            # One bounded rescan can settle an insert between the two reads.
            # A stable hard cap still fails the completion proof again.
        raise SettingsError(
            503,
            "unavailable",
            "Deployment settings scan is capped or changed during its completion proof.",
        )

    def insert(self, document):
        # Collection POST is an insert. Keyed POST and batch_save are prohibited.
        return self.request("POST", COLLECTION, body=document)

    def authorization(self):
        context = content(
            self.request(
                "GET",
                "/services/authentication/current-context",
                query={"output_mode": "json"},
            )
        )
        permissions = self.request(
            "GET",
            APP + "/storage/collections/config/adm_deployment_settings",
            query={"output_mode": "json"},
        )
        entry = permissions["entry"][0]
        acl = entry.get("acl") or entry.get("content", {}).get("eai:acl", {})
        return "admin_all_objects" in context.get("capabilities", []) and acl.get(
            "can_write"
        ) in (True, 1, "1")

    def persistence(self):
        config = content(
            self.request(
                "GET",
                APP + "/configs/conf-adm_settings/persistence",
                query={"output_mode": "json"},
            )
        )
        mode = config.get("write_mode", "disabled")
        if mode not in ("single_namespace", "qualified_shc", "cloud_managed"):
            raise SettingsError(
                503,
                "unsupported",
                "Settings writes are disabled. An operator must qualify this deployment and configure adm_settings.conf write_mode.",
            )
        cloud = mode == "cloud_managed"
        if cloud:
            if config.get("platform") != "cloud":
                raise SettingsError(
                    503,
                    "unsupported",
                    "cloud_managed requires platform = cloud in adm_settings.conf.",
                )
        elif config.get("platform") != "enterprise":
            raise SettingsError(
                503,
                "unsupported",
                "Settings writes require a qualified Splunk Enterprise deployment or cloud_managed.",
            )
        server = content(
            self.request("GET", "/services/server/info", query={"output_mode": "json"})
        )
        if not meets_version_floor(server.get("version")):
            reported = " ".join(
                str(server.get(key) or "unknown") for key in ("product_type", "version")
            )
            raise SettingsError(
                503,
                "unsupported",
                "Settings writes require Splunk 10.6.0 or later; this server reports "
                f"{reported}. Settings stay read-only until it meets the version floor.",
            )
        if not cloud:
            if server.get("product_type") != "enterprise":
                reported = " ".join(
                    str(server.get(key) or "unknown")
                    for key in ("product_type", "version")
                )
                raise SettingsError(
                    503,
                    "unsupported",
                    "Settings writes require Splunk Enterprise 10.6.0 or later; "
                    f"this server reports {reported}.",
                )
            if (
                any(
                    server.get(key) in (True, 1, "1")
                    for key in ("isCloud", "isCloudInstance")
                )
                or "cloud" in str(server.get("activeLicenseGroup", "")).lower()
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "Splunk Cloud settings writes require write_mode = cloud_managed "
                    "and platform = cloud.",
                )
        status = content(
            self.request(
                "GET", "/services/kvstore/status", query={"output_mode": "json"}
            )
        )
        if not cloud:
            cohosted = status.get("cohosted")
            service = (
                cohosted.get("serviceInfo") if isinstance(cohosted, dict) else None
            )
            if (
                not isinstance(cohosted, dict)
                or cohosted.get("status") != "ready"
                or not isinstance(service, dict)
                or service.get("type") != "Pdl"
                or not isinstance(service.get("service"), str)
                or not service["service"]
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "The qualified cohosted PDL KV Store must be ready before saving.",
                )
        # serviceInfo.service is an ephemeral local runtime address, never a
        # deployment namespace, a routing target, or a credential destination.
        current = status.get("current")
        if not isinstance(current, dict):
            raise SettingsError(
                503, "unsupported", "KV Store readiness evidence is incomplete."
            )
        backup = current.get("backupRestoreStatus")
        if (
            current.get("status") != "ready"
            or flag(current.get("disabled")) is not False
            or not isinstance(backup, str)
            or backup.lower() != "ready"
            or current.get("migrationStatus") != "NotStarted"
            or flag(current.get("versionUpgradeInProgress")) is not False
        ):
            raise SettingsError(
                503,
                "unsupported",
                "KV Store must be ready and outside migration, upgrade, backup/restore or maintenance before saving.",
            )
        standalone = flag(current.get("standalone"))
        if cloud:
            server_guid = server.get("guid")
            current_guid = current.get("guid")
            if not isinstance(server_guid, str) or not server_guid:
                raise SettingsError(
                    503,
                    "unsupported",
                    "cloud_managed requires a server instance identity.",
                )
            identity = [mode, server_guid, current_guid or server_guid]
            return digest(identity)
        if standalone is None:
            raise SettingsError(
                503, "unsupported", "KV Store topology evidence is incomplete."
            )
        if mode == "single_namespace":
            server_guid, current_guid = server.get("guid"), current.get("guid")
            if (
                standalone is not True
                or not isinstance(server_guid, str)
                or not server_guid
                or current_guid != server_guid
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "single_namespace requires one standalone search head with matching server and KV Store instance identity.",
                )
            # 10.6 standalone status has no replicaSet/members. The documented
            # instance GUID identifies the namespace without inventing either.
            identity = [mode, server_guid, current_guid]
        else:
            server_guid = server.get("guid")
            if (
                standalone is not False
                or not isinstance(server_guid, str)
                or not server_guid
                or current.get("guid") != server_guid
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "qualified_shc requires matching server and KV Store member identity in clustered mode.",
                )
            # Cohosted 10.6 PDL reports no Mongo replicaSet/members, including
            # when ready. SHC status supplies cluster and member identity; it
            # does not establish per-peer KV replication or read consistency.
            cluster = content(
                self.request(
                    "GET",
                    "/services/shcluster/status",
                    query={"advanced": 1, "output_mode": "json"},
                )
            )
            member = content(
                self.request(
                    "GET",
                    "/services/shcluster/member/info",
                    query={"output_mode": "json"},
                )
            )
            captain, peers = cluster.get("captain"), cluster.get("peers")
            if (
                not isinstance(captain, dict)
                or not isinstance(peers, dict)
                or len(peers) < 3
                or server_guid not in peers
                or not isinstance(captain.get("id"), str)
                or not captain["id"]
                or captain["id"] in peers
                or any(
                    flag(captain.get(key)) is not True
                    for key in (
                        "initialized_flag",
                        "min_peers_joined_flag",
                        "service_ready_flag",
                        "stable_captain",
                    )
                )
                or any(
                    flag(captain.get(key)) is not False
                    for key in ("rolling_restart_flag", "rolling_upgrade_flag")
                )
                or captain.get("kvstore_maintenance_status") != "disabled"
                or member.get("status") != "Up"
                or flag(member.get("is_registered")) is not True
                or flag(member.get("maintenance_mode")) is not False
                or member.get("restart_state") != "NoRestart"
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "qualified_shc requires healthy registered SHC members outside maintenance, restart or upgrade.",
                )
            addresses = []
            for guid, peer in peers.items():
                if (
                    not isinstance(guid, str)
                    or not guid
                    or not isinstance(peer, dict)
                    or peer.get("status") != "Up"
                    or peer.get("splunk_version") != server["version"]
                    or peer.get("manual_detention") != "off"
                    or flag(peer.get("out_of_sync_node")) is not False
                    or flag(peer.get("restart_required")) is not False
                ):
                    raise SettingsError(
                        503, "unsupported", "SHC peer readiness evidence is incomplete."
                    )
                uri = peer.get("mgmt_uri")
                try:
                    parsed = urlsplit(uri) if isinstance(uri, str) else None
                    valid = (
                        parsed is not None
                        and parsed.scheme == "https"
                        and parsed.hostname
                        and parsed.port is not None
                        and 0 < parsed.port < 65536
                        and parsed.username is None
                        and parsed.password is None
                        and parsed.path in ("", "/")
                        and not parsed.query
                        and not parsed.fragment
                    )
                except ValueError:
                    valid = False
                if not valid:
                    raise SettingsError(
                        503, "unsupported", "SHC peer management identity is invalid."
                    )
                addresses.append(uri)
            if (
                len(set(addresses)) != len(addresses)
                or addresses.count(captain.get("mgmt_uri")) != 1
            ):
                raise SettingsError(
                    503,
                    "unsupported",
                    "SHC captain and peer management identities do not agree.",
                )
            # captain.id is the stable CLUSTER GUID, not the elected member's
            # GUID. Captain changes do not change namespace; membership does.
            identity = [mode, captain["id"], sorted(zip(peers, addresses))]
        return digest(identity)


def handle_request(request, store, source_ids):
    method = request.get("method", "").upper()
    if method not in ("GET", "POST"):
        raise SettingsError(405, "invalid", "Only GET and POST are supported.")
    service = SettingsService(store, source_ids)
    authorized, namespace, reason = False, None, None
    try:
        authorized = store.authorization()
        if authorized:
            namespace = store.persistence()
    except SettingsError as exc:
        reason = str(exc)
    except Exception:
        reason = "Settings write capability could not be verified."
    if method == "POST":
        if not authorized:
            raise SettingsError(
                403,
                "forbidden",
                "Administrator capability and collection write permission are required.",
            )
        if namespace is None:
            raise SettingsError(
                503, "unsupported", reason or "Settings writes are unavailable."
            )
        payload = request.get("payload", "")
        if not isinstance(payload, str) or len(payload.encode()) > 32768:
            raise SettingsError(
                400, "invalid", "Settings request is too large or invalid."
            )
        try:
            payload = json.loads(payload)
        except ValueError as exc:
            raise SettingsError(
                400, "invalid", "Settings request is invalid JSON."
            ) from exc
        if not isinstance(payload, dict) or payload.pop("namespace", None) != namespace:
            raise SettingsError(
                409,
                "conflict",
                "Settings namespace changed. Your draft is preserved; reload before saving.",
            )
        result = service.write(payload)
    else:
        result = service.read()
    if authorized:
        result["preparationGrant"] = store.preparation_grant()
    # A full immutable history remains readable, but does not advertise a new
    # write. POST is intentionally evaluated by SettingsService first so an
    # exact retry can still resolve an operation occupying the final slot.
    capacity_available = result.get("remainingRecords", 1) > 0
    result.update(
        canWrite=authorized and namespace is not None and capacity_available,
        canRetry=authorized and namespace is not None and not capacity_available,
        namespace=namespace,
    )
    if not capacity_available and not reason:
        result["writeUnavailableReason"] = (
            "Deployment settings history is full; new settings writes are disabled. "
            "Review the separately approved migration before changing settings."
        )
    if reason:
        result["writeUnavailableReason"] = reason
    return result


def source_ids():
    path = Path(__file__).resolve().parents[1] / "adm_settings_registry.json"
    with path.open() as stream:
        registry = json.load(stream)
    return {source["id"] for source in registry["sources"] if source["selectable"]}
