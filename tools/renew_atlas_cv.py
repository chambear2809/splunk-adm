#!/usr/bin/env python3
"""Verify live CV telemetry and renew the selected Atlas records through Splunk REST."""

import argparse
import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

if __package__:
    from .atlas_cv_renewal_plan import RenewalRefused, plan_renewal
else:
    from atlas_cv_renewal_plan import RenewalRefused, plan_renewal

ORIGIN = "https://cisco-cvd-lab.splunkcloud.com:8089"
IDENTITY = "atlas_cv_renewal"
NAMESPACE = "/servicesNS/nobody/splunk_adm"
OBSERVERS = NAMESPACE + "/storage/collections/data/adm_observer_scope"
PROFILES = NAMESPACE + "/storage/collections/data/adm_protocol_profiles/active"
JOBS = NAMESPACE + "/search/jobs"
MAX_BODY = 2_000_000
SOURCES = {
    "hubble": {"k8-fabrix-ai"},
    "otel": {"k8-fabrix-ai"},
    "netflow": {
        "10.110.253.11",
        "10.110.253.13",
        "10.110.253.14",
        "10.110.5.2",
        "10.110.5.3",
    },
    "aci_acl": {"10.110.7.110"},
    "aci_interface": {"10.110.7.110"},
    "aci_state": {"10.110.7.110"},
    "aci_endpoint": {"10.110.7.110"},
}
CHECK_SOURCES = r"""search (index=k8s sourcetype="cilium:hubble:flow")
OR (index=otel_traces sourcetype="otel:traces")
OR (index=netflow sourcetype="stream:netflow")
OR (index=cisco_aci sourcetype="cisco:dc:aci:class" component IN (acllogDropL3Pkt,l1PhysIf,eventRecord,faultInst,fvCEp))
| eval hubble_node=coalesce(spath(_raw,"flow.node_name"),node_name)
| eval authority=case(index="k8s",coalesce('k8s.cluster.name',if(match(hubble_node,"/"),mvindex(split(hubble_node,"/"),0),null())),
    index="otel_traces",coalesce('resource.attributes.k8s.cluster.name','k8s.cluster.name',spath(_raw,"resource.attributes.k8s.cluster.name")),
    index="netflow",exporter_ip,index="cisco_aci",apic_host)
| eval family=case(index="k8s","hubble",index="otel_traces","otel",index="netflow","netflow",component="acllogDropL3Pkt","aci_acl",
    component="l1PhysIf","aci_interface",in(component,"eventRecord","faultInst"),"aci_state",component="fvCEp","aci_endpoint")
| eval authority=coalesce(lower(trim(authority)),"missing")
| stats count latest(_time) as newest by family authority
"""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_token(path):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW), encoding="ascii"
    ) as stream:
        info = os.fstat(stream.fileno())
        owned = info.st_uid == os.getuid() and not info.st_mode & 0o077
        # systemd grants the dynamic identity read access to its private mount via ACLs.
        service_dir = Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
        managed = (
            path == service_dir / "splunk-api-token"
            and service_dir.parent == Path("/run/credentials")
            and service_dir.name.startswith("atlas-cv-renewal")
            and service_dir.stat().st_uid == 0
            and not service_dir.stat().st_mode & 0o007
            and info.st_uid == 0
            and not info.st_mode & 0o227
        )
        if not stat.S_ISREG(info.st_mode) or not (owned or managed):
            raise RenewalRefused("The service token file must be owner-only.")
        token = stream.read(16385).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,4096}(?:\.[A-Za-z0-9_-]{1,4096}){2}", token):
        raise RenewalRefused("The service token file does not contain a Splunk JWT.")
    return token


class Splunk:
    def __init__(self, token):
        self.opener = build_opener(NoRedirect())
        self.authorization = "Bearer " + token

    def request(self, path, *, parameters=None, form=None, document=None):
        url = ORIGIN + path + ("?" + urlencode(parameters) if parameters else "")
        headers = {"Authorization": self.authorization, "Accept": "application/json"}
        body = None
        if form is not None:
            body = urlencode(form).encode()
        if document is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(document, separators=(",", ":")).encode()
        try:
            with self.opener.open(
                Request(url, data=body, headers=headers), timeout=100
            ) as result:
                payload = result.read(MAX_BODY + 1)
        except HTTPError as error:
            raise RenewalRefused(f"Splunk API returned HTTP {error.code}.") from None
        if len(payload) > MAX_BODY:
            raise RenewalRefused("Splunk API response exceeded its expected size.")
        return json.loads(payload) if payload else None

    def check_identity(self):
        reply = self.request(
            "/services/authentication/current-context",
            parameters={"output_mode": "json"},
        )
        context = reply["entry"][0]["content"]
        forbidden = {"admin_all_objects", "edit_roles", "edit_user", "edit_tokens_all"}
        if (
            context["username"] != IDENTITY
            or set(context["roles"]) != {IDENTITY}
            or forbidden.intersection(context["capabilities"])
        ):
            raise RenewalRefused(
                "The service identity is unexpected or has administrative capabilities."
            )

    def get_observers(self):
        result = self.request(OBSERVERS, parameters={"limit": 2000})
        if not isinstance(result, list) or len(result) == 2000:
            raise RenewalRefused(
                "The observer inventory did not fit in one complete response."
            )
        return result

    def search_sources(self, now):
        job = self.request(
            JOBS,
            form={
                "search": CHECK_SOURCES,
                "earliest_time": now - 3600,
                "latest_time": now,
                "exec_mode": "blocking",
                "ttl": 120,
                "output_mode": "json",
            },
        )
        sid = quote(job["sid"], safe="")
        status = self.request(f"{JOBS}/{sid}", parameters={"output_mode": "json"})
        if status["entry"][0]["content"]["dispatchState"] != "DONE":
            raise RenewalRefused(
                "The source verification search did not finish successfully."
            )
        result = self.request(
            f"{JOBS}/{sid}/results", parameters={"output_mode": "json", "count": 100}
        )
        if result.get("preview") or len(result["results"]) >= 100:
            raise RenewalRefused(
                "The source verification search returned incomplete coverage."
            )
        return result["results"]


def verify_sources(rows, now):
    expected = {
        (family, authority)
        for family, authorities in SOURCES.items()
        for authority in authorities
    }
    actual = {
        (row["family"], row["authority"])
        for row in rows
        if int(row["count"]) > 0 and now - 3600 <= float(row["newest"]) <= now
    }
    if actual != expected or len(rows) != len(expected):
        raise RenewalRefused(
            "Indexed sources are stale, missing, or outside the verified CV authority list."
        )


def renew(splunk, *, now, apply, force=False):
    splunk.check_identity()
    verify_sources(splunk.search_sources(now), now)
    observers = splunk.get_observers()
    active = splunk.request(PROFILES)
    configuration = json.loads(active["configuration"])
    changes, amended = plan_renewal(
        observers, configuration, now=now, sources_verified=True, force=force
    )
    profile_count = (
        sum(a != b for a, b in zip(configuration["profiles"], amended["profiles"]))
        if amended
        else 0
    )
    print(
        f"Sources verified. {len(changes)} observer rows and {profile_count} CV profiles due for renewal."
    )
    if not apply or (not changes and amended is None):
        return

    # Renew scope first so a partial commit cannot widen profiles beyond their source mappings.
    current = {row["_key"]: row for row in splunk.get_observers()}
    before = {row["_key"]: row for row in observers}
    if current != before or splunk.request(PROFILES) != active:
        raise RenewalRefused(
            "Atlas configuration changed during verification. Retry after concurrent edits finish."
        )
    for row in changes:
        path = OBSERVERS + "/" + quote(row["_key"], safe="")
        if splunk.request(path) != before[row["_key"]]:
            raise RenewalRefused("A CV observer changed before renewal.")
        document = {key: value for key, value in row.items() if key != "_user"}
        splunk.request(path, document=document)
        saved = splunk.request(path)
        if any(saved.get(key) != value for key, value in document.items()):
            raise RenewalRefused("A renewed observer failed its readback check.")
    if amended is not None:
        if splunk.request(PROFILES) != active:
            raise RenewalRefused("Protocol configuration changed before renewal.")
        payload = {
            "_key": "active",
            "configuration": json.dumps(amended, separators=(",", ":")),
        }
        splunk.request(PROFILES, document=payload)
        if json.loads(splunk.request(PROFILES)["configuration"]) != amended:
            raise RenewalRefused("Renewed protocols failed their readback check.")
    print("Renewed CV validity with live readback.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument(
        "--apply", action="store_true", help="Apply a verified renewal when due"
    )
    parser.add_argument(
        "--renew-now",
        action="store_true",
        help="Verify an immediate renewal with a 35-day horizon",
    )
    args = parser.parse_args()
    try:
        renew(
            Splunk(read_token(args.token_file)),
            now=int(time.time()),
            apply=args.apply,
            force=args.renew_now,
        )
    except RenewalRefused as error:
        sys.exit(str(error))
    except (KeyError, IndexError, OSError, TypeError, ValueError) as error:
        sys.exit(f"Renewal stopped: {type(error).__name__}.")


if __name__ == "__main__":
    main()
