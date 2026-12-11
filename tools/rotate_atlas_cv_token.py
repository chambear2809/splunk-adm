#!/usr/bin/env python3
"""Self-rotate the dedicated Splunk token for Atlas CV renewal."""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if __package__:
    from .renew_atlas_cv import IDENTITY, RenewalRefused, Splunk, renew
else:
    from renew_atlas_cv import IDENTITY, RenewalRefused, Splunk, renew

ACTIVE = Path("/etc/atlas-cv-renewal/splunk-api-token.cred")
AUDIENCE_PREFIX = "atlas-cv-renewal-hf-"
ROTATE_BEFORE = 21 * 86400
TOKENS = "/services/authorization/tokens"
CONTEXT = "/services/authentication/current-context"
CREDENTIAL_NAME = "splunk-api-token"
SYSTEMD_CREDS = "/usr/bin/systemd-creds"
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{1,4096}(?:\.[A-Za-z0-9_-]{1,4096}){2}")
ID_RE = re.compile(r"[a-f0-9]{64}")


class RotationRefused(RuntimeError):
    """The token rotation safety checks failed."""


def claims(token):
    if not TOKEN_RE.fullmatch(token):
        raise RotationRefused("The credential is not a Splunk JWT.")
    encoded = token.split(".")[1]
    value = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    if (
        value.get("sub") != IDENTITY
        or not str(value.get("aud", "")).startswith(AUDIENCE_PREFIX)
        or not ID_RE.fullmatch(str(value.get("jti", "")))
        or type(value.get("exp")) is not int
    ):
        raise RotationRefused("The credential does not match the managed identity.")
    return value


def check_role(api):
    result = api.request(CONTEXT, parameters={"output_mode": "json"})
    content = result["entry"][0]["content"]
    if (
        content.get("username") != IDENTITY
        or set(content.get("roles", [])) != {IDENTITY}
        or set(content.get("capabilities", [])) != {"edit_tokens_own", "search"}
    ):
        raise RotationRefused(
            "The dedicated service role differs from the approved permissions."
        )


def disable(api, token_id):
    if not ID_RE.fullmatch(token_id):
        raise RotationRefused("Refusing to retire an invalid token identifier.")
    api.request(
        TOKENS + "/" + IDENTITY,
        parameters={"output_mode": "json"},
        form={"id": token_id, "status": "disabled"},
    )


def clean_orphan(api, audience):
    # A POST can succeed even if the response is lost. Only disable a token scoped
    # to this exact transition and never include credentials in a lookup request.
    result = api.request(
        TOKENS,
        parameters={
            "output_mode": "json",
            "username": IDENTITY,
            "status": "enabled",
            "count": 100,
        },
    )
    rows = result["entry"]
    if len(rows) != int(result["paging"]["total"]):
        raise RotationRefused("The own-token list was not complete.")
    for row in rows:
        own = row["content"]["claims"]
        if own.get("sub") != IDENTITY:
            raise RotationRefused("Unexpected identity in the own-token list.")
        if own.get("aud") == audience:
            disable(api, row["name"])


def mint(api, audience, now):
    clean_orphan(api, audience)
    result = api.request(
        TOKENS,
        parameters={"output_mode": "json"},
        form={
            "name": IDENTITY,
            "audience": audience,
            "type": "static",
            "expires_on": "+90d",
        },
    )
    response = result["entry"][0]["content"]
    token = response["token"]
    entry = claims(token)
    if (
        entry["aud"] != audience
        or entry["jti"] != response["id"]
        or not now + 89 * 86400 <= entry["exp"] <= now + 91 * 86400
    ):
        raise RotationRefused(
            "Splunk returned a successor outside the requested token policy."
        )
    return token


def read_encrypted(path):
    result = subprocess.run(
        [SYSTEMD_CREDS, "decrypt", "--name=" + CREDENTIAL_NAME, str(path), "-"],
        capture_output=True,
        timeout=20,
        check=True,
    )
    return result.stdout.decode("ascii").strip()


def write_encrypted(token, path):
    subprocess.run(
        [
            SYSTEMD_CREDS,
            "encrypt",
            "--with-key=host",
            "--name=" + CREDENTIAL_NAME,
            "-",
            str(path),
        ],
        input=token.encode("ascii"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=20,
        check=True,
    )
    path.chmod(0o600)
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def rejected(api):
    try:
        api.request(CONTEXT, parameters={"output_mode": "json"})
    except RenewalRefused as error:
        if str(error) == "Splunk API returned HTTP 401.":
            return True
        raise
    return False


def retire(api_factory, token, successor_api):
    retired_api = api_factory(token)
    if not rejected(retired_api):
        disable(successor_api, claims(token)["jti"])
    if not rejected(retired_api):
        raise RotationRefused(
            "The retired credential still authenticates; cleanup can retry."
        )


def rotate(
    active_path,
    *,
    now,
    force=False,
    api_factory=Splunk,
    reader=read_encrypted,
    writer=write_encrypted,
    preflight=renew,
):
    """Resume an interrupted rotation or replace the active credential safely."""
    parent = active_path.parent
    previous = parent / ".splunk-api-token.previous.cred"
    staged = parent / ".splunk-api-token.next.cred"
    lock_fd = os.open(
        parent / ".rotation.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600
    )
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        current = reader(active_path)
        old = claims(current)
        current_api = api_factory(current)
        if previous.exists() and reader(previous) != current:
            check_role(current_api)
            retire(api_factory, reader(previous), current_api)
            previous.unlink()
            sync_directory(parent)
            print("Completed retirement of the previous Atlas service token.")
            return
        audience = AUDIENCE_PREFIX + "rotation-" + old["jti"][:24]
        if not staged.exists():
            if old["exp"] <= now:
                raise RotationRefused(
                    "The current token expired before a successor was staged."
                )
            check_role(current_api)
            if not force and old["exp"] - now > ROTATE_BEFORE:
                print("Atlas service token is valid and rotation is not due.")
                return
            minted = mint(current_api, audience, now)
            with tempfile.TemporaryDirectory(dir=parent, prefix=".rotation-") as temp:
                pending = Path(temp) / "successor.cred"
                writer(minted, pending)
                os.replace(pending, staged)
                sync_directory(parent)
        successor = reader(staged)
        entry = claims(successor)
        if (
            entry["aud"] != audience
            or entry["jti"] == old["jti"]
            or entry["exp"] <= old["exp"]
            or entry["exp"] <= now
        ):
            raise RotationRefused("The staged token does not match this rotation.")
        successor_api = api_factory(successor)
        check_role(successor_api)
        preflight(successor_api, now=now, apply=False)

        if not previous.exists():
            os.link(active_path, previous)
            sync_directory(parent)
        os.replace(staged, active_path)
        sync_directory(parent)
        if reader(active_path) != successor:
            raise RotationRefused(
                "The activated credential did not match the verified successor."
            )
        retire(api_factory, current, successor_api)
        previous.unlink()
        sync_directory(parent)
        print("Atlas service token rotated and previous token rejected by Splunk.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rotate-now", action="store_true", help="Rotate now for an end-to-end check"
    )
    args = parser.parse_args()
    try:
        rotate(ACTIVE, now=int(time.time()), force=args.rotate_now)
    except (RotationRefused, RenewalRefused) as error:
        sys.exit(str(error))
    except (
        KeyError,
        IndexError,
        OSError,
        TypeError,
        ValueError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"Token rotation stopped: {type(error).__name__}.")


if __name__ == "__main__":
    main()
