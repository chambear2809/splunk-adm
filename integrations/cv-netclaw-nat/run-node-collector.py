#!/usr/bin/env python3
"""Node-local conntrack event reader for the existing OTel filelog pipeline."""

import hashlib
import json
import ipaddress
import math
import os
import pty
import re
import subprocess
import time
from pathlib import Path

PAIR = re.compile(r"src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)")
TIME = re.compile(r"\[(\d+\.\d+)\]")
CONNTRACK = os.environ.get("CONNTRACK_BIN", "/snap/microk8s/current/usr/sbin/conntrack")
CTR = "/snap/microk8s/current/bin/ctr"
CONTAINERD = "/var/snap/microk8s/common/run/containerd.sock"
APIC = os.environ.get("APIC_ADDRESS", "10.110.7.110")
NODE = os.environ.get("NODE_ADDRESS", "")


def pod_records(
    pod_log_dir=Path("/var/log/pods"), kubelet_dir=Path("/var/lib/kubelet/pods")
):
    """Resolve unique claims from kubelet files at the time an event arrives."""
    claims = {}
    pod_dir = re.compile(
        r"^netclaw_(netclaw-[a-z0-9-]+)_([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$"
    )
    try:
        directories = list(pod_log_dir.iterdir())
    except OSError:
        return {}
    for directory in directories:
        match = pod_dir.fullmatch(directory.name)
        if not match or not directory.is_dir():
            continue
        pod_name, uid = match.groups()
        hosts = kubelet_dir / uid / "etc-hosts"
        try:
            lines = hosts.read_text(errors="strict").splitlines()
        except (OSError, UnicodeError):
            continue
        for line in lines:
            fields = line.split()
            if len(fields) != 2 or fields[1] != pod_name:
                continue
            try:
                ip = str(ipaddress.IPv4Address(fields[0]))
            except ipaddress.AddressValueError:
                continue
            claims.setdefault(ip, set()).add((pod_name, uid))
    return {
        ip: {"pod_name": next(iter(owners))[0], "pod_uid": next(iter(owners))[1]}
        for ip, owners in claims.items()
        if len(owners) == 1
    }


def running_pod(pod):
    """Require a currently running task bearing the kubelet pod identity."""
    base = [CTR, "--address", CONTAINERD, "--namespace", "k8s.io"]
    filters = (
        f'labels."io.kubernetes.pod.uid"=="{pod["pod_uid"]}",'
        f'labels."io.kubernetes.pod.namespace"=="netclaw",'
        f'labels."io.kubernetes.pod.name"=="{pod["pod_name"]}"'
    )
    try:
        containers = subprocess.check_output(
            base + ["containers", "list", "--quiet", filters],
            text=True,
            timeout=2,
            stderr=subprocess.DEVNULL,
        ).splitlines()
        running = subprocess.check_output(
            base + ["tasks", "list", "--quiet"],
            text=True,
            timeout=2,
            stderr=subprocess.DEVNULL,
        ).splitlines()
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(set(containers).intersection(running))


def envelope(line, pods, now=None):
    pairs = PAIR.findall(line)
    if len(pairs) != 2 or not re.search(r"\[NEW\]\s+(?:ipv4\s+2\s+)?tcp\b", line):
        return None
    original, reply = pairs[0], pairs[1]
    pod = pods.get(original[0])
    if not pod or original[1] != APIC or original[3] != "443":
        return None
    if reply[0] != APIC or reply[1] != NODE or reply[2] != "443":
        return None
    timestamp = TIME.search(line)
    if not timestamp:
        return None
    observed = float(timestamp.group(1))
    current = time.time() if now is None else now
    if not math.isfinite(observed) or abs(current - observed) > 5:
        return None
    try:
        if any(
            not 1 <= int(port) <= 65535
            for port in (original[2], original[3], reply[2], reply[3])
        ):
            return None
    except ValueError:
        return None
    identity = "|".join((*original, *reply, str(observed)))
    capture_id = (
        "cv-netclaw-conntrack-" + hashlib.sha256(identity.encode()).hexdigest()[:24]
    )
    return {
        "schema_version": 1,
        "capture_id": capture_id,
        "scope": "CV",
        "src": original[0],
        "dst": APIC,
        "protocol": "tcp",
        "pod_name": pod["pod_name"],
        "pod_uid": pod["pod_uid"],
        "source_port": int(original[2]),
        "destination_port": 443,
        "translated_source_ip": NODE,
        "translated_source_port": int(reply[3]),
        "translated_destination_ip": APIC,
        "translated_destination_port": 443,
        "start": observed,
        "end": observed,
        "collected_at": observed,
        "producer": "atlas:cv:netclaw:conntrack",
        "segments": [
            {
                "id": "snat",
                "label": "Kernel conntrack source NAT",
                "source": "Linux conntrack netlink",
                "reference": " ".join(":".join(pair) for pair in pairs),
                "observed_at": observed,
                "hops": [
                    {
                        "kind": "host",
                        "evidence": "observed",
                        "label": "NetClaw pod to node source NAT",
                        "device": NODE,
                        "detail": f"One conntrack record matched {original[0]}:{original[2]} to {NODE}:{reply[3]} for {APIC}:443. translated_source_port={reply[3]}.",
                    }
                ],
            }
        ],
        "notes": ["Original and reply tuples came from one kernel conntrack record."],
    }


def main():
    # Conntrack uses stdio buffering when stdout is a pipe. A pseudoterminal
    # keeps event delivery line-buffered without loading the host libc into
    # the MicroK8s snap's executable.
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(
            [
                CONNTRACK,
                "-E",
                "-p",
                "tcp",
                "--orig-dst",
                APIC,
                "--dport",
                "443",
                "-e",
                "NEW",
                "-o",
                "timestamp,extended",
            ],
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=None,
            close_fds=True,
        )
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    try:
        with os.fdopen(master, "r", encoding="utf-8") as stream:
            try:
                for line in stream:
                    pods = pod_records()
                    event = envelope(line, pods)
                    if event and running_pod(pods[event["src"]]):
                        print(json.dumps(event, separators=(",", ":")), flush=True)
            except OSError:
                # PTYs report EIO on EOF after the child closes its side.
                pass
    finally:
        if process.poll() is None:
            process.terminate()
        return_code = process.wait()
    raise RuntimeError(f"conntrack event stream exited with status {return_code}")


if __name__ == "__main__":
    main()
