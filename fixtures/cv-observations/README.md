# Cisco Validated NetClaw observation fixture

This fixture is a sanitized, shape-preserving replay of the Cisco Validated
NetClaw lookup documented in `docs/validation/AGENT_OBSERVABILITY.md`.
It combines the observations that were independently visible during the
December 14 validation window:

- model-selected APIC read-only tool execution with an HTTP success result
- bidirectional Hubble flow records for the NetClaw pod and APIC listener
- node and fabric NetFlow observations for the same time window
- a deliberate `nat_status=not_collected` gap

Addresses, names, IDs, ports and timestamps are synthetic. They retain the
field relationships needed to test Atlas correlation. This fixture does not
claim an ESXi uplink, ACI leaf or spine hop. It must not be used to infer NAT
translation when the collector is disabled.

The source evidence was read-only validation material already present in this
repository. No credentials, tokens, raw Cloud events or customer data are
included. Regenerate or replace the fixture only after a new sanitized review.

## Live metadata check

On December 14, 2026, a read-only MicroK8s check found both NetClaw
deployments ready, five ready Cilium agents and Hubble enabled. The export
allowlist mentioned NetClaw and TeaStore. The configured field mask and
field names seen in a bounded local sample are in `live_metadata.json`.
Two samples on nodes running NetClaw workloads contained 3,000 and 2,804
records. Neither contained a matching NetClaw namespace. That result says
nothing about delivery outside the sampled files or ingestion in Cloud.
Only field names, configuration flags and aggregate counts were retained.

## Replay boundaries

The synthetic lookup includes one representative record per direction for
each network source. Only application spans and the result carry a trace
identifier. Network observations use distinct pod and node addresses with a
matching port. The original validation did not prove the translation. The
synthetic ACI inventory tests snapshot parsing separately from flow evidence.
