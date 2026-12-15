# Deployment-settings persistence topology attestation.
# See docs/DEPLOYMENT_HEALTH.md before enabling writes.

[persistence]

write_mode = disabled | single_namespace | qualified_shc | cloud_managed
* Defaults to disabled.
* single_namespace requires one standalone search-head KV Store namespace.
* qualified_shc requires coordinated installation and qualified multi-member
  shared KV Store persistence. Independent search heads behind an LB are excluded.
* cloud_managed attests Splunk Cloud KV readiness without Enterprise PDL or SHC
  fields. Requires platform = cloud.

platform = unqualified | enterprise | cloud
* Defaults to unqualified.
* enterprise attests a reviewed Splunk Enterprise deployment.
* cloud attests Splunk Cloud Platform with write_mode = cloud_managed.

[inventory_reconciliation]
enabled = 0 | 1
* Default 0. Enable managed decision publication after installed qualification.
qualified_namespace = <string>
* Exact namespace fingerprint from the installation's qualified persistence mode.
writer = <string>
* Dedicated saved search owner with permission to publish inventory decisions.

[preparation]
enabled = true | false
* Defaults to false. Authorizes the installed bootstrap schedule to activate listed jobs.
indexes = <comma-separated literal indexes>
* Every raw input used by each selected builder must be granted.
jobs = <comma-separated saved search names>
* Supported Atlas builders and the identity snapshot publisher.
output_index = <literal summary index>
* The effective summary writer must resolve to this index.
server_seconds = <integer 1-30>
* Maximum server execution time per source probe.
max_jobs = <integer 1-16>
* Upper bound on the number of granted builders.
