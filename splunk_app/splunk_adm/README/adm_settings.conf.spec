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
