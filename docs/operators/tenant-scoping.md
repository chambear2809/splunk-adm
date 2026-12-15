# Tenant scoping (opt-in)

Use Splunk role `srchFilter` on `adm_summary` so tenant viewers see only their
scope. Direct KV collection reads stay administrator-only after you install the
overlay.

## Enable

1. Enable the disabled snapshot searches: `ADM - Catalog snapshot`,
   `ADM - Scope snapshot`, `ADM - Identity snapshot`.
2. Set macro `adm_tenant_isolation` to `1`.
3. Copy [templates/multi-tenant.local.meta](templates/multi-tenant.local.meta)
   to `$SPLUNK_HOME/etc/apps/splunk_adm/local/local.meta`.
4. Create a tenant role that imports `adm_viewer` and sets:

```
srchIndexesAllowed = adm_summary
srchFilter = scope="tenant_a"
```

Setup → Tenant scoping generates the same snippet from mapped observer scopes.

Default packaged `metadata/default.meta` stays single-tenant (`adm_viewer` can
read derived KV). Do not ship the overlay as `default.meta`; Splunk Cloud
AppInspect requires `passSystemAuth = false`, so REST handlers cannot proxy
admin KV to a tenant viewer.

The identity publisher writes retained intervals to the v1 summary selector even when conversations use the v2 contract. Grant the tenant role scoped search access to both effective index names when they differ. Verify the configured role by running the identity snapshot reader and a conversation query as that viewer. Granting broad index access or testing as an administrator cannot establish isolation.

The app-readable `adm_identity_snapshot_head` lookup contains a single opaque publication generation. Keep its inherited administrator-only write permission. The reader filters indexed rows to that generation before selecting intervals. A new publication can briefly be unavailable while its events are being indexed. Upgrades need one successful new publication before interval reads are available. Old indexed events remain subject to Splunk's index retention and access controls.
