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
