# Managed dependency alert grants

`ADM - Dependency alert grant preview` is a read-only native Splunk saved
search. It reads the administrator-owned `adm_dependency_alert_grant` lookup
and evaluates the installed scope, environment, summary contract, freshness,
and destination. It returns `delivery_candidate=1` when recent summary rows match the grant. `delivery_enabled` is always `0` in the preview. The packaged search
itself remains disabled and never invokes a webhook. A separate owner-enabled
native alert action is required for delivery.

An administrator-owned grant row supplies a stable `grant_id`, literal scope
and environment, contract `1` or `2`, a literal summary index in `index_name`, a freshness bound of 60–86400 seconds, and a destination ID.
The destination ID refers to a separately managed native alert action. Do not
place a webhook URL or credential in the grant lookup.

Before enabling a production alert, the owner must verify that the selected
summary contract, scope and environment have complete and fresh evidence. A
missing, stale, inaccessible or differently populated summary fails closed and
must leave the alert disabled. Changing the summary version, scope,
environment, or destination requires a new preview and owner grant.

Duplicate grant IDs and invalid fields suppress a candidate. An environment's
rows must match the grant's index and active contract. This preview cannot
prove continuous coverage or the binding of a native alert destination.
A separate alert needs its own revocation and delivery controls.
