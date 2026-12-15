# Configuration and replication policy

Application Atlas keeps deployment authority local to each search head. A
configuration change that qualifies one member for writes must not silently
qualify another member. The app therefore ships no `server.conf` or
`[shclustering]` override. Operators distribute and attest
`local/adm_settings.conf` independently on every qualified member, following
the procedure in [Deployment health](DEPLOYMENT_HEALTH.md).

## Policy for packaged configuration

Deploy the same reviewed defaults on every member. Distribute overrides
through the supported deployment process and verify effective settings on
each target. Keep each member's approval independent.

| Files under `default/`                                                 | Operator decision                                                                          |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `adm_settings.conf`                                                    | Leave writes disabled and the platform unqualified until that member passes qualification. |
| `adm_recovery.conf`, `adm_dependency_watch.conf`, `adm_baselines.conf` | Review recovery and scheduling settings on every target before activation.                 |
| `adm_aci_bindings.conf`, `adm_aci_poll.conf`, `adm_identity.conf`      | Verify source bindings, reader profiles and identity scope for each deployment.            |
| `adm_investigations.conf`, `adm_logging.conf`                          | Distribute reviewed investigation and logging defaults with the app.                       |

## Indexer lookup replication

The [Splunk KV Store reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.6/kv-store-endpoints/kv-store-endpoint-descriptions)
defines `replicate` as distribution to indexers for lookups. Search head cluster
KV synchronization and configuration replication are separate mechanisms.

- Only `adm_observer_scope` and `adm_network_source_scope` explicitly enable indexer replication.
- `adm_saved_views`, `adm_business_ownership`, `adm_change_assertions` and
  `adm_inventory_decisions` explicitly disable it.
- The other 20 collections omit the option and inherit Splunk's default of false.
  Keep their data off indexers unless a reviewed distributed lookup needs it.

## CI guardrails

[Replication tests](../tests/test_configuration_replication.py) compare the full
configuration and collection inventories, including omitted versus explicit
settings. They reject a packaged `server.conf` and check the default write gate.
Review changes to this list alongside the affected searches and deployment
procedure. Verify each member's effective configuration separately during rollout.
