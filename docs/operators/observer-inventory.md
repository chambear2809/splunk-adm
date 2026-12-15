# Indexed observer inventory

Atlas can preview authoritative observer assignments from an indexed feed. The
packaged app keeps automatic publication disabled until the target Cloud or
Enterprise installation qualifies the writer. Preview never treats submitted
telemetry as proof.

The feed uses sourcetype `adm:observer_inventory` and schema version `1`. Each
event contains `authority`, `producer`, `assignment_id`, integer `revision`,
`observer_kind`, `observer`, `scope`, numeric `valid_from`, optional exclusive
`valid_to`, `evidence_at`, `snapshot_id`, `snapshot_at`, boolean
`snapshot_complete`, and optional boolean `removed`. An authority and producer
must be stable identifiers. A removal must carry its effective `valid_to`.
The evaluator requires an explicit removal. Absence from a snapshot alone does not close an interval.

Configure the app-merged macros only after validating the feed's producer
identity, field types, `_time` extraction, retention, and permitted routing
scopes:

```ini
adm_index_observer_inventory = index=inventory_prod
adm_observer_inventory_schema_qualified = 1
adm_observer_inventory_stale_after_seconds = 900
```

Bind each authority to the scopes it may assert and bind a separate raw
telemetry selector for its producer, index, source, stable issuer and observer
kind. The telemetry binding does not contain an observer ID. A newly provisioned
observer can therefore qualify only when its raw event carries the trusted
issuer, kind and scope. A hostname, private IP, or derived conversation summary
cannot establish assignment. Atlas requires a unique authority-qualified
revision and fresh matching raw telemetry before a preview can return `verify`.

Create a verified row in the administrator-owned `adm_inventory_authorities`
collection for each permitted binding. This example grants one provisioning
feed authority over exporters in one scope and binds its corroborating source.

```json
{
  "authority": "provisioning",
  "producer": "fabric-inventory",
  "scope": "CV",
  "observer_kind": "exporter",
  "mapping_status": "verified",
  "inventory_index": "inventory_prod",
  "inventory_source": "provisioning:assignments",
  "telemetry_index": "netflow_prod",
  "telemetry_source": "fabric:attestations",
  "telemetry_issuer": "fabric-controller",
  "telemetry_observer_kind": "exporter"
}
```

The indexed inventory must extract its schema fields at search time. The raw
attestation must extract `issuer`, `scope`, `observer_kind`, `observer` and
numeric `observed_at` in Unix seconds. Use a stable observer identifier that
the bound issuer controls. The installation owner controls both ingest paths.
Search source names alone do not authenticate the original producer.

Use the authenticated endpoint `POST /servicesNS/nobody/splunk_adm/adm/inventory-reconciliation`
for a read-only preview. Send an empty JSON object or an optional scope filter.
Atlas queries both sources with the caller's session, checks manual mappings
and evaluates every authorized scope for conflicts before filtering the response.
Decisions include the assignment, reason, evidence time and verification expiry.

The packaged inventory renewal action uses the same evaluation. When qualified
and enabled for its dedicated installation identity, it journals a changed
decision batch in `adm_inventory_decisions` using the previous revision as a
write precondition. Replaying identical evidence leaves the revision unchanged.
The decision journal and the deployed CV renewal process have separate consumers.
Keep CV renewal active until the event-time mapping and profile consumers have
passed installed qualification and the complete CV bundle can be handed over.
