# First-use source preparation

On a qualified installation, an administrator delegates activation once through
the app's local `adm_settings.conf`. For example, when the Kubernetes and DC
Networking input macros resolve to `k8s` and `cisco_dc`, this grant can prepare
endpoint identities and publish them for tenant-filtered investigations.

```ini
[preparation]
enabled = true
indexes = k8s,cisco_dc
jobs = ADM - Identity builder,ADM - Identity snapshot
output_index = adm_summary
server_seconds = 15
max_jobs = 2
```

Configure the existing persistence topology. Enable the saved search
`ADM - Source preparation bootstrap` under the installation owner with read
access to the granted inputs, write access to the preparation claims and edit
access to the granted jobs. It runs every five minutes. Each installed builder
also needs its normal search-owner read and write permissions.

Atlas checks the effective saved search and its nested Atlas macros against
the packaged definitions, allowing configured literal input and output indexes.
It runs a bounded read-only probe for qualifying records before activation.
The identity publisher waits until the lookup contains a scoped interval.
Other eligible jobs are Service binding, Interface inventory, Network client
history builder, Conversation rollup, Conversation rollup v2 and Traffic
observation rollup v2. Select the active conversation contract. A multi-source
builder needs access to every input it searches, even when only one source has
data. The server budget applies per probe.

The action records intent, enables the job, checks its state, then records
completion. An interrupted activation can resume on the next scheduled run.
Completed registrations preserve subsequent manual disables. Revoking the
grant stops new activations. Existing builders retain their configured schedules.
An enabled schedule alone does not establish historical coverage.
