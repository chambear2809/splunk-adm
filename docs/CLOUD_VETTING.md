# Splunk Cloud vetting readiness

This page records local Splunk AppInspect results for the packaged app and the
disposition of every warning. Local AppInspect results do not establish Splunk
Cloud acceptance, runtime qualification or manual-review approval. Splunk Cloud
vetting has previously reported AppInspect 4.4.0 with the `private_victoria` tag
for uploaded archives (see [feature delivery](FEATURE_DELIVERY.md)).

## How to reproduce

Use a throwaway virtual environment outside the repository. AppInspect 4.4.0
supports Python 3.8, 3.9 and 3.13 according to its runtime check; this run used
Python 3.11, the version the CI frontend job uses. An earlier run under Python
3.14 failed analyzer initialization and was not counted.

```sh
python3.11 -m venv /tmp/appinspect-venv
/tmp/appinspect-venv/bin/pip install --index-url https://pypi.org/simple 'splunk-appinspect==4.4.0'
/tmp/appinspect-venv/bin/splunk-appinspect list tags
npm ci --registry=https://registry.npmjs.org --ignore-scripts
npm run package
# On Apple Silicon with Homebrew CA certificates, if Python lacks a trusted CA
if [ -z "${SSL_CERT_FILE:-}" ] && [ -r /opt/homebrew/etc/ca-certificates/cert.pem ]; then
  export SSL_CERT_FILE=/opt/homebrew/etc/ca-certificates/cert.pem
fi
python3 tools/check_release.py --dist dist
/tmp/appinspect-venv/bin/splunk-appinspect inspect "dist/splunk_adm-$(node -p 'require("./package.json").version').tar.gz" \
  --mode precert --max-messages=all --included-tags cloud \
  --included-tags private_victoria --included-tags private_classic \
  --output-file /tmp/atlas-appinspect.json
python3 tools/check_appinspect.py /tmp/atlas-appinspect.json --enforce-policy
```

CI runs one inspection with all three `--included-tags` options. That run
covers all 251 checks selected by the three tags individually (`cloud` 248,
`private_victoria` 244, `private_classic` 245). Keep raw reports outside Git;
they contain file paths and message text.

## Local 0.10.11 candidate (2026-12-15)

AppInspect 4.4.0 on Python 3.13 ran the combined Cloud and private tags.
The 251 checks produced 141 successes, 103 inapplicable checks, one skip,
six warnings and zero errors, failures or future failures.

- **Trusted libraries.** Python could not verify the CDN certificate with
  its default trust store on the review Mac. The Homebrew CA bundle above
  allowed the updater to download the latest data. A second run reported
  `Trusted libraries up to date.` Check the console before relying on the
  report. On other hosts use the approved CA bundle for that environment.
- **Python SDK.** AppInspect detected 3.0.2 and reported “No action required
  at this time.” It still categorizes detection as a warning. The wheel's
  distribution metadata is required by the SDK's HTTP handler. The isolated
  release test checks the request without system site packages.
- **Configuration replication.** Retain the warning. Each member must
  independently qualify for writes. Replicating operator attestations could
  enable writes on an unqualified member. See [deployment health](DEPLOYMENT_HEALTH.md).
  KV collection replication is configured separately.
- The remaining warnings cover Python compatibility, KV collections, process
  supervision and IP-like version strings. The package ID check remains skipped.

## Review policy

The [CI workflow](../.github/workflows/ci.yml) requests every message. The
[warning policy](../tools/appinspect-warnings.json) records the reviewed
messages by check. CI ignores line offsets and allows resolved findings.
It rejects incomplete tag coverage, truncated messages, extra occurrences,
changed messages, new warnings, errors, failures and future failures.
Review the source and the packaged file before changing either inventory.
Never regenerate an allowlist from an unreviewed report.

### Address review

The unrestricted report went from 40 to 30 address matches. The remaining
matches are Splunk and V8 versions, documentation addresses and multicast
examples. The release check independently limits dotted IPv4 literals by
[file and occurrence count](../tools/packaged-ipv4.json), including frontend
bundles and network ranges AppInspect misses. Retain classification ranges,
loopback and broadcast constants. Keep deployment addresses out of shipped
examples. The Protocols bundle uses the IGMP general-query address and the IPv4 multicast prefix once each for group classification. This literal check does not detect dynamically constructed addresses.

### Process execution review

The five AppInspect messages cover two Atlas Python worker launches, two
cleanup operations and the vendored SDK's Windows launcher. Atlas does not
invoke that launcher. For the Atlas workers, review the executable, isolated
`-I` mode, restricted environment, credential transport over stdin, bounded
I/O and deadline handling. Preserve process-group cleanup and admission limits
when changing [request supervision](CASE_REQUEST_SUPERVISION.md).
Five additional direct `subprocess.run` calls use fixed Splunk `btool`
read commands with three-second timeouts.

All 29 transport and supervisor tests passed in a network-disabled Linux
Python 3.13 container, including descendant cleanup, timeout recovery, slot
contention and credential handling. [Process policy tests](../tests/test_process_policy.py)
check the direct launch inventory and selected arguments. Review indirect
calls and upstream SDK changes separately.

### Replication review

See the [configuration replication policy](CONFIGURATION_REPLICATION.md)
for all nine custom configuration files and 26 KV collections. Each search
head must independently qualify for writes. The test inventory preserves
the two existing indexer lookups and prevents silent changes to the other 24.

## Results for the 0.10.0 working tree (2026-11-26)

Archive `dist/splunk_adm-0.10.0.tar.gz`, build `1795725206`, SHA-256
`a61d35c0df4197362482b89ff24fbf12a118796f785346479a540ad656653ac2`. Packaging
stamps a new build number, so a rebuilt archive has a different hash and needs
its own run.

| AppInspect | Tags                      | Success | Warning | Failure | Error | Skipped | N/A |
| ---------- | ------------------------- | ------- | ------- | ------- | ----- | ------- | --- |
| 4.4.0      | `cloud`                   | 139     | 6       | 0       | 0     | 1       | 102 |
| 4.4.0      | `private_victoria`        | 137     | 6       | 0       | 0     | 1       | 100 |
| 4.4.0      | `private_classic`         | 138     | 6       | 0       | 0     | 1       | 100 |
| 4.4.0      | all three (CI)            | 141     | 6       | 0       | 0     | 1       | 103 |
| 4.3.1      | `cloud` (previous CI pin) | 139     | 6       | 0       | 0     | 1       | 100 |

No run reported a failure, error or future failure. `tools/check_appinspect.py`
passed for every report. Each run reported the same six warnings and one skip.

## Historical 0.10.0 warning dispositions

| Check                                  | Finding                                                                                             | Disposition                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `check_for_python_script_existence`    | 89 Python files trigger the generic Python 2/3 migration notice.                                    | Accepted. Informational; the code targets Python 3.13 only and every extension point declares `python.required = 3.13`.                                                                                                                                                                                                                                                                                                                                                 |
| `check_custom_conf_replication`        | Custom `adm_*.conf` files without a `[shclustering]` replication declaration in `server.conf`.      | Accepted by design. Operator attestation files are intentionally not replicated; see [deployment health](DEPLOYMENT_HEALTH.md). No `server.conf` override is shipped to silence this warning.                                                                                                                                                                                                                                                                           |
| `check_collections_conf`               | The app ships `collections.conf`.                                                                   | Accepted. The check states that no action is required. KV collection ACLs are enforced by `metadata/default.meta` and `tools/check_release.py`.                                                                                                                                                                                                                                                                                                                         |
| `check_python_sdk_version`             | Bundled Splunk SDK for Python 2.1.1; the check recommends 3.0.0 or later.                           | **Needs follow-up.** Upgrading the SDK touches every REST handler and needs its own compatibility review and lab run. It is out of scope for configuration and packaging changes.                                                                                                                                                                                                                                                                                       |
| `check_for_possible_threading`         | `subprocess.Popen` and `os.killpg` in `bin/adm_cases_lib/transport.py` and `request_supervisor.py`. | **Needs Splunk review.** The cases handler isolates each request in a bounded `python -I` worker process with a fixed environment, three slots and process-group cleanup ([case request supervision](CASE_REQUEST_SUPERVISION.md)). Removing it would weaken request isolation.                                                                                                                                                                                         |
| `check_hostnames_and_ips`              | Addresses in code and packaged docs. AppInspect lists 24 messages and suppresses 10.                | Accepted after follow-up: Splunk version strings (`10.6.0.5`, `10.6.1.1`), a V8 version string, RFC 1918, multicast and documentation ranges used for classification in `macros.conf`, loopback addresses and RFC 5737 examples. The two internal qualification records containing a private lab address (`docs/FEATURE_QUALIFICATION.json` and `docs/FEATURE_DELIVERY.md`) are no longer packaged (kept in the repository only, enforced by `tools/check_release.py`). |
| `check_for_valid_package_id` (skipped) | No `app.manifest`.                                                                                  | Accepted. The skip is not evidence of a validated package ID. Add an `app.manifest` only together with packaging and release-gate support.                                                                                                                                                                                                                                                                                                                              |

## Other items reviewed

- **Simple XML dashboards with custom JavaScript.** All eleven views are Simple
  XML `version="1.1"` dashboards that load `script="pages/atlas.js"` and
  `stylesheet="adm.css"` into a single `<html>` panel. `check_for_splunk_js`,
  `check_simplexml_standards_version`, `check_html_dashboards` and the
  `splunkjs` deprecation checks all pass. Splunk's manual Cloud review can still
  examine custom dashboard JavaScript; this needs Splunk review rather than a
  configuration change.
- **`web.conf` exposure of `configs/v1/conftypes/macros/stanzas:get`.**
  `check_web_conf` passes. The exposure is limited to `POST` on that exact
  read-only stanza lookup, and Splunk still requires the caller's own
  `list_conf_objects` capability ([security](SECURITY.md)). `tools/check_release.py` rejects any
  broadened pattern or method. Because it exposes a core endpoint rather than an
  app handler, flag it for Splunk review.
- **`python.required`.** The `adm_recovery` alert action declared
  `python.required = 3.9,3.13`. AppInspect accepted this because 3.13 is present,
  and Splunk selects the newest listed version. Splunk Cloud disables Python 3.9,
  and every other shipped extension point requires 3.13 only, so the action now
  declares `3.13`, which `tools/check_release.py` enforces. The legacy
  `python.version = python3` selector remains because AppInspect 4.4.0 still
  checks it.
- **Subprocess use in the cases handler.** Besides the worker processes above,
  `bin/adm_cases_lib/splunk_host.py` runs `$SPLUNK_HOME/bin/splunk btool` with a
  fixed argument list, a three-second timeout and a 16 KiB output cap to read
  this app's own control stanzas and the global `shclustering` state. AppInspect
  does not flag it. Executing the Splunk CLI from an app handler is a likely
  manual-review question on Cloud, where case persistence is not supported (see
  [feature delivery](FEATURE_DELIVERY.md)). **Needs Splunk review.**
- **`app.conf`.** `[id]`, `[launcher]` and `[package]` declare a matching
  `splunk_adm` identity and version; `check_for_updates = false`; packaging adds
  `[install] build`. All `app.conf` checks pass.
- **Reload triggers.** Every custom configuration file has a
  `reload.<conf> = simple` trigger. `check_for_trigger_stanza`,
  `check_reload_trigger_for_all_custom_confs`, `check_reload_trigger_for_meta` and
  `check_reload_trigger_value` pass. `tools/check_release.py` requires the
  triggers, which closes the 0.9.0 Cloud vetting failure.
