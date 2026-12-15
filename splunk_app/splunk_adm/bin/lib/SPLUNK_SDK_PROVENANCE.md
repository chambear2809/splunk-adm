# Vendored Splunk Python SDK

Atlas uses the core Splunk SDK for Python 3.0.2 on Python 3.13.

- [Official PyPI release](https://pypi.org/project/splunk-sdk/3.0.2/)
- Wheel `splunk_sdk-3.0.2-py3-none-any.whl`
- SHA-256 `513ed795ba7bc18bc51baa0a7b6ceb27028e4eb227018c111da27658930a364e`
- License `bin/lib/SPLUNK_SDK_LICENSE.txt` (Apache License 2.0)

To reproduce, download the wheel and verify its SHA-256. Replace
`bin/lib/splunklib` with the wheel's `splunklib/` directory, excluding the
optional `ai/` subtree. Preserve `splunk_sdk-3.0.2.dist-info/METADATA`
under `bin/lib/` so the HTTP handler can resolve its version. Copy `splunk_sdk-3.0.2.dist-info/licenses/LICENSE`
to `bin/lib/SPLUNK_SDK_LICENSE.txt`. The application uses the local Splunk
management API with the supplied session context. It installs no dependencies
at runtime.
