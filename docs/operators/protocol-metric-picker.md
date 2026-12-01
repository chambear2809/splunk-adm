# Operator Guide: Protocol Metric Picker

Every protocol workbench (except standalone Multicast) includes a shared **Add metrics** control in the header. Use it to surface extra allowlisted metrics in the row detail drawer without editing profiles or SPL.

## What it does

- The control is an icon-only gauge button (`title="Add metrics"`). The catalog stays out of the DOM until you open it, so the chrome-word budget is unchanged.
- Always-on KPI tiles (up to four per lens) stay as they are. Extra picks never add a fifth KPI tile.
- Extra values appear under **Added metrics** in the row detail drawer, formatted by metric type (raw integers for ports/ASNs/VLANs/IDs, decimals for dBm/rates, percentages, bytes, and durations).
- Missing telemetry stays **Not covered** (or downgrades to **Unknown** when sources are partial, capped, blocked, unavailable, Estimate-only, or stale-config) — Atlas never invents zeros.
- Selections persist in the URL as `p_xmet=id1,id2` (max 8 extras). Toggling extras updates the open drawer immediately without closing it or re-running SPL.

## Safety boundaries

- Extra ids must already be in that lens’s field allowlist (`LENS_FIELD_ALLOWLISTS[lens]`). Unknown or pinned ids are dropped; wildcards (`*`) and malformed tokens fail closed.
- Every `| mstats` catalog entry uses a literal metric name (`METRIC_NAME_RE`, no wildcards) and declares a `sourceGroup` so metrics can never be merged across unrelated sources or dimensions.
- `validateSpecsAndDimensions` rejects duplicate aliases and alias-vs-`BY`-dimension collisions.

## URL contract

| Parameter | Meaning |
| --- | --- |
| `p_xmet` | Comma-separated extra catalog ids for the active `p_lens`. Pinned KPI ids are ignored. Empty or all-unknown values omit the parameter. |

Example: `?p_lens=ai_fabric&p_scope=dc-east&p_xmet=symbol_errors,vl15_dropped`

## Adding a catalog entry

Do not add a UI-only alias. A new extra must:

1. Already exist on `LENS_FIELD_ALLOWLISTS[lens]` (or be added there with TA/OTel grounding).
2. Use `METRIC_ALIAS_RE` / `METRIC_NAME_RE` (no wildcards).
3. Declare `rowProp` (matching the normalized `RowT` property) and an explicit `format` (`count`, `integer`, `decimal`, `percent`, `bytes`, `duration_ms`, or `duration_us`).
4. For `kind: "mstats"`, declare its exact `sourceGroup`.
5. Stay unpinned unless it is one of the lens's always-on KPI tiles.
