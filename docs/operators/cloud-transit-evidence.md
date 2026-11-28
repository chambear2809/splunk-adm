# Hybrid cloud transit backbone evidence (`cloud_transit`)

**Status:** optional, on-demand supplemental evidence. **Unqualified.** None of the three vendor Splunk add-ons (`Splunk_TA_aws` `1876`, `Splunk_TA_microsoft-cloudservices` `3110`, `Splunk_TA_google-cloudplatform` `3088`) is extracted under `research/extracted/`, and no transit feed has been live-validated in the Splunk lab.

Both `adm_index_cloud_transit` (`index=unconfigured_optional`) and `adm_cloud_transit_schema_qualified` (`0`) ship **fail-closed** so nothing is searched until an administrator completes the setup and verification steps below.

## Covered transit sensors (strictly isolated per provider and sensor)

| `CloudTransitSource` | Provider | TA (`Splunkbase`)                            | Sourcetypes (`UNQUALIFIED`)                                | Key signals                                                                                                                |
| -------------------- | -------- | -------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `aws_dx`             | AWS      | `Splunk_TA_aws` (`1876`)                     | `aws:cloudwatch`, `aws:cloudwatch:events`                  | `AWS/DX` `VirtualInterfaceBgpStatus`, `ConnectionState`, `ConnectionBps*`, EventBridge DX BGP state change                 |
| `aws_tgw`            | AWS      | `Splunk_TA_aws` (`1876`)                     | `aws:cloudwatch`                                           | `AWS/TransitGateway` `PacketDropCountBlackhole`, `PacketDropCountNoRoute`, `PacketsDropCountTTLZero`, `BytesIn`/`BytesOut` |
| `aws_natgw`          | AWS      | `Splunk_TA_aws` (`1876`)                     | `aws:cloudwatch`                                           | `AWS/NATGateway` `ErrorPortAllocation`, `PacketsDropCount`, `ActiveConnectionCount`                                        |
| `azure_expressroute` | Azure    | `Splunk_TA_microsoft-cloudservices` (`3110`) | `mscs:azure:metrics`, `mscs:resource:expressroute`         | `BgpAvailability`, `ArpAvailability`, `BitsInPerSecond`, `BitsOutPerSecond`                                                |
| `azure_vwan`         | Azure    | `Splunk_TA_microsoft-cloudservices` (`3110`) | `mscs:azure:metrics`, `mscs:resource:virtualhub`           | `BgpPeerStatus`, `PacketDropCount`, `TunnelIngressBytes`, `TunnelEgressBytes`                                              |
| `gcp_cloud_router`   | GCP      | `Splunk_TA_google-cloudplatform` (`3088`)    | `google:gcp:monitoring`, `google:gcp:compute:router`       | `router.googleapis.com/bgp/session_up`, `nat/allocated_ports`, `nat/port_usage`, `nat/dropped_sent_packets_count`          |
| `gcp_interconnect`   | GCP      | `Splunk_TA_google-cloudplatform` (`3088`)    | `google:gcp:monitoring`, `google:gcp:compute:interconnect` | `interconnect.googleapis.com/network/attachment/operational_status`, `interconnect/dropped_packets_count`                  |

## Honest evidence boundaries

- **BGP up is NOT packet delivery:** `VirtualInterfaceBgpStatus = 1`, `BgpAvailability = 100%`, `BgpPeerStatus = 1`, or `router.googleapis.com/bgp/session_up = true` only confirms control-plane BGP state on that virtual interface, ExpressRoute peering, or Cloud Router peer. It never proves end-to-end packet forwarding or return-path reachability.
- **TGW blackhole drops are sensor verdicts only:** `PacketDropCountBlackhole` and `PacketDropCountNoRoute` report drops seen by that specific Transit Gateway / attachment sensor in that interval. Zero drops does not prove delivery, and drops do not create map dependency edges or hop topology.
- **NAT Gateway port allocation is exhaustion evidence, not identity:** `ErrorPortAllocation` and GCP Cloud NAT `router.googleapis.com/nat/allocated_ports` / `router.googleapis.com/nat/port_usage` / `router.googleapis.com/nat/dropped_sent_packets_count` measure SNAT port exhaustion pressure on a gateway resource. Per [Google Cloud Monitoring metrics](https://cloud.google.com/monitoring/api/metrics_gcp_p_z#router/nat/port_usage), `nat/port_usage` is the maximum number of connections from a single VM to a single internet endpoint (`IP:port`), whereas `nat/allocated_ports` is total ports allocated across all VMs on the gateway — those two metrics have incompatible denominators and are **never** divided to fabricate a percentage (`port_usage` always reports raw ports with `Unknown` status unless a per-VM denominator exists). `router.googleapis.com/nat/dropped_sent_packets_count` with `metric.labels.reason = "OUT_OF_RESOURCES"` (`> 0`) is treated as a Cloud NAT port-exhaustion `Attention` signal. NAT Gateway public/translated addresses are never treated as workload identity.
- **AWS Direct Connect state metrics (`ConnectionState`, `VirtualInterfaceBgpStatus`) & `aws_natgw` dimensions:** Direct Connect state metrics prefer `Minimum` over `Average` so fractional interval flaps (`0 < v < 1`) are surfaced as `Attention` rather than masked as `OK`. `aws_natgw` nested `dimensions.NatGatewayId` shape remains unverified against `Splunk_TA_aws` (`1876`, which emits `metric_dimensions`) and stays `UNQUALIFIED`.
- **No cross-provider or cross-sensor summing:** AWS, Azure, and GCP queries run separately with no `join`, `append`, or `multisearch`, and counters are never summed across clouds or across DX, TGW, and NATGW sensors.
- **Not covered vs. None observed vs. Unknown (lower-bound downgrade):** Unselected, staged, or unqualified (`adm_cloud_transit_schema_qualified=0`) sources return **Not covered** without running a search. Qualified complete searches with zero rows and no caps/rejections/oversized rows return **None observed** (which never proves traffic absence). Any partial or lower-bound result (`isLowerBound`: non-`complete` state, `inputCapped`, `outputCapped`, `rejected > 0`, `oversized > 0`, or `configurationChanged`), or any observation with `Unknown` status (such as `nat/port_usage` without `nat/allocated_ports`), downgrades `OK` / `None observed` to **Unknown** so hidden exhaustion or drops are never reported healthy.

## Operator setup steps

1. **Install vendor TAs (official unmodified Splunkbase packages):**
   - **AWS (`1876`):** Install `Splunk_TA_aws` on a Heavy Forwarder / search tier. Configure `aws_cloudwatch` inputs for namespaces `AWS/DX`, `AWS/TransitGateway`, and `AWS/NATGateway` (and optionally SQS/EventBridge `aws:cloudwatch:events` for Direct Connect BGP events).
   - **Azure (`3110`):** Install `Splunk_TA_microsoft-cloudservices` on a Heavy Forwarder / search tier. Configure `mscs_azure_metrics` for `Microsoft.Network/expressRouteCircuits` and `Microsoft.Network/virtualHubs`.
   - **GCP (`3088`):** Install `Splunk_TA_google-cloudplatform` on a Heavy Forwarder / search tier. Configure `google_cloud_monitor` for `router.googleapis.com/*` and `interconnect.googleapis.com/*`.
2. **Configure `adm_index_cloud_transit`:** Replace `index=unconfigured_optional` in `local/macros.conf` with your reviewed literal index selector (for example `index=cloud_transit` or `(index=aws_cw OR index=azure_mon OR index=gcp_mon)`).
3. **Register `adm_observer_scope` mappings:** Add one `verified` mapping per collecting Splunk `host` with `observer_kind = "cloud_transit"`, `observer` equal to the exact lowercase `host`, and `scope` equal to your routing scope. Populate optional labelled context fields as applicable:
   - `account_id` (AWS 12-digit account ID; mismatch with event `account_id` fails closed)
   - `subscription_id` (Azure subscription UUID; mismatch with event `subscriptionId` fails closed)
   - `gcp_project_id` (GCP project ID; mismatch with event `project_id` fails closed)
   - `region` (cloud region)
   - `transit_resource_id` (primary DX/TGW/NATGW/ExpressRoute/VWAN/Cloud Router resource ID)
     All five fields are **labelled context only** and never establish endpoint identity.
4. **Select and qualify:** Select `cloud_transit` in Setup (`staged` or `active`), compare sanitized Splunk readback against the AWS/Azure/GCP consoles for BGP state, blackhole drops, and NAT port allocation, and only then set `adm_cloud_transit_schema_qualified = 1`.

## Caps and privacy

- Bounded search: source-identifying predicates (namespace/metric names/EventBridge source) are pushed into the base search before `| head 10001`, `| head 10001` runs strictly **before** `spath` projection, `input_count` is computed over all rows read right after `| head 10001` (before the post-projection `| where` filter so `input_capped` reflects actual rows read), and at most 64 newest records plus one `supplemental_completion` row are returned, with 30 s server / 35 s client deadlines and 3600 s late-delivery lookahead.
- Never projects `_raw`, credentials, tokens, cookies, SQL text, SNMP communities/varbinds, sFlow `http_url`/`src_user`/`dest_user`, or user identifiers.
