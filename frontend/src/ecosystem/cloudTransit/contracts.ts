import { RECORD_BYTES } from "../shared";
import type { CloudTransitContract, CloudTransitSource } from "./types";

/** Flow/metric export delay tolerance (CloudWatch/Azure Monitor/GCP Monitoring). */
export const CLOUD_TRANSIT_LATE_SECONDS = 3600;

export const CLOUD_TRANSIT_COLUMNS = [
  "ct_shape",
  "ct_provider",
  "ct_namespace",
  "ct_metric_name",
  "ct_metric_value",
  "ct_metric_unit",
  "ct_statistic",
  "ct_period_seconds",
  "ct_timestamp",
  "ct_resource_id",
  "ct_sub_resource_id",
  "ct_account_id",
  "ct_subscription_id",
  "ct_gcp_project_id",
  "ct_region",
  "ct_bgp_state",
  "ct_status_detail",
  "ct_source_match",
  "ct_parse_ok",
] as const;

const AWS_METRIC_PROJECTION: readonly string[] = [
  '| eval ct_provider="aws", ct_shape=if(isnotnull(spath(_raw,"namespace")) AND isnotnull(coalesce(spath(_raw,"metric_name"),spath(_raw,"MetricName"))),"aws_cw_metric",null())',
  '| eval ct_namespace=spath(_raw,"namespace"), ct_metric_name=coalesce(spath(_raw,"metric_name"),spath(_raw,"MetricName")), ct_bgp_state=null()',
  '| eval ct_metric_value=if(ct_metric_name="ActiveConnectionCount",coalesce(spath(_raw,"Maximum"),spath(_raw,"Average"),spath(_raw,"Sum"),spath(_raw,"Minimum"),spath(_raw,"SampleCount")),coalesce(spath(_raw,"Sum"),spath(_raw,"Maximum"),spath(_raw,"Average"),spath(_raw,"Minimum"),spath(_raw,"SampleCount")))',
  '| eval ct_metric_unit=coalesce(spath(_raw,"unit"),spath(_raw,"Unit")), ct_statistic=if(ct_metric_name="ActiveConnectionCount",case(isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",true(),null()),case(isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",true(),null())), ct_period_seconds=coalesce(spath(_raw,"Period"),spath(_raw,"period"))',
  '| eval ct_timestamp=coalesce(spath(_raw,"Timestamp"),spath(_raw,"timestamp"),spath(_raw,"time")), ct_account_id=coalesce(spath(_raw,"account_id"),spath(_raw,"account")), ct_subscription_id=null(), ct_gcp_project_id=null(), ct_region=spath(_raw,"region"), ct_status_detail=null()',
];

const AWS_DX_PROJECTION: readonly string[] = [
  '| eval ct_provider="aws", ct_eb_source=spath(_raw,"source"), ct_eb_bgp=spath(_raw,"detail.bgpStatus")',
  '| eval ct_shape=case(isnotnull(ct_eb_bgp) AND ct_eb_source="aws.directconnect","aws_dx_event",isnotnull(spath(_raw,"namespace")) AND isnotnull(coalesce(spath(_raw,"metric_name"),spath(_raw,"MetricName"))),"aws_cw_metric",true(),null())',
  '| eval ct_namespace=coalesce(spath(_raw,"namespace"),if(ct_shape="aws_dx_event","AWS/DX",null())), ct_metric_name=coalesce(spath(_raw,"metric_name"),spath(_raw,"MetricName"),if(ct_shape="aws_dx_event","VirtualInterfaceBgpEvent",null())), ct_bgp_state=lower(ct_eb_bgp)',
  '| eval ct_metric_value=if(ct_shape="aws_cw_metric" AND in(ct_metric_name,"ConnectionState","VirtualInterfaceBgpStatus"),coalesce(spath(_raw,"Minimum"),spath(_raw,"Average"),spath(_raw,"Maximum"),spath(_raw,"Sum"),spath(_raw,"SampleCount")),coalesce(spath(_raw,"Average"),spath(_raw,"Sum"),spath(_raw,"Maximum"),spath(_raw,"Minimum"),spath(_raw,"SampleCount"),case(ct_bgp_state="up","1",ct_bgp_state="down","0",true(),null())))',
  '| eval ct_metric_unit=coalesce(spath(_raw,"unit"),spath(_raw,"Unit"),if(ct_shape="aws_dx_event","State",null())), ct_statistic=if(ct_shape="aws_cw_metric" AND in(ct_metric_name,"ConnectionState","VirtualInterfaceBgpStatus"),case(isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",true(),null()),case(isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",ct_shape="aws_dx_event","Event",true(),null())), ct_period_seconds=coalesce(spath(_raw,"Period"),spath(_raw,"period"))',
  '| eval ct_timestamp=coalesce(spath(_raw,"Timestamp"),spath(_raw,"timestamp"),spath(_raw,"time")), ct_account_id=coalesce(spath(_raw,"account_id"),spath(_raw,"account")), ct_subscription_id=null(), ct_gcp_project_id=null(), ct_region=spath(_raw,"region"), ct_status_detail=coalesce(spath(_raw,"detail.reason"),spath(_raw,"detail-type"))',
];

const AZURE_COMMON_PROJECTION: readonly string[] = [
  '| eval ct_provider="azure", ct_resource_id=coalesce(spath(_raw,"resourceId"),spath(_raw,"resource_id")), ct_metric_name=coalesce(spath(_raw,"metricName"),spath(_raw,"metric_name"))',
  '| eval ct_shape=if(isnotnull(ct_resource_id) AND isnotnull(ct_metric_name),"azure_metric",null())',
  '| eval ct_namespace=case(match(lower(ct_resource_id),"expressroutecircuits"),"Microsoft.Network/expressRouteCircuits",match(lower(ct_resource_id),"virtualhubs|vpngateways|expressroutegateways"),"Microsoft.Network/virtualHubs",true(),spath(_raw,"namespace"))',
  '| eval ct_metric_value=coalesce(spath(_raw,"average"),spath(_raw,"total"),spath(_raw,"maximum"),spath(_raw,"minimum"),spath(_raw,"metric_value")), ct_metric_unit=coalesce(spath(_raw,"unit"),"Count"), ct_statistic=coalesce(spath(_raw,"aggregationType"),"Average")',
  '| eval ct_period_seconds=case(spath(_raw,"timeGrain")="PT1M","60",spath(_raw,"timeGrain")="PT5M","300",spath(_raw,"timeGrain")="PT15M","900",true(),spath(_raw,"period_seconds")), ct_timestamp=coalesce(spath(_raw,"time"),spath(_raw,"timestamp"))',
  '| eval ct_account_id=null(), ct_subscription_id=coalesce(spath(_raw,"subscriptionId"),spath(_raw,"subscription_id")), ct_gcp_project_id=null(), ct_region=coalesce(spath(_raw,"location"),spath(_raw,"region"))',
  '| eval ct_sub_resource_id=coalesce(spath(_raw,"dimensions.peeringName"),spath(_raw,"dimensions.bgpPeerIp"),spath(_raw,"dimensions.hubName")), ct_bgp_state=lower(spath(_raw,"dimensions.bgpState")), ct_status_detail=coalesce(spath(_raw,"dimensions.peeringName"),spath(_raw,"dimensions.connectionName"))',
  "| eval ct_parse_ok=if(isnotnull(ct_shape) AND isnotnull(ct_timestamp) AND isnotnull(ct_metric_name) AND isnotnull(ct_metric_value) AND isnotnull(ct_resource_id) AND isnotnull(ct_namespace),1,0)",
];

const GCP_COMMON_PROJECTION: readonly string[] = [
  '| eval ct_provider="gcp", ct_metric_name=coalesce(spath(_raw,"metric.type"),spath(_raw,"metric_type"))',
  '| eval ct_namespace=case(match(ct_metric_name,"^router\\.googleapis\\.com/"),"router.googleapis.com",match(ct_metric_name,"^interconnect\\.googleapis\\.com/"),"interconnect.googleapis.com",true(),null())',
  '| eval ct_resource_id=coalesce(spath(_raw,"resource.labels.router_name"),spath(_raw,"resource.labels.interconnect_name"),spath(_raw,"resource.labels.attachment_name"),spath(_raw,"resource.labels.router_id"))',
  '| eval ct_shape=if(isnotnull(ct_metric_name) AND isnotnull(ct_resource_id),"gcp_metric",null())',
  '| eval ct_bool_raw=spath(_raw,"value.boolValue"), ct_metric_value=coalesce(spath(_raw,"value.doubleValue"),spath(_raw,"value.int64Value"),case(ct_bool_raw="true","1",ct_bool_raw="false","0",true(),null()),spath(_raw,"metric_value"))',
  '| eval ct_metric_unit=coalesce(spath(_raw,"unit"),if(spath(_raw,"valueType")="BOOL","Boolean","Count")), ct_statistic=coalesce(spath(_raw,"metricKind"),"GAUGE"), ct_period_seconds=spath(_raw,"period_seconds")',
  '| eval ct_timestamp=coalesce(spath(_raw,"interval.endTime"),spath(_raw,"interval.startTime"),spath(_raw,"timestamp")), ct_account_id=null(), ct_subscription_id=null(), ct_gcp_project_id=coalesce(spath(_raw,"resource.labels.project_id"),spath(_raw,"project_id")), ct_region=coalesce(spath(_raw,"resource.labels.region"),spath(_raw,"region"))',
  '| eval ct_sub_resource_id=coalesce(spath(_raw,"metric.labels.bgp_peer_ip"),spath(_raw,"resource.labels.attachment_name"),spath(_raw,"metric.labels.vlan_attachment"),spath(_raw,"resource.labels.gateway_name"),spath(_raw,"metric.labels.gateway_name")), ct_bgp_state=case(ct_metric_name="router.googleapis.com/bgp/session_up" AND ct_metric_value="1","up",ct_metric_name="router.googleapis.com/bgp/session_up" AND ct_metric_value="0","down",true(),null()), ct_status_detail=coalesce(spath(_raw,"metric.labels.reason"),spath(_raw,"resource.type"),spath(_raw,"metricKind"))',
  "| eval ct_parse_ok=if(isnotnull(ct_shape) AND isnotnull(ct_timestamp) AND isnotnull(ct_metric_name) AND isnotnull(ct_metric_value) AND isnotnull(ct_resource_id) AND isnotnull(ct_namespace),1,0)",
];

const oversized = "len(_raw)>" + RECORD_BYTES;

export const AWS_DX_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "aws_dx",
  provider: "aws",
  namespace: "AWS/DX",
  label: "AWS Direct Connect",
  producer: "Splunk Add-on for AWS (UNQUALIFIED)",
  splunkbaseId: "1876",
  observerKind: "cloud_transit",
  sourcetypes: ["aws:cloudwatch", "aws:cloudwatch:events"],
  qualified: false,
  projection: [
    ...AWS_DX_PROJECTION,
    '| eval ct_resource_id=coalesce(spath(_raw,"dimensions.VirtualInterfaceId"),spath(_raw,"dimensions.ConnectionId"),spath(_raw,"detail.virtualInterfaceId"),spath(_raw,"detail.connectionId")), ct_sub_resource_id=coalesce(spath(_raw,"dimensions.ConnectionId"),spath(_raw,"detail.connectionId"))',
    "| eval ct_parse_ok=if(isnotnull(ct_shape) AND isnotnull(ct_timestamp) AND isnotnull(ct_metric_name) AND isnotnull(ct_metric_value) AND isnotnull(ct_resource_id),1,0)",
    '| eval ct_source_match=if(ct_namespace="AWS/DX" AND in(ct_metric_name,"VirtualInterfaceBgpStatus","ConnectionState","ConnectionBpsIngress","ConnectionBpsEgress","ConnectionPpsIngress","ConnectionPpsEgress","VirtualInterfaceBgpEvent"),1,0)',
    "| fields - ct_eb_source ct_eb_bgp",
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const AWS_TGW_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "aws_tgw",
  provider: "aws",
  namespace: "AWS/TransitGateway",
  label: "AWS Transit Gateway",
  producer: "Splunk Add-on for AWS (UNQUALIFIED)",
  splunkbaseId: "1876",
  observerKind: "cloud_transit",
  sourcetypes: ["aws:cloudwatch"],
  qualified: false,
  projection: [
    ...AWS_METRIC_PROJECTION,
    '| eval ct_resource_id=coalesce(spath(_raw,"dimensions.TransitGateway"),spath(_raw,"dimensions.TransitGatewayAttachment")), ct_sub_resource_id=spath(_raw,"dimensions.TransitGatewayAttachment")',
    "| eval ct_parse_ok=if(isnotnull(ct_shape) AND isnotnull(ct_timestamp) AND isnotnull(ct_metric_name) AND isnotnull(ct_metric_value) AND isnotnull(ct_resource_id),1,0)",
    '| eval ct_source_match=if(ct_namespace="AWS/TransitGateway" AND in(ct_metric_name,"PacketDropCountBlackhole","PacketDropCountNoRoute","PacketsDropCountTTLZero","BytesIn","BytesOut","PacketsIn","PacketsOut"),1,0)',
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const AWS_NATGW_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "aws_natgw",
  provider: "aws",
  namespace: "AWS/NATGateway",
  label: "AWS NAT Gateway",
  producer: "Splunk Add-on for AWS (UNQUALIFIED)",
  splunkbaseId: "1876",
  observerKind: "cloud_transit",
  sourcetypes: ["aws:cloudwatch"],
  qualified: false,
  projection: [
    ...AWS_METRIC_PROJECTION,
    '| eval ct_resource_id=spath(_raw,"dimensions.NatGatewayId"), ct_sub_resource_id=null()',
    "| eval ct_parse_ok=if(isnotnull(ct_shape) AND isnotnull(ct_timestamp) AND isnotnull(ct_metric_name) AND isnotnull(ct_metric_value) AND isnotnull(ct_resource_id),1,0)",
    '| eval ct_source_match=if(ct_namespace="AWS/NATGateway" AND in(ct_metric_name,"ErrorPortAllocation","PacketsDropCount","ConnectionAttemptCount","ConnectionEstablishedCount","ActiveConnectionCount","BytesInFromDestination","BytesOutToDestination","BytesInFromSource","BytesOutToSource"),1,0)',
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const AZURE_EXPRESSROUTE_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "azure_expressroute",
  provider: "azure",
  namespace: "Microsoft.Network/expressRouteCircuits",
  label: "Azure ExpressRoute",
  producer: "Splunk Add-on for Microsoft Cloud Services (UNQUALIFIED)",
  splunkbaseId: "3110",
  observerKind: "cloud_transit",
  sourcetypes: ["mscs:azure:metrics", "mscs:resource:expressroute"],
  qualified: false,
  projection: [
    ...AZURE_COMMON_PROJECTION,
    '| eval ct_source_match=if(ct_namespace="Microsoft.Network/expressRouteCircuits" AND in(ct_metric_name,"BgpAvailability","ArpAvailability","BitsInPerSecond","BitsOutPerSecond","QosBandwidthUtilization"),1,0)',
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const AZURE_VWAN_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "azure_vwan",
  provider: "azure",
  namespace: "Microsoft.Network/virtualHubs",
  label: "Azure Virtual WAN",
  producer: "Splunk Add-on for Microsoft Cloud Services (UNQUALIFIED)",
  splunkbaseId: "3110",
  observerKind: "cloud_transit",
  sourcetypes: ["mscs:azure:metrics", "mscs:resource:virtualhub"],
  qualified: false,
  projection: [
    ...AZURE_COMMON_PROJECTION,
    '| eval ct_source_match=if(ct_namespace="Microsoft.Network/virtualHubs" AND in(ct_metric_name,"BgpPeerStatus","PacketDropCount","TunnelIngressBytes","TunnelEgressBytes","TunnelAverageBandwidth","RoutingState"),1,0)',
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const GCP_CLOUD_ROUTER_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "gcp_cloud_router",
  provider: "gcp",
  namespace: "router.googleapis.com",
  label: "GCP Cloud Router",
  producer: "Splunk Add-on for Google Cloud Platform (UNQUALIFIED)",
  splunkbaseId: "3088",
  observerKind: "cloud_transit",
  sourcetypes: ["google:gcp:monitoring", "google:gcp:compute:router"],
  qualified: false,
  projection: [
    ...GCP_COMMON_PROJECTION,
    '| eval ct_source_match=if(ct_namespace="router.googleapis.com" AND in(ct_metric_name,"router.googleapis.com/bgp/session_up","router.googleapis.com/bgp/received_routes_count","router.googleapis.com/bgp/sent_routes_count","router.googleapis.com/nat/allocated_ports","router.googleapis.com/nat/port_usage","router.googleapis.com/nat/dropped_sent_packets_count"),1,0)',
    "| fields - ct_bool_raw",
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const GCP_INTERCONNECT_CONTRACT: CloudTransitContract = {
  source: "cloud_transit",
  transitSource: "gcp_interconnect",
  provider: "gcp",
  namespace: "interconnect.googleapis.com",
  label: "GCP Cloud Interconnect",
  producer: "Splunk Add-on for Google Cloud Platform (UNQUALIFIED)",
  splunkbaseId: "3088",
  observerKind: "cloud_transit",
  sourcetypes: ["google:gcp:monitoring", "google:gcp:compute:interconnect"],
  qualified: false,
  projection: [
    ...GCP_COMMON_PROJECTION,
    '| eval ct_source_match=if(ct_namespace="interconnect.googleapis.com" AND in(ct_metric_name,"interconnect.googleapis.com/network/attachment/operational_status","interconnect.googleapis.com/network/interconnect/operational_status","interconnect.googleapis.com/network/attachment/received_bytes_count","interconnect.googleapis.com/network/attachment/sent_bytes_count","interconnect.googleapis.com/network/interconnect/dropped_packets_count"),1,0)',
    "| fields - ct_bool_raw",
  ],
  columns: CLOUD_TRANSIT_COLUMNS,
  oversized,
};

export const CLOUD_TRANSIT_CONTRACTS: Record<
  CloudTransitSource,
  CloudTransitContract
> = {
  aws_dx: AWS_DX_CONTRACT,
  aws_tgw: AWS_TGW_CONTRACT,
  aws_natgw: AWS_NATGW_CONTRACT,
  azure_expressroute: AZURE_EXPRESSROUTE_CONTRACT,
  azure_vwan: AZURE_VWAN_CONTRACT,
  gcp_cloud_router: GCP_CLOUD_ROUTER_CONTRACT,
  gcp_interconnect: GCP_INTERCONNECT_CONTRACT,
};

export const CLOUD_TRANSIT_SOURCES: readonly CloudTransitSource[] = [
  "aws_dx",
  "aws_tgw",
  "aws_natgw",
  "azure_expressroute",
  "azure_vwan",
  "gcp_cloud_router",
  "gcp_interconnect",
];

export const CLOUD_TRANSIT_COVERAGE: readonly string[] = [
  "Each cloud transit query inspects one provider sensor family (AWS DX, AWS TGW, AWS NATGW, Azure ExpressRoute, Azure Virtual WAN, GCP Cloud Router, or GCP Cloud Interconnect) with no cross-provider joins or cross-sensor summing.",
  "BGP up or 100% BGP availability on a virtual interface, ExpressRoute peering, or Cloud Router peer proves control-plane peering on that sensor only; it is NOT packet delivery.",
  "Transit Gateway blackhole/no-route drops and interconnect/NAT packet drops are that sensor's verdict only and create no dependency edges or map hops.",
  "NAT Gateway ErrorPortAllocation and Cloud NAT allocated_ports/port_usage/dropped_sent_packets_count (OUT_OF_RESOURCES) are port exhaustion evidence only, never endpoint identity; GCP port_usage is a per-VM maximum to a single destination and cannot be divided by gateway-wide allocated_ports.",
  "Observer scope fields (account_id, subscription_id, gcp_project_id, region, transit_resource_id) are labelled context only.",
  "All three cloud add-ons (Splunkbase 1876, 3110, 3088) are UNQUALIFIED without live extraction verification; adm_index_cloud_transit=unconfigured_optional and adm_cloud_transit_schema_qualified=0 fail closed.",
];
