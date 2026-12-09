import type { ComponentType } from "react";
import {
  sourceForLens,
  type LensProfileValidator,
  type ProtocolLensComponentProps,
  type ProtocolLensId,
  type ProtocolLensRegistration,
  type ProtocolLensSummaryRunner,
} from "./shared/contract";
import { loadProtocolLensBundle } from "./shared/loader";
import { validateTcpTlsExtra } from "./lenses/tcp_tls/validate";
import { validateDnsOpsExtra } from "./lenses/dns_ops/validate";
import { validateRoutingExtra } from "./lenses/routing/validate";
import { validateL2ControlExtra } from "./lenses/l2_control/validate";
import { validateInterfaceHealthExtra } from "./lenses/interface_health/validate";
import { validateQosIcmpExtra } from "./lenses/qos_icmp/validate";
import { validateEnterpriseL7Extra } from "./lenses/enterprise_l7/validate";
import { validateDropsExtra } from "./lenses/drops/validate";
import { validateEndpointMobilityExtra } from "./lenses/endpoint_mobility/validate";
import { validateAppTransactionsExtra } from "./lenses/app_transactions/validate";
import { validateStateEventsExtra } from "./lenses/state_events/validate";
import { validateMgmtPlaneExtra } from "./lenses/mgmt_plane/validate";
import { validateLbHealthExtra } from "./lenses/lb_health/validate";
import { validateWanTunnelsExtra } from "./lenses/wan_tunnels/validate";
import { validateFabricCongestionExtra } from "./lenses/fabric_congestion/validate";
import { validateOpticsHardwareExtra } from "./lenses/optics_hardware/validate";
import { validateNetworkAccessExtra } from "./lenses/network_access/validate";
import { validateRemoteSaseExtra } from "./lenses/remote_sase/validate";
import { validateWirelessRfExtra } from "./lenses/wireless_rf/validate";
import { validateEvpnOverlayExtra } from "./lenses/evpn_overlay/validate";
import { validateAiFabricExtra } from "./lenses/ai_fabric/validate";
import { validateAgentProtocolsExtra } from "./lenses/agent_protocols/validate";

/**
 * Builds Splunk-aware lazy loaders for a lens.
 * - In packaged Splunk builds (`__ADM_SPLUNK_BUILD__`), loads the per-lens
 *   optional IIFE asset (`pages/protocol-<id>.js`), so Vite dead-code-eliminates
 *   every lens page and adapter from `protocols-core.js`.
 * - In Vite dev/preview and Vitest (`!__ADM_SPLUNK_BUILD__`), imports the lens
 *   modules directly.
 */
function makeSplunkLensLoaders(
  id: ProtocolLensId,
): Pick<ProtocolLensRegistration, "loadComponent" | "summarize"> {
  return {
    summarize: async (client, request, configuration, signal) => {
      const bundle = await loadProtocolLensBundle(id);
      if (!bundle.summarize) {
        throw new Error(
          `Protocol lens "${id}" does not export a summary runner.`,
        );
      }
      return bundle.summarize(client, request, configuration, signal, {
        profileValidators: registeredProfileValidators(),
      });
    },
    loadComponent: async () => {
      const bundle = await loadProtocolLensBundle(id);
      return bundle.LensPage;
    },
  };
}

function makeDevLensLoaders(
  loadDevPage: () => Promise<ComponentType<ProtocolLensComponentProps>>,
  loadDevSummarize: () => Promise<ProtocolLensSummaryRunner>,
): Pick<ProtocolLensRegistration, "loadComponent" | "summarize"> {
  return {
    summarize: async (client, request, configuration, signal) => {
      const fn = await loadDevSummarize();
      return fn(client, request, configuration, signal);
    },
    loadComponent: loadDevPage,
  };
}

/**
 * Central registry of all protocol workbenches.
 * Wave 0 populates metadata and validators; Waves 1–4 add lens implementations
 * and per-lens optional bundles (`pages/protocol-<lens>.js`).
 */
export const PROTOCOL_LENSES: readonly ProtocolLensRegistration[] = [
  {
    id: "tcp_tls",
    source: sourceForLens("tcp_tls"),
    title: "TCP Health & TLS",
    shortTitle: "TCP & TLS",
    category: "transport",
    summary:
      "Client vs server RTT, retransmits, resets, and TLS certificate posture.",
    sources: ["stream:tcp", "stream:netflow"],
    streamIds: ["tcp"],
    operatorDoc: "protocol-tcp-tls.md",
    validateExtra: validateTcpTlsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("tcp_tls")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/tcp_tls/TcpTlsLensPage")).TcpTlsLensPage,
          async () => {
            const { summarizeTcpTls } =
              await import("./lenses/tcp_tls/adapter");
            return (client, request, configuration, signal) =>
              summarizeTcpTls(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "dns_ops",
    source: sourceForLens("dns_ops"),
    title: "DNS Operations",
    shortTitle: "DNS Ops",
    category: "control_plane",
    summary:
      "Resolver errors, latency, answer churn, and search-suffix amplification.",
    sources: ["stream:dns", "cilium:hubble:flow"],
    streamIds: ["dns"],
    operatorDoc: "protocol-dns-ops.md",
    validateExtra: validateDnsOpsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("dns_ops")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/dns_ops/DnsOpsLensPage")).DnsOpsLensPage,
          async () => {
            const { summarizeDnsOps } =
              await import("./lenses/dns_ops/adapter");
            return (client, request, configuration, signal) =>
              summarizeDnsOps(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "routing",
    source: sourceForLens("routing"),
    title: "Routing Control Plane",
    shortTitle: "Routing",
    category: "control_plane",
    summary: "BGP, OSPF, IS-IS, and BFD peers, flaps, and flow asymmetry.",
    sources: [
      "cisco:dc:nexus9k:dme",
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
      "stream:netflow",
    ],
    streamIds: [],
    operatorDoc: "protocol-routing.md",
    validateExtra: validateRoutingExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("routing")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/routing/RoutingLensPage")).RoutingLensPage,
          async () => {
            const { summarizeRouting } =
              await import("./lenses/routing/adapter");
            return (client, request, configuration, signal) =>
              summarizeRouting(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "l2_control",
    source: sourceForLens("l2_control"),
    title: "L2 Control Plane",
    shortTitle: "L2 Control",
    category: "control_plane",
    summary:
      "DHCP DORA health, STP root and port state, and port-channel members.",
    sources: [
      "stream:dhcp",
      "stream:arp",
      "cisco:dc:nexus9k:dme",
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
    ],
    streamIds: ["dhcp", "arp"],
    operatorDoc: "protocol-l2-control.md",
    validateExtra: validateL2ControlExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("l2_control")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/l2_control/L2ControlLensPage"))
              .L2ControlLensPage,
          async () => {
            const { summarizeL2Control } =
              await import("./lenses/l2_control/adapter");
            return (client, request, configuration, signal) =>
              summarizeL2Control(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "interface_health",
    source: sourceForLens("interface_health"),
    title: "Interface & Link Health",
    shortTitle: "Interfaces",
    category: "fabric_qos",
    summary: "Utilization, errors, discards, and ETHPORT link flap timelines.",
    sources: [
      "cisco:dc:nexus9k:dme",
      "cisco:dc:nd:*",
      "cisco:dc:aci:class",
      "cisco:dc:aci:health",
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
    ],
    streamIds: [],
    operatorDoc: "protocol-interface-health.md",
    validateExtra: validateInterfaceHealthExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("interface_health")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/interface_health/InterfaceHealthLensPage"))
              .InterfaceHealthLensPage,
          async () => {
            const { summarizeInterfaceHealth } =
              await import("./lenses/interface_health/adapter");
            return (client, request, configuration, signal) =>
              summarizeInterfaceHealth(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "qos_icmp",
    source: sourceForLens("qos_icmp"),
    title: "QoS/DSCP & ICMP",
    shortTitle: "QoS & ICMP",
    category: "fabric_qos",
    summary:
      "DSCP remarking across exporters, PMTUD candidates, and fabric drops.",
    sources: ["stream:netflow", "stream:icmp", "cisco:dc:nd:*"],
    streamIds: ["icmp"],
    operatorDoc: "protocol-qos-icmp.md",
    validateExtra: validateQosIcmpExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("qos_icmp")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/qos_icmp/QosIcmpLensPage")).QosIcmpLensPage,
          async () => {
            const { summarizeQosIcmp } =
              await import("./lenses/qos_icmp/adapter");
            return (client, request, configuration, signal) =>
              summarizeQosIcmp(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "enterprise_l7",
    source: sourceForLens("enterprise_l7"),
    title: "Enterprise L7",
    shortTitle: "Enterprise L7",
    category: "application",
    summary: "SMB, NFS, LDAP, RADIUS, and VoIP SIP/RTP quality posture.",
    sources: [
      "stream:smb",
      "stream:nfs",
      "stream:ldap",
      "stream:radius",
      "stream:sip",
      "stream:rtp",
      "stream:rtcp",
    ],
    streamIds: ["smb", "nfs", "ldap", "radius", "sip", "rtp", "rtcp"],
    operatorDoc: "protocol-enterprise-l7.md",
    validateExtra: validateEnterpriseL7Extra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("enterprise_l7")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/enterprise_l7/EnterpriseL7LensPage"))
              .EnterpriseL7LensPage,
          async () => {
            const { summarizeEnterpriseL7 } =
              await import("./lenses/enterprise_l7/adapter");
            return (client, request, configuration, signal) =>
              summarizeEnterpriseL7(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "drops",
    source: sourceForLens("drops"),
    title: "Blocked Traffic & Drops",
    shortTitle: "Drops",
    category: "fabric_qos",
    summary:
      "Source-native denies across ACI, FTD, Hubble, ND, and firewall logs.",
    sources: [
      "cisco:sfw:estreamer",
      "cilium:hubble:flow",
      "cisco:dc:nd:*",
      "cisco:dc:aci:*",
    ],
    streamIds: [],
    operatorDoc: "protocol-drops.md",
    validateExtra: validateDropsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("drops")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/drops/DropsLensPage")).DropsLensPage,
          async () => {
            const { summarizeDrops } = await import("./lenses/drops/adapter");
            return (client, request, configuration, signal) =>
              summarizeDrops(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "endpoint_mobility",
    source: sourceForLens("endpoint_mobility"),
    title: "Endpoint Mobility & ARP",
    shortTitle: "Mobility",
    category: "control_plane",
    summary:
      "MAC/IP moves, duplicate IP conflicts, ARP spikes, and port flaps.",
    sources: [
      "stream:arp",
      "cisco:dc:nd:*",
      "cisco:dc:aci:*",
      "cisco:dc:nexus9k:dme",
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
    ],
    streamIds: ["arp"],
    operatorDoc: "protocol-endpoint-mobility.md",
    validateExtra: validateEndpointMobilityExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("endpoint_mobility")
      : makeDevLensLoaders(
          async () =>
            (
              await import("./lenses/endpoint_mobility/EndpointMobilityLensPage")
            ).EndpointMobilityLensPage,
          async () => {
            const { summarizeEndpointMobility } =
              await import("./lenses/endpoint_mobility/adapter");
            return (client, request, configuration, signal) =>
              summarizeEndpointMobility(
                client,
                request,
                configuration,
                signal,
                {
                  profileValidators: registeredProfileValidators(),
                },
              );
          },
        )),
  },
  {
    id: "app_transactions",
    source: sourceForLens("app_transactions"),
    title: "HTTP & DB Transactions",
    shortTitle: "HTTP & DB",
    category: "application",
    summary:
      "Rate, errors, and p95 latency per HTTP and SQL server without query text.",
    sources: [
      "stream:http",
      "stream:mysql",
      "stream:postgres",
      "stream:tds",
      "stream:tns",
    ],
    streamIds: ["http", "mysql", "postgres", "tds", "tns"],
    operatorDoc: "protocol-app-transactions.md",
    validateExtra: validateAppTransactionsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("app_transactions")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/app_transactions/AppTransactionsLensPage"))
              .AppTransactionsLensPage,
          async () => {
            const { summarizeAppTransactions } =
              await import("./lenses/app_transactions/adapter");
            return (client, request, configuration, signal) =>
              summarizeAppTransactions(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "state_events",
    source: sourceForLens("state_events"),
    title: "State-Change Timeline",
    shortTitle: "State Events",
    category: "operations",
    summary: "Link, BGP, OSPF, BFD, STP, PIM, and HSRP/VRRP state transitions.",
    sources: [
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
      "cisco:aci",
      "cisco:dc:aci:syslog",
      "cisco:dc:aci:fault",
      "cisco:dc:aci:event",
    ],
    streamIds: [],
    operatorDoc: "protocol-state-events.md",
    validateExtra: validateStateEventsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("state_events")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/state_events/StateEventsLensPage"))
              .StateEventsLensPage,
          async () => {
            const { summarizeStateEvents } =
              await import("./lenses/state_events/adapter");
            return (client, request, configuration, signal) =>
              summarizeStateEvents(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "mgmt_plane",
    source: sourceForLens("mgmt_plane"),
    title: "Management-Plane Hygiene",
    shortTitle: "Mgmt Plane",
    category: "operations",
    summary: "SNMPv1/v2c, cleartext Telnet/FTP/TFTP, and syslog receipt gaps.",
    sources: [
      "stream:snmp",
      "stream:ftp",
      "stream:netflow",
      "cisco:ios",
      "cisco:dc:nexus9k:syslog",
    ],
    streamIds: ["snmp", "ftp"],
    operatorDoc: "protocol-mgmt-plane.md",
    validateExtra: validateMgmtPlaneExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("mgmt_plane")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/mgmt_plane/MgmtPlaneLensPage"))
              .MgmtPlaneLensPage,
          async () => {
            const { summarizeMgmtPlane } =
              await import("./lenses/mgmt_plane/adapter");
            return (client, request, configuration, signal) =>
              summarizeMgmtPlane(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "lb_health",
    source: sourceForLens("lb_health"),
    title: "Load Balancer Pool Health",
    shortTitle: "LB Health",
    category: "application",
    summary: "VIP and pool-member failures across F5, ALB, and NLB.",
    sources: [
      "f5:bigip:ltm:http:irule",
      "f5:bigip:ltm:lb:failed:irule",
      "aws:elb:accesslogs",
    ],
    streamIds: [],
    operatorDoc: "protocol-lb-health.md",
    validateExtra: validateLbHealthExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("lb_health")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/lb_health/LbHealthLensPage"))
              .LbHealthLensPage,
          async () => {
            const { summarizeLbHealth } =
              await import("./lenses/lb_health/adapter");
            return (client, request, configuration, signal) =>
              summarizeLbHealth(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "wan_tunnels",
    source: sourceForLens("wan_tunnels"),
    title: "WAN Tunnels & SD-WAN SLA",
    shortTitle: "WAN Tunnels",
    category: "transport",
    summary:
      "Tunnel loss, latency, jitter, and flaps across Catalyst SD-WAN, Meraki, PAN VPN, and FortiGate SD-WAN.",
    sources: [
      "cisco:sdwan:tunnelhealth",
      "meraki:devicesuplinkslossandlatency",
      "pan:system",
    ],
    streamIds: [],
    operatorDoc: "protocol-wan-tunnels.md",
    validateExtra: validateWanTunnelsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("wan_tunnels")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/wan_tunnels/WanTunnelsLensPage"))
              .WanTunnelsLensPage,
          async () => {
            const { summarizeWanTunnels } =
              await import("./lenses/wan_tunnels/adapter");
            return (client, request, configuration, signal) =>
              summarizeWanTunnels(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "fabric_congestion",
    source: sourceForLens("fabric_congestion"),
    title: "Fabric Congestion & PFC/ECN",
    shortTitle: "Fabric Congestion",
    category: "fabric_qos",
    summary:
      "PFC, ECN, and buffer-to-buffer pressure across Nexus Dashboard, MSO, Hyperfabric, and MDS.",
    sources: [
      "cisco:dc:nd:congestion",
      "cisco:dc:nd:anomalies",
      "cisco:dc:nd:mso",
    ],
    streamIds: [],
    operatorDoc: "protocol-fabric-congestion.md",
    validateExtra: validateFabricCongestionExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("fabric_congestion")
      : makeDevLensLoaders(
          async () =>
            (
              await import("./lenses/fabric_congestion/FabricCongestionLensPage")
            ).FabricCongestionLensPage,
          async () => {
            const { summarizeFabricCongestion } =
              await import("./lenses/fabric_congestion/adapter");
            return (client, request, configuration, signal) =>
              summarizeFabricCongestion(
                client,
                request,
                configuration,
                signal,
                {
                  profileValidators: registeredProfileValidators(),
                },
              );
          },
        )),
  },
  {
    id: "optics_hardware",
    source: sourceForLens("optics_hardware"),
    title: "Optics & Chassis Hardware",
    shortTitle: "Optics Hardware",
    category: "fabric_qos",
    summary:
      "Optical DOM, PSU, and chassis sensors from SC4SNMP, Meraki transceivers, and Catalyst health.",
    sources: [
      "sc4snmp:metric",
      "meraki:portstransceiversreadingshistorybyswitch",
      "cisco:dnac:devicehealth",
    ],
    streamIds: [],
    operatorDoc: "protocol-optics-hardware.md",
    validateExtra: validateOpticsHardwareExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("optics_hardware")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/optics_hardware/OpticsHardwareLensPage"))
              .OpticsHardwareLensPage,
          async () => {
            const { summarizeOpticsHardware } =
              await import("./lenses/optics_hardware/adapter");
            return (client, request, configuration, signal) =>
              summarizeOpticsHardware(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "network_access",
    source: sourceForLens("network_access"),
    title: "802.1X / NAC Access",
    shortTitle: "Network Access",
    category: "control_plane",
    summary:
      "802.1X, MAB, and RADIUS failures by NAS and reason. Identity stays in single-row expansion.",
    sources: ["cisco:ise:syslog", "cisco:ise:monitoring"],
    streamIds: [],
    operatorDoc: "protocol-network-access.md",
    validateExtra: validateNetworkAccessExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("network_access")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/network_access/NetworkAccessLensPage"))
              .NetworkAccessLensPage,
          async () => {
            const { summarizeNetworkAccess } =
              await import("./lenses/network_access/adapter");
            return (client, request, configuration, signal) =>
              summarizeNetworkAccess(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "remote_sase",
    source: sourceForLens("remote_sase"),
    title: "Remote Access & SASE",
    shortTitle: "Remote / SASE",
    category: "transport",
    summary:
      "SASE policy blocks, VPN gateway flaps, and NVM process-to-flow context. User identity stays in expansion.",
    sources: ["cisco:nvm:flowdata:v2", "cisco:asa", "pan:globalprotect"],
    streamIds: [],
    operatorDoc: "protocol-remote-sase.md",
    validateExtra: validateRemoteSaseExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("remote_sase")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/remote_sase/RemoteSaseLensPage"))
              .RemoteSaseLensPage,
          async () => {
            const { summarizeRemoteSase } =
              await import("./lenses/remote_sase/adapter");
            return (client, request, configuration, signal) =>
              summarizeRemoteSase(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "wireless_rf",
    source: sourceForLens("wireless_rf"),
    title: "Wireless RF Health",
    shortTitle: "Wireless RF",
    category: "fabric_qos",
    summary:
      "AP packet loss, SNR, rogues, and client health from Meraki, Catalyst Center, and 9800 WLC syslog.",
    sources: [
      "meraki:wirelessdevicespacketlossbydevice",
      "cisco:dnac:clienthealth",
      "cisco:ios",
    ],
    streamIds: [],
    operatorDoc: "protocol-wireless-rf.md",
    validateExtra: validateWirelessRfExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("wireless_rf")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/wireless_rf/WirelessRfLensPage"))
              .WirelessRfLensPage,
          async () => {
            const { summarizeWirelessRf } =
              await import("./lenses/wireless_rf/adapter");
            return (client, request, configuration, signal) =>
              summarizeWirelessRf(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "evpn_overlay",
    source: sourceForLens("evpn_overlay"),
    title: "EVPN Overlay",
    shortTitle: "EVPN",
    category: "control_plane",
    summary:
      "VXLAN NVE peers, VNI bindings, and BGP EVPN route scale from streaming MDT.",
    sources: ["otel:yang_grpc", "otel:gnmi"],
    streamIds: [],
    operatorDoc: "protocol-evpn-overlay.md",
    validateExtra: validateEvpnOverlayExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("evpn_overlay")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/evpn_overlay/EvpnOverlayLensPage"))
              .EvpnOverlayLensPage,
          async () => {
            const { summarizeEvpnOverlay } =
              await import("./lenses/evpn_overlay/adapter");
            return (client, request, configuration, signal) =>
              summarizeEvpnOverlay(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "ai_fabric",
    source: sourceForLens("ai_fabric"),
    title: "AI Fabric & RDMA",
    shortTitle: "AI Fabric",
    category: "fabric_qos",
    summary:
      "RoCEv2/RDMA retransmits, PFC watchdog, rail skew, uncorrected FEC, and InfiniBand/UFM credit waits.",
    sources: [
      "cisco:dc:hyperfabric:performance",
      "cisco:dc:hyperfabric:notification",
      "cisco:ios",
      "otel:gnmi",
    ],
    streamIds: [],
    operatorDoc: "protocol-ai-fabric.md",
    validateExtra: validateAiFabricExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("ai_fabric")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/ai_fabric/AiFabricLensPage"))
              .AiFabricLensPage,
          async () => {
            const { summarizeAiFabric } =
              await import("./lenses/ai_fabric/adapter");
            return (client, request, configuration, signal) =>
              summarizeAiFabric(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
  {
    id: "agent_protocols",
    source: sourceForLens("agent_protocols"),
    title: "AI Agent & MCP Protocols",
    shortTitle: "Agent MCP",
    category: "application",
    summary:
      "MCP, A2A, and LLM API transport health plus Instrumented vs Shadow AI egress.",
    sources: ["otel:traces", "stream:http", "cilium:hubble:flow"],
    streamIds: ["http"],
    operatorDoc: "protocol-agent-protocols.md",
    validateExtra: validateAgentProtocolsExtra,
    ...(__ADM_SPLUNK_BUILD__
      ? makeSplunkLensLoaders("agent_protocols")
      : makeDevLensLoaders(
          async () =>
            (await import("./lenses/agent_protocols/AgentProtocolsLensPage"))
              .AgentProtocolsLensPage,
          async () => {
            const { summarizeAgentProtocols } =
              await import("./lenses/agent_protocols/adapter");
            return (client, request, configuration, signal) =>
              summarizeAgentProtocols(client, request, configuration, signal, {
                profileValidators: registeredProfileValidators(),
              });
          },
        )),
  },
];

export function lensById(
  id: ProtocolLensId,
): ProtocolLensRegistration | undefined {
  return PROTOCOL_LENSES.find((lens) => lens.id === id);
}

export function registeredProfileValidators(): Partial<
  Record<ProtocolLensId, LensProfileValidator>
> {
  const map: Partial<Record<ProtocolLensId, LensProfileValidator>> = {};
  for (const lens of PROTOCOL_LENSES) {
    if (lens.validateExtra) map[lens.id] = lens.validateExtra;
  }
  return map;
}
