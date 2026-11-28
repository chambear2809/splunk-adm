import type { EvidenceConfigClient } from "../data/evidenceConfig";
import type { EvidenceSelection } from "../data/evidence";
import type { SearchClient } from "../data/searchClient";
import type { EcosystemInvestigationSource } from "./ecosystemReceipt";
import { FirewallTrafficEvidencePanel } from "./FirewallTrafficEvidencePanel";
import { LoadBalancerEvidencePanel } from "./LoadBalancerEvidencePanel";
import { CloudFlowEvidencePanel } from "./CloudFlowEvidencePanel";
import { CloudTransitEvidencePanel } from "./cloudTransit/CloudTransitEvidencePanel";
import { MultiVendorFlowEvidencePanel } from "./multiVendorFlows/MultiVendorFlowEvidencePanel";
import { NatSaturationEvidencePanel } from "./natSaturation/NatSaturationEvidencePanel";

/** One optional ecosystem source in the scoped endpoint investigation. */
export function EcosystemEvidencePanel({
  source,
  ...props
}: {
  source: EcosystemInvestigationSource;
  selection: EvidenceSelection;
  client: SearchClient;
  configurationClient?: EvidenceConfigClient;
}) {
  if (source === "pan_traffic" || source === "fortigate_traffic")
    return <FirewallTrafficEvidencePanel source={source} {...props} />;
  if (source === "f5_ltm_http" || source === "aws_elb_access")
    return <LoadBalancerEvidencePanel source={source} {...props} />;
  if (
    source === "juniper_traffic" ||
    source === "checkpoint_traffic" ||
    source === "nsx_dfw_traffic"
  )
    return <MultiVendorFlowEvidencePanel source={source} {...props} />;
  if (source === "cloud_transit")
    return <CloudTransitEvidencePanel {...props} />;
  if (source === "nat_saturation")
    return <NatSaturationEvidencePanel {...props} />;
  return <CloudFlowEvidencePanel source={source} {...props} />;
}
