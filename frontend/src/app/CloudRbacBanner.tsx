import {
  cloudRbacMessage,
  CLOUD_RBAC_ROLES_HELP,
  type AtlasCapability,
} from "../data/cloudRbac";

export function CloudRbacBanner({
  capability = "adm_viewer",
  message,
}: {
  capability?: AtlasCapability;
  message?: string;
}) {
  return (
    <p role="alert" className="atlas-cloud-rbac">
      {message ?? cloudRbacMessage(capability)}{" "}
      <a href={CLOUD_RBAC_ROLES_HELP} rel="noreferrer">
        Splunk Cloud role steps
      </a>
    </p>
  );
}
