import { CLOUD_RBAC_ROLES_HELP, type AtlasCapability } from "../data/cloudRbac";

export function CloudRbacBanner({
  capability = "adm_viewer",
  message,
}: {
  capability?: AtlasCapability;
  message?: string;
}) {
  return (
    <p role="alert" className="atlas-cloud-rbac">
      {message ??
        `HTTP 403: Splunk Cloud did not grant the ${capability} role. An sc_admin must create ${capability} in Splunk Web (Settings → Roles) and assign it to this user.`}{" "}
      <a href={CLOUD_RBAC_ROLES_HELP} rel="noreferrer">
        Splunk Cloud role steps
      </a>
    </p>
  );
}
