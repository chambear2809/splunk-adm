/** Splunk Cloud role-creation help for Atlas viewer and investigator grants. */
export const CLOUD_RBAC_ROLES_HELP =
  "https://help.splunk.com/en/splunk-cloud-platform/administer/manage-users-and-security/10.8/manage-splunk-platform-users-and-roles/about-configuring-role-based-user-access";

export type AtlasCapability = "adm_viewer" | "adm_investigate";

export function isForbiddenStatus(status: number | undefined): boolean {
  return status === 403;
}

/** Actionable Splunk Cloud 403 copy. Enterprise 503 refusals stay unchanged. */
export function cloudRbacMessage(
  capability: AtlasCapability = "adm_viewer",
): string {
  return `HTTP 403. You do not have permission for this request. Ask an sc_admin to check the ${capability} role and access to this resource in Splunk Web (Settings → Roles).`;
}

export function messageForHttpStatus(
  status: number,
  capability: AtlasCapability = "adm_viewer",
  fallback?: string,
): string {
  if (isForbiddenStatus(status)) return cloudRbacMessage(capability);
  return fallback ?? `Request failed (HTTP ${status}).`;
}

export function httpStatusOf(error: unknown): number | undefined {
  if (
    error &&
    typeof error === "object" &&
    "status" in error &&
    typeof error.status === "number"
  )
    return error.status;
  return undefined;
}
