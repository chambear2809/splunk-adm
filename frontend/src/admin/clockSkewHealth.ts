import { pageURL } from "../app/urlState";

/** Atlas cross-source handoff window; clock offset at or above this is unsafe. */
export const ATLAS_HANDOFF_WINDOW_MS = 1000;

/** Default mgmt_plane clockSkewWarnMs hygiene threshold. */
export const CLOCK_SKEW_WARN_MS = 500;

/**
 * Compact Data Health copy for OTel PTP/NTP/chrony hygiene. Lives in admin so
 * `admin.js` never imports the mgmt_plane adapter (48 KiB gzip budget).
 */
export const CLOCK_SKEW_HEALTH_COPY = {
  title: "Clock-sync hygiene",
  body: "Clock offset is hygiene, not a host outage. Investigate on Management-plane hygiene; experimental PTP is unqualified until live readback.",
  linkLabel: "Open Management-plane hygiene",
} as const;

/** Drill-in to the mgmt_plane lens without importing protocol workbench modules. */
export function mgmtPlaneClockSkewHref(pathname?: string): string {
  const params = new URLSearchParams();
  params.set("p_v", "1");
  params.set("p_lens", "mgmt_plane");
  return pageURL("protocols", params, pathname);
}
