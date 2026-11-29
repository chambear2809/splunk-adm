import { createContext, useContext } from "react";
import type { ProtocolStatus } from "../contract";

/** True while the lens result is partial, blocked or loading: no element may claim "ok". */
export const DegradedStatusContext = createContext(false);

export function degradeStatus(
  status: ProtocolStatus,
  degraded: boolean,
): ProtocolStatus {
  return degraded && status === "ok" ? "unknown" : status;
}

export function useEffectiveStatus(status: ProtocolStatus): ProtocolStatus {
  return degradeStatus(status, useContext(DegradedStatusContext));
}
