"use client";

import { createContext, useContext, type ReactNode } from "react";
import type { CrowdSecRole } from "@/src/lib/crowdsec/config";

/**
 * This node's place in a multi-node CrowdSec install
 * (documentation/crowdsec-central.md), set by the CrowdSec layout for every
 * CrowdSec page.
 */
export type CrowdSecPlace = {
  /** "agent" on a satellite: the local API is the central node's. */
  role: CrowdSecRole;
  /** A satellite reads the central node's alerts and decisions, read-only (its own machine account). */
  readsCentral: boolean;
  /** The whitelists are the master's copy (instance sync slave), read-only here. */
  whitelistReplica: boolean;
};

const CrowdSecNodeContext = createContext<CrowdSecPlace>({ role: "central", readsCentral: false, whitelistReplica: false });

export function CrowdSecNodeProvider({ value, children }: { value: CrowdSecPlace; children: ReactNode }) {
  return <CrowdSecNodeContext.Provider value={value}>{children}</CrowdSecNodeContext.Provider>;
}

export function useCrowdSecNode(): CrowdSecPlace {
  return useContext(CrowdSecNodeContext);
}
