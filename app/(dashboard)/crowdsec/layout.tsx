import type { ReactNode } from "react";
import { getCrowdSecEnvironment, readsCrowdSecAlerts } from "@/src/lib/crowdsec/config";
import { isCrowdSecWhitelistReplica } from "@/src/lib/crowdsec/fleet";
import { CrowdSecNodeProvider } from "./CrowdSecNodeContext";

export const dynamic = "force-dynamic";

/** Tells every CrowdSec page whether this node is a satellite of a central one. */
export default async function CrowdSecLayout({ children }: { children: ReactNode }) {
  const role = getCrowdSecEnvironment()?.role ?? "central";
  const readsCentral = role === "agent" && readsCrowdSecAlerts();
  const whitelistReplica = await isCrowdSecWhitelistReplica();
  return <CrowdSecNodeProvider value={{ role, readsCentral, whitelistReplica }}>{children}</CrowdSecNodeProvider>;
}
