import { requirePermission } from "@/src/lib/auth";
import { can } from "@/src/lib/permissions";
import { getLoggingSettings } from "@/src/lib/settings";
import { getCrowdSecEnvironment } from "@/src/lib/crowdsec/config";
import { getCrowdSecSettings, parseCrowdSecDuration } from "@/src/lib/crowdsec/settings";
import { listCrowdSecHostUse } from "@/src/lib/crowdsec/dashboard";
import { checkBouncerKey, checkLapi } from "@/src/lib/crowdsec/lapi-client";
import { listCrowdSecNodes } from "@/src/lib/crowdsec/nodes";
import { readManagedStatus } from "@/src/lib/crowdsec/managed-sync";
import CrowdSecSettingsClient from "./CrowdSecSettingsClient";

export const dynamic = "force-dynamic";
export const metadata = { title: "CrowdSec settings" };

/** The watcher writes its snapshot every minute; older means the crowdsec container is not running. */
function isFresh(at: string | undefined): boolean {
  const ms = at ? Date.parse(at) : Number.NaN;
  return !Number.isNaN(ms) && Date.now() - ms < 3 * 60_000;
}

/** Whether and where the bouncer blocks, and the state of the CrowdSec integration. */
export default async function CrowdSecSettingsPage() {
  const { access } = await requirePermission("crowdsec:read");
  const environment = getCrowdSecEnvironment();
  const agent = environment?.role === "agent";
  const [settings, hosts, logging, lapi, managed, centralSignIn] = await Promise.all([
    getCrowdSecSettings(),
    listCrowdSecHostUse(),
    getLoggingSettings(),
    !environment ? Promise.resolve(null) : agent ? checkBouncerKey() : checkLapi(),
    readManagedStatus(),
    // A satellite's read-only machine account, when it has one.
    agent && environment.machinePassword ? checkLapi() : Promise.resolve(null),
  ]);
  // Every log processor and bouncer the local API knows (the satellites too,
  // on a central node); a satellite's own snapshot has none.
  const nodes = listCrowdSecNodes(managed.snapshot, {
    tickerMs: parseCrowdSecDuration(settings.ticker_interval) ?? 60_000,
    now: Date.now(),
    ignoreMachines: environment ? [environment.machineId] : [],
  });
  return (
    <CrowdSecSettingsClient
      configured={environment !== null}
      lapiUrl={environment?.lapiUrl ?? null}
      role={environment?.role ?? "central"}
      nodes={nodes}
      settings={settings}
      hosts={hosts}
      accessLog={{ enabled: logging?.enabled ?? false, json: (logging?.format ?? "json") === "json" }}
      lapi={lapi}
      centralSignIn={centralSignIn}
      snapshot={managed.snapshot}
      snapshotFresh={isFresh(managed.snapshot?.at)}
      canWrite={can(access, "crowdsec:write")}
      canOpenSecurity={can(access, "waf:read")}
      canEditHosts={can(access, "proxy_hosts:write")}
    />
  );
}
