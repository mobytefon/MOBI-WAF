/**
 * CrowdSec over several nodes (documentation/crowdsec-central.md). The
 * central node runs the local API and is the instance sync master; each
 * satellite runs a log processor only, and its dashboard is a slave.
 *
 * The whitelists are edited on the master. They travel to the slaves in the
 * sync payload (a live setting of src/lib/instance-sync.ts), and each slave
 * writes them to its own crowdsec container (managed-sync.ts), whose
 * log processor applies the parser whitelists. The allowlist part needs no
 * copy: it lives in the central local API, which checks every node's alerts
 * against it.
 */
import { getInstanceModeForSettings, getSetting } from "../settings";

/** Whether the whitelists here are the master's copy, read-only (instance sync slave). */
export async function isCrowdSecWhitelistReplica(): Promise<boolean> {
  return (await getInstanceModeForSettings()) === "slave";
}

/** The whitelists a slave received from its master (the `synced:` copy), or null. */
export async function readSyncedCrowdSecWhitelists<T>(key: string): Promise<T | null> {
  return await getSetting<T>(`synced:${key}`);
}

/**
 * Pushes the configuration to the slaves now, so a whitelist change reaches
 * their log processors without waiting for the periodic sync. Master only;
 * never throws (a failed push is retried by the periodic sync, and shows on
 * the Instances page).
 */
export function requestCrowdSecFleetSync(): void {
  void (async () => {
    if ((await getInstanceModeForSettings()) !== "master") return;
    // Loaded on demand: instance-sync pulls in most of the configuration code.
    const { syncInstances } = await import("../instance-sync");
    const result = await syncInstances();
    if (result.failed > 0) console.warn(`[crowdsec] Whitelists pushed to ${result.success} of ${result.total} instances`);
  })().catch((error: unknown) => {
    console.error("[crowdsec] Pushing the whitelists to the instances failed:", error instanceof Error ? error.name : typeof error);
  });
}
