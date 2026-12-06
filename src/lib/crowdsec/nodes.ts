/**
 * The connection state of every node that talks to the local API: the log
 * processors (machines) that send alerts and the bouncers that pull
 * decisions. Read from the watcher's snapshot (`cscli machines list` and
 * `cscli bouncers list`, status/snapshot.json), so on the central node of a
 * multi-node install (documentation/crowdsec-central.md) it covers the
 * satellites too, with no request to them. Pure functions: the Settings page
 * passes the snapshot, the pull interval and the time.
 */

import { APP_VERSION } from "../app-version";

/**
 * The User-Agent of the dashboard's requests to the local API. CrowdSec
 * records it as a bouncer's type and version, and lists the dashboard's
 * lookups with a bouncer key from an address other than Caddy's as an extra,
 * auto-created bouncer ("ingressi_caddy@172.20.0.5"): not a node.
 */
export const CROWDSEC_DASHBOARD_TYPE = "ingressi-dashboard";
export const CROWDSEC_DASHBOARD_USER_AGENT = `${CROWDSEC_DASHBOARD_TYPE}/${APP_VERSION}`;

/**
 * Machines named this, or this and "-<node>", are dashboards (the central
 * node's, and the satellites' read-only accounts), not log processors.
 */
export const CROWDSEC_DASHBOARD_MACHINE = "ingressi-web";

/** A satellite does not change decisions: they are managed on the central node. */
export const CROWDSEC_MANAGED_ON_CENTRAL = "CrowdSec decisions are managed on the central node";

export type CrowdSecNodeKind = "log_processor" | "bouncer";
export type CrowdSecNodeState = "ok" | "stale" | "offline";

export type CrowdSecNode = {
  kind: CrowdSecNodeKind;
  name: string;
  address: string | null;
  version: string | null;
  /** Last heartbeat (log processor) or last pull (bouncer), as CrowdSec reported it. */
  lastSeen: string | null;
  state: CrowdSecNodeState;
  /** Why the state is not "ok", for the badge's title. */
  reason: string | null;
};

type MachineRow = {
  machineId?: unknown;
  ipAddress?: unknown;
  last_heartbeat?: unknown;
  version?: unknown;
  isValidated?: unknown;
};

type BouncerRow = {
  name?: unknown;
  ip_address?: unknown;
  last_pull?: unknown;
  version?: unknown;
  revoked?: unknown;
  type?: unknown;
  auto_created?: unknown;
};

/** A log processor heartbeats every 30 seconds; the snapshot is up to a minute old. */
export const HEARTBEAT_STALE_MS = 3 * 60_000;
export const HEARTBEAT_OFFLINE_MS = 10 * 60_000;

/** A bouncer pulls every pull interval; the same slack for the snapshot's age. */
export function bouncerThresholds(tickerMs: number): { staleMs: number; offlineMs: number } {
  return { staleMs: Math.max(3 * tickerMs, 3 * 60_000), offlineMs: Math.max(10 * tickerMs, 10 * 60_000) };
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

/** A CrowdSec time in milliseconds, or null for none (Go's zero time included). */
function timeOf(value: string | null): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) || new Date(ms).getUTCFullYear() < 2000 ? null : ms;
}

function stateOf(lastSeen: string | null, now: number, staleMs: number, offlineMs: number, never: string): Pick<CrowdSecNode, "state" | "reason"> {
  const at = timeOf(lastSeen);
  if (at === null) return { state: "offline", reason: never };
  const age = now - at;
  if (age > offlineMs) return { state: "offline", reason: `nothing for ${Math.round(age / 60_000)} min` };
  if (age > staleMs) return { state: "stale", reason: `nothing for ${Math.round(age / 60_000)} min` };
  return { state: "ok", reason: null };
}

const byName = (a: CrowdSecNode, b: CrowdSecNode) => (a.address ?? "").localeCompare(b.address ?? "") || a.name.localeCompare(b.name);

function isDashboardMachine(name: string): boolean {
  return name === CROWDSEC_DASHBOARD_MACHINE || name.startsWith(`${CROWDSEC_DASHBOARD_MACHINE}-`);
}

/** A bouncer CrowdSec created for a dashboard lookup ("Bun" before the dashboard named its requests). */
function isDashboardBouncer(row: BouncerRow): boolean {
  return row.auto_created === true && (row.type === CROWDSEC_DASHBOARD_TYPE || row.type === "Bun");
}

/**
 * The nodes in a snapshot: log processors first, then bouncers, each by
 * address. Dashboards are left out: their machine accounts (ingressi-web,
 * ingressi-web-<node>), which never heartbeat, any other machine named in
 * `ignoreMachines`, and the bouncers CrowdSec creates for their lookups.
 */
export function listCrowdSecNodes(
  snapshot: { machines?: unknown; bouncers?: unknown } | null | undefined,
  options: { tickerMs: number; now: number; ignoreMachines?: readonly string[] }
): CrowdSecNode[] {
  const ignore = new Set(options.ignoreMachines ?? []);
  const machines: CrowdSecNode[] = [];
  for (const row of Array.isArray(snapshot?.machines) ? (snapshot.machines as MachineRow[]) : []) {
    const name = text(row?.machineId);
    if (!name || ignore.has(name) || isDashboardMachine(name)) continue;
    const lastSeen = text(row.last_heartbeat);
    const seen = row.isValidated === false
      ? { state: "offline" as const, reason: "not validated" }
      : stateOf(lastSeen, options.now, HEARTBEAT_STALE_MS, HEARTBEAT_OFFLINE_MS, "never sent a heartbeat");
    machines.push({ kind: "log_processor", name, address: text(row.ipAddress), version: text(row.version), lastSeen, ...seen });
  }
  const { staleMs, offlineMs } = bouncerThresholds(options.tickerMs);
  const bouncers: CrowdSecNode[] = [];
  for (const row of Array.isArray(snapshot?.bouncers) ? (snapshot.bouncers as BouncerRow[]) : []) {
    const name = text(row?.name);
    if (!name || isDashboardBouncer(row)) continue;
    const lastSeen = text(row.last_pull);
    const seen = row.revoked === true
      ? { state: "offline" as const, reason: "revoked" }
      : stateOf(lastSeen, options.now, staleMs, offlineMs, "never pulled");
    bouncers.push({ kind: "bouncer", name, address: text(row.ip_address), version: text(row.version), lastSeen, ...seen });
  }
  return [...machines.sort(byName), ...bouncers.sort(byName)];
}
