/**
 * Centralised CrowdSec (documentation/crowdsec-central.md): the whitelists
 * are edited on the instance sync master, travel to the slaves in the sync
 * payload (a live setting, also with a promoted fleet revision) and are
 * read-only there; a change on the master pushes to the slaves at once.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';
import { createTestDb, disableForeignKeys, type TestDb } from '../helpers/db';
import * as schema from '../../src/lib/db/schema';

const ctx = vi.hoisted(() => ({ db: null as unknown as TestDb }));

vi.mock('../../src/lib/db', async () => (await import('../helpers/db-module')).mockDbModule(() => ctx.db));
vi.mock('@/src/lib/l4-ports', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/src/lib/l4-ports')>()),
  applyL4Ports: vi.fn(async () => ({ state: 'idle' })),
  getL4PortsDiff: vi.fn(async () => ({ needsApply: false })),
}));
vi.mock('@/src/lib/instance-sync', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/src/lib/instance-sync')>()),
  syncInstances: vi.fn(async () => ({ total: 2, success: 2, failed: 0, skippedHttp: 0 })),
}));

import { applySyncPayload, buildSyncPayload, buildSyncPayloadFromContent, syncInstances, type SyncPayload } from '@/src/lib/instance-sync';
import { emptyConfigContent } from '@/src/lib/config-content';
import {
  CROWDSEC_WHITELISTS_KEY,
  WHITELISTS_MANAGED_ON_MASTER,
  createCrowdSecWhitelist,
  deleteCrowdSecWhitelist,
  listCrowdSecWhitelists,
  readCrowdSecWhitelistState,
} from '@/src/lib/models/crowdsec-whitelists';
import { isCrowdSecWhitelistReplica } from '@/src/lib/crowdsec/fleet';
import { first as dbFirst } from '@/src/lib/db/ops';

async function setRow(key: string, value: unknown) {
  const json = JSON.stringify(value);
  const updatedAt = new Date().toISOString();
  await ctx.db.insert(schema.settings).values({ key, value: json, updatedAt })
    .onConflictDoUpdate({ target: schema.settings.key, set: { value: json, updatedAt } });
}

async function row(key: string) {
  return await dbFirst(ctx.db.select().from(schema.settings).where(eq(schema.settings.key, key)).limit(1));
}

function emptyPayload(): SyncPayload {
  return {
    generated_at: new Date().toISOString(),
    settings: {
      general: null, acme: null, cloudflare: null, dns_provider: null, authentik: null, metrics: null, logging: null,
      dns: null, upstream_dns_resolution: null, waf: null, geoblock: null, error_pages: null, trusted_proxies: null,
    },
    data: { certificates: [], caCertificates: [], issuedClientCertificates: [], accessLists: [], accessListEntries: [], proxyHosts: [], l4ProxyHosts: [] },
  };
}

const MASTER_WHITELISTS = {
  nextId: 3,
  generation: 7,
  entries: [
    { id: 1, name: 'Office', kind: 'cidr', values: ['10.0.0.0/8'], reason: 'LAN', enabled: true, createdBy: 1, createdAt: '2026-11-20T00:00:00.000Z', updatedAt: '2026-11-20T00:00:00.000Z' },
    { id: 2, name: 'Trusted ASNs', kind: 'asn', values: ['7552'], reason: '', enabled: true, createdBy: 1, createdAt: '2026-11-20T00:00:00.000Z', updatedAt: '2026-11-20T00:00:00.000Z' },
  ],
};

beforeEach(async () => {
  ctx.db = createTestDb();
  await disableForeignKeys(ctx.db);
  vi.mocked(syncInstances).mockClear();
  delete process.env.INSTANCE_MODE;
});

describe('CrowdSec whitelists on the master', () => {
  beforeEach(() => {
    process.env.INSTANCE_MODE = 'master';
  });

  it('pushes to the slaves after every change', async () => {
    const created = await createCrowdSecWhitelist({ name: 'Office', kind: 'cidr', values: '10.0.0.0/8' }, 1);
    await vi.waitFor(() => expect(syncInstances).toHaveBeenCalledTimes(1));
    await deleteCrowdSecWhitelist(created.id, 1);
    await vi.waitFor(() => expect(syncInstances).toHaveBeenCalledTimes(2));
  });

  it('sends the whitelists in the sync payload, also with a promoted revision', async () => {
    await createCrowdSecWhitelist({ name: 'Office', kind: 'cidr', values: '10.0.0.0/8' }, 1);
    const live = await buildSyncPayload();
    expect(live.settings.crowdsec_whitelists).toMatchObject({ generation: 1, entries: [{ name: 'Office', values: ['10.0.0.0/8'] }] });
    const promoted = await buildSyncPayloadFromContent(emptyConfigContent());
    expect(promoted.settings.crowdsec_whitelists).toMatchObject({ generation: 1 });
  });

  it('keeps its own whitelists, whatever a synced copy says', async () => {
    await setRow(`synced:${CROWDSEC_WHITELISTS_KEY}`, MASTER_WHITELISTS);
    expect(await isCrowdSecWhitelistReplica()).toBe(false);
    expect(await listCrowdSecWhitelists()).toEqual([]);
  });
});

describe('CrowdSec whitelists on a slave', () => {
  beforeEach(() => {
    process.env.INSTANCE_MODE = 'slave';
  });

  it("uses the master's whitelists and generation once synced", async () => {
    // A copy of its own from before it became a slave does not count.
    await setRow(CROWDSEC_WHITELISTS_KEY, { nextId: 2, generation: 7, entries: [{ ...MASTER_WHITELISTS.entries[0], name: 'Old' }] });
    const payload = emptyPayload();
    payload.settings.crowdsec_whitelists = MASTER_WHITELISTS;
    await applySyncPayload(payload);
    expect(await row(`synced:${CROWDSEC_WHITELISTS_KEY}`)).toBeTruthy();
    const state = await readCrowdSecWhitelistState();
    expect(state.generation).toBe(7);
    expect(state.entries.map((entry) => entry.name)).toEqual(['Office', 'Trusted ASNs']);
    expect(state.entries[0]).toMatchObject({ kind: 'cidr', values: ['10.0.0.0/8'], createdBy: null });
  });

  it('drops synced entries that fail validation', async () => {
    const payload = emptyPayload();
    payload.settings.crowdsec_whitelists = {
      generation: 3,
      entries: [
        MASTER_WHITELISTS.entries[0],
        { id: 5, name: 'Bad', kind: 'ip', values: ['not-an-ip\nname: x'], reason: '', enabled: true },
        { id: 6, name: 'Bad kind', kind: 'shell', values: ['x'], reason: '', enabled: true },
        { id: 'x', name: 'Bad id', kind: 'ip', values: ['1.2.3.4'], reason: '', enabled: true },
        null,
      ],
    };
    await applySyncPayload(payload);
    expect((await listCrowdSecWhitelists()).map((entry) => entry.id)).toEqual([1]);
  });

  it('has none when the master sends none (an older master)', async () => {
    await applySyncPayload(emptyPayload());
    expect(await readCrowdSecWhitelistState()).toEqual({ generation: 0, entries: [] });
  });

  it('refuses changes: they are made on the master', async () => {
    await expect(createCrowdSecWhitelist({ name: 'Office', kind: 'cidr', values: '10.0.0.0/8' }, 1)).rejects.toMatchObject({
      message: WHITELISTS_MANAGED_ON_MASTER,
      status: 409,
    });
    expect(await row(CROWDSEC_WHITELISTS_KEY)).toBeFalsy();
    expect(syncInstances).not.toHaveBeenCalled();
  });
});

describe('CrowdSec whitelists on a standalone instance', () => {
  it('pushes nowhere', async () => {
    await createCrowdSecWhitelist({ name: 'Office', kind: 'cidr', values: '10.0.0.0/8' }, 1);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(syncInstances).not.toHaveBeenCalled();
    expect(await listCrowdSecWhitelists()).toHaveLength(1);
  });
});
