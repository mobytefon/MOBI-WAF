/**
 * The Nodes table of the CrowdSec Settings page (src/lib/crowdsec/nodes.ts):
 * every log processor and bouncer of the watcher's snapshot, with its
 * connection state, without the dashboards; the role a satellite's dashboard
 * reads from CROWDSEC_ROLE (src/lib/crowdsec/config.ts); and a satellite's
 * machine account, which only reads (src/lib/crowdsec/lapi-client.ts).
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CROWDSEC_DASHBOARD_TYPE,
  CROWDSEC_MANAGED_ON_CENTRAL,
  HEARTBEAT_OFFLINE_MS,
  HEARTBEAT_STALE_MS,
  bouncerThresholds,
  listCrowdSecNodes,
} from '@/src/lib/crowdsec/nodes';
import { getCrowdSecEnvironment, isCrowdSecAgent, readsCrowdSecAlerts } from '@/src/lib/crowdsec/config';
import {
  addDecision,
  checkBouncerKey,
  clearCrowdSecReadCache,
  deleteDecision,
  deleteDecisionsFor,
  listAlerts,
  resetCrowdSecSession,
} from '@/src/lib/crowdsec/lapi-client';

const NOW = Date.parse('2026-11-23T10:00:00Z');
const ago = (ms: number) => new Date(NOW - ms).toISOString();
const options = { tickerMs: 60_000, now: NOW, ignoreMachines: ['ingressi-web'] };

describe('listCrowdSecNodes', () => {
  it('lists log processors then bouncers, by address, without the dashboard machine', () => {
    const nodes = listCrowdSecNodes(
      {
        machines: [
          { machineId: 'waf-node3', ipAddress: '10.0.0.13', last_heartbeat: ago(20_000), version: 'v1.8.2', isValidated: true },
          { machineId: 'ingressi-web', ipAddress: '172.18.0.5', last_heartbeat: null, isValidated: true },
          { machineId: 'localhost', ipAddress: '127.0.0.1', last_heartbeat: ago(10_000), version: 'v1.8.2', isValidated: true },
          { machineId: 'waf-node2', ipAddress: '10.0.0.12', last_heartbeat: ago(30_000), version: 'v1.8.2', isValidated: true },
        ],
        bouncers: [
          { name: 'caddy-node2', ip_address: '10.0.0.12', last_pull: ago(30_000), version: 'caddy-cs-bouncer/v0.15.0' },
          { name: 'ingressi_caddy', ip_address: '172.18.0.3', last_pull: ago(5_000) },
        ],
      },
      options
    );
    expect(nodes.map((node) => `${node.kind}:${node.name}`)).toEqual([
      'log_processor:waf-node2',
      'log_processor:waf-node3',
      'log_processor:localhost',
      'bouncer:caddy-node2',
      'bouncer:ingressi_caddy',
    ]);
    expect(nodes.every((node) => node.state === 'ok' && node.reason === null)).toBe(true);
    expect(nodes[0]).toMatchObject({ address: '10.0.0.12', version: 'v1.8.2' });
  });

  it('marks late and silent log processors', () => {
    const nodes = listCrowdSecNodes(
      {
        machines: [
          { machineId: 'late', last_heartbeat: ago(HEARTBEAT_STALE_MS + 60_000) },
          { machineId: 'gone', last_heartbeat: ago(HEARTBEAT_OFFLINE_MS + 60_000) },
          { machineId: 'never', last_heartbeat: null },
          { machineId: 'zero', last_heartbeat: '0001-01-01T00:00:00Z' },
          { machineId: 'pending', last_heartbeat: ago(1_000), isValidated: false },
        ],
      },
      options
    );
    const state = Object.fromEntries(nodes.map((node) => [node.name, [node.state, node.reason]]));
    expect(state).toEqual({
      late: ['stale', 'nothing for 4 min'],
      gone: ['offline', 'nothing for 11 min'],
      never: ['offline', 'never sent a heartbeat'],
      zero: ['offline', 'never sent a heartbeat'],
      pending: ['offline', 'not validated'],
    });
  });

  it('judges bouncers by the pull interval', () => {
    expect(bouncerThresholds(60_000)).toEqual({ staleMs: 180_000, offlineMs: 600_000 });
    expect(bouncerThresholds(300_000)).toEqual({ staleMs: 900_000, offlineMs: 3_000_000 });
    const nodes = listCrowdSecNodes(
      {
        bouncers: [
          { name: 'slow-ticker', last_pull: ago(10 * 60_000) },
          { name: 'revoked', last_pull: ago(1_000), revoked: true },
          { name: 'never', last_pull: null },
        ],
      },
      { tickerMs: 300_000, now: NOW }
    );
    expect(nodes.map((node) => [node.name, node.state])).toEqual([
      ['never', 'offline'],
      ['revoked', 'offline'],
      ['slow-ticker', 'ok'],
    ]);
  });

  it("leaves out the satellites' dashboard accounts and the bouncers CrowdSec creates for dashboard lookups", () => {
    const nodes = listCrowdSecNodes(
      {
        machines: [
          { machineId: 'ingressi-web-waf-node2', ipAddress: '10.0.0.12', last_heartbeat: null, isValidated: true },
          { machineId: 'ingressi-webby', ipAddress: '10.0.0.14', last_heartbeat: ago(1_000), isValidated: true },
        ],
        bouncers: [
          { name: 'ingressi_caddy', ip_address: '172.20.0.3', last_pull: ago(5_000), type: 'caddy-cs-bouncer', auto_created: false },
          { name: 'ingressi_caddy@172.20.0.5', ip_address: '172.20.0.5', last_pull: ago(HEARTBEAT_OFFLINE_MS * 50), type: 'Bun', auto_created: true },
          { name: 'ingressi_caddy@172.20.0.6', ip_address: '172.20.0.6', last_pull: ago(1_000), type: CROWDSEC_DASHBOARD_TYPE, auto_created: true },
          // The same key from a second Caddy: a node.
          { name: 'ingressi_caddy@10.0.0.20', ip_address: '10.0.0.20', last_pull: ago(1_000), type: 'caddy-cs-bouncer', auto_created: true },
        ],
      },
      options
    );
    expect(nodes.map((node) => node.name)).toEqual(['ingressi-webby', 'ingressi_caddy@10.0.0.20', 'ingressi_caddy']);
  });

  it('copes with a missing or malformed snapshot', () => {
    expect(listCrowdSecNodes(null, options)).toEqual([]);
    // A satellite's own snapshot (agent mode) has no machines or bouncers.
    expect(listCrowdSecNodes({ machines: null, bouncers: null }, options)).toEqual([]);
    expect(listCrowdSecNodes({ machines: 'x', bouncers: [null, { name: '' }, { name: 42 }] }, options)).toEqual([]);
  });
});

describe('CROWDSEC_ROLE', () => {
  const saved = { key: process.env.CROWDSEC_BOUNCER_KEY, role: process.env.CROWDSEC_ROLE };
  afterEach(() => {
    for (const [name, value] of [['CROWDSEC_BOUNCER_KEY', saved.key], ['CROWDSEC_ROLE', saved.role]] as const) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it('is central unless set to agent', () => {
    process.env.CROWDSEC_BOUNCER_KEY = 'key';
    delete process.env.CROWDSEC_ROLE;
    expect(getCrowdSecEnvironment()?.role).toBe('central');
    expect(isCrowdSecAgent()).toBe(false);
    process.env.CROWDSEC_ROLE = 'Agent';
    expect(getCrowdSecEnvironment()?.role).toBe('agent');
    expect(isCrowdSecAgent()).toBe(true);
    process.env.CROWDSEC_ROLE = 'satellite';
    expect(getCrowdSecEnvironment()?.role).toBe('central');
  });

  it('means nothing without a bouncer key', () => {
    delete process.env.CROWDSEC_BOUNCER_KEY;
    process.env.CROWDSEC_ROLE = 'agent';
    expect(isCrowdSecAgent()).toBe(false);
  });
});

describe("a satellite's machine account", () => {
  const NAMES = ['CROWDSEC_BOUNCER_KEY', 'CROWDSEC_ROLE', 'CROWDSEC_LAPI_URL', 'CROWDSEC_MACHINE_ID', 'CROWDSEC_MACHINE_PASSWORD'] as const;
  const saved = Object.fromEntries(NAMES.map((name) => [name, process.env[name]]));
  const fetchMock = vi.fn();
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

  function satellite(password: string | null) {
    process.env.CROWDSEC_BOUNCER_KEY = 'key-2';
    process.env.CROWDSEC_ROLE = 'agent';
    process.env.CROWDSEC_LAPI_URL = 'http://10.0.0.11:8080';
    process.env.CROWDSEC_MACHINE_ID = 'ingressi-web-waf-node2';
    if (password) process.env.CROWDSEC_MACHINE_PASSWORD = password;
    else delete process.env.CROWDSEC_MACHINE_PASSWORD;
    resetCrowdSecSession();
    clearCrowdSecReadCache();
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  }

  afterEach(() => {
    vi.unstubAllGlobals();
    for (const name of NAMES) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
    resetCrowdSecSession();
    clearCrowdSecReadCache();
  });

  it('is what lets a satellite read alerts and decisions', () => {
    satellite(null);
    expect(readsCrowdSecAlerts()).toBe(false);
    satellite('web-secret');
    expect(readsCrowdSecAlerts()).toBe(true);
    delete process.env.CROWDSEC_ROLE;
    delete process.env.CROWDSEC_MACHINE_PASSWORD;
    // A central node reads them, and says so when its password is missing.
    expect(readsCrowdSecAlerts()).toBe(true);
    delete process.env.CROWDSEC_BOUNCER_KEY;
    expect(readsCrowdSecAlerts()).toBe(false);
  });

  it("reads the central node's alerts", async () => {
    satellite('web-secret');
    fetchMock.mockResolvedValueOnce(reply(200, { token: 'jwt' })).mockResolvedValueOnce(reply(200, [{ id: 7, scenario: 's', machine_id: 'waf-node3', source: {} }]));
    await expect(listAlerts({ since: '24h' })).resolves.toHaveLength(1);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toMatchObject({ machine_id: 'ingressi-web-waf-node2' });
    expect(fetchMock.mock.calls[1][0]).toMatch(/^http:\/\/10\.0\.0\.11:8080\/v1\/alerts\?/);
  });

  it('changes no decision, without asking CrowdSec', async () => {
    satellite('web-secret');
    for (const change of [
      () => addDecision({ target: '192.0.2.1', type: 'ban', duration: '4h', reason: 'test' }),
      () => deleteDecision(5),
      () => deleteDecisionsFor('192.0.2.1'),
    ]) {
      await expect(change()).rejects.toMatchObject({ status: 409, message: CROWDSEC_MANAGED_ON_CENTRAL });
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('names its requests, so the bouncer list tells them from Caddy', async () => {
    satellite(null);
    fetchMock.mockResolvedValueOnce(reply(200, null));
    await expect(checkBouncerKey()).resolves.toEqual({ ok: true });
    const headers = fetchMock.mock.calls[0][1].headers;
    expect(headers['User-Agent']).toMatch(new RegExp(`^${CROWDSEC_DASHBOARD_TYPE}/`));
    expect(headers['X-Api-Key']).toBe('key-2');
  });
});
