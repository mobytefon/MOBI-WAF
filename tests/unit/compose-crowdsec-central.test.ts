/**
 * Centralised CrowdSec over several nodes (documentation/crowdsec-central.md):
 * docker-compose.crowdsec-central.yml publishes the central local API on a
 * private address and registers the satellites' log processors and
 * bouncers; docker-compose.crowdsec-agent.yml runs a log processor only on a
 * satellite, pointed at it, with no database. Neither touches caddy (the
 * l4-port-manager recreates it with at most one extra file). Plain block
 * style, read without a YAML parser, as in compose-crowdsec.test.ts.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '../..');
const read = (file: string) => readFileSync(join(ROOT, file), 'utf8').replace(/\r\n/g, '\n');

/** The top-level `section:` of a compose file, its entries and their lines without comments. */
function entries(file: string, section: string): Map<string, string> {
  const lines = read(file).split('\n');
  const start = lines.indexOf(`${section}:`);
  expect(start, `${file} has ${section}:`).toBeGreaterThanOrEqual(0);
  const out = new Map<string, string[]>();
  let current: string | null = null;
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line)) break;
    const name = /^ {2}([a-z0-9-]+):\s*$/.exec(line)?.[1];
    if (name) {
      current = name;
      out.set(name, []);
    } else if (current && !/^\s*#/.test(line)) {
      out.get(current)!.push(line.replace(/\s+#.*$/, ''));
    }
  }
  return new Map([...out].map(([name, body]) => [name, `\n${body.join('\n')}`]));
}

/** The `- item` lines of a service's `key:` list. */
function list(service: string, key: string): string[] {
  const block = new RegExp(`\\n {4}${key}:\\n((?: {6}- .*\\n?)+)`).exec(service)?.[1] ?? '';
  return block.split('\n').map((line) => line.replace(/^ {6}- /, '').trim()).filter(Boolean);
}

const required = (name: string) => `\${${name}:?ERROR - ${name} is required}`;

describe('docker-compose.crowdsec-central.yml', () => {
  const FILE = 'docker-compose.crowdsec-central.yml';
  const services = entries(FILE, 'services');
  const crowdsec = services.get('crowdsec')!;

  it('changes crowdsec only', () => {
    expect([...services.keys()]).toEqual(['crowdsec']);
    expect(read(FILE)).not.toContain('docker.sock');
  });

  it('publishes the local API on the private address only, not metrics', () => {
    expect(list(crowdsec, 'ports')).toEqual([`"${required('CROWDSEC_LAPI_BIND')}:8080:8080"`]);
    expect(crowdsec).not.toContain('6060');
  });

  it("registers the satellites' log processors and bouncers", () => {
    expect(crowdsec).toContain(`CROWDSEC_AGENT_MACHINES: ${required('CROWDSEC_AGENT_MACHINES')}`);
    expect(crowdsec).toContain(`CROWDSEC_EXTRA_BOUNCERS: ${required('CROWDSEC_EXTRA_BOUNCERS')}`);
  });
});

describe('docker-compose.crowdsec-agent.yml', () => {
  const FILE = 'docker-compose.crowdsec-agent.yml';
  const services = entries(FILE, 'services');
  const crowdsec = services.get('crowdsec')!;
  const web = services.get('web')!;

  it('runs crowdsec and extends web, with no database and caddy left alone', () => {
    expect([...services.keys()].sort()).toEqual(['crowdsec', 'web']);
    expect(read(FILE)).not.toContain('crowdsec-db');
    expect(read(FILE)).not.toContain('docker.sock');
    expect(crowdsec).toMatch(/\n {4}build:\n {6}context: \.\n {6}dockerfile: docker\/crowdsec\/Dockerfile/);
    for (const [name, body] of services) expect(body, name).not.toMatch(/\n {4}(ports|privileged|security_opt):/);
  });

  it('is a log processor of the central local API', () => {
    expect(crowdsec).toContain('DISABLE_LOCAL_API: "true"');
    expect(crowdsec).toContain('DISABLE_ONLINE_API: "true"');
    expect(crowdsec).toContain(`LOCAL_API_URL: ${required('CROWDSEC_CENTRAL_LAPI_URL')}`);
    expect(crowdsec).toContain(`AGENT_USERNAME: ${required('CROWDSEC_AGENT_ID')}`);
    expect(crowdsec).toContain(`AGENT_PASSWORD: ${required('CROWDSEC_AGENT_PASSWORD')}`);
    // Nothing of the central node's own secrets (web's machine password is
    // its own, CROWDSEC_WEB_MACHINE_PASSWORD).
    for (const name of ['CROWDSEC_DB_PASSWORD', '${CROWDSEC_MACHINE_PASSWORD', 'BOUNCER_KEY_', 'ENROLL_KEY']) {
      expect(read(FILE).replace(/^#.*$/gm, ''), name).not.toContain(name);
    }
  });

  it('installs the same hub items as the central node', () => {
    const central = entries('docker-compose.crowdsec.yml', 'services').get('crowdsec')!;
    const line = (body: string, key: string) => new RegExp(`\\n {6}${key}: (.*)`).exec(body)?.[1];
    expect(line(crowdsec, 'COLLECTIONS')).toBe(line(central, 'COLLECTIONS'));
    expect(line(crowdsec, 'PARSERS')).toBe(line(central, 'PARSERS'));
  });

  it("reads Caddy's logs read-only and shares the managed volume with web", () => {
    expect(list(crowdsec, 'volumes')).toEqual([
      '/usr/share/zoneinfo:/usr/share/zoneinfo:ro',
      '/etc/localtime:/etc/localtime:ro',
      '/etc/timezone:/etc/timezone:ro',
      '${CADDY_LOGS_DIR:-caddy-logs}:/var/log/caddy:ro',
      'crowdsec-config:/etc/crowdsec',
      'crowdsec-data:/var/lib/crowdsec/data',
      'crowdsec-managed:/ingressi',
    ]);
    expect(list(crowdsec, 'networks')).toEqual(['caddy-network']);
    expect(list(web, 'volumes')).toEqual(['crowdsec-managed:/crowdsec-managed']);
    expect([...entries(FILE, 'volumes').keys()]).toEqual(['crowdsec-config', 'crowdsec-data', 'crowdsec-managed']);
  });

  it("points Caddy's bouncer at the central local API with this node's key", () => {
    expect(web).toContain(`CROWDSEC_LAPI_URL: ${required('CROWDSEC_CENTRAL_LAPI_URL')}`);
    expect(web).toContain(`CROWDSEC_BOUNCER_KEY: ${required('CROWDSEC_BOUNCER_KEY')}`);
    expect(web).toContain('CROWDSEC_MANAGED_DIR: /crowdsec-managed');
    expect(web).toContain('CROWDSEC_ROLE: agent');
    expect(web).not.toContain('CROWDSEC_METRICS_URL');
  });

  it("gives web an optional read-only machine account named after this node's log processor", () => {
    // ingressi-web-<node>: a dashboard, left out of the Settings page's nodes (crowdsec/nodes.ts).
    expect(web).toContain(`CROWDSEC_MACHINE_ID: ingressi-web-${required('CROWDSEC_AGENT_ID')}`);
    expect(web).toContain('CROWDSEC_MACHINE_PASSWORD: ${CROWDSEC_WEB_MACHINE_PASSWORD:-}');
    expect(web).not.toContain('CROWDSEC_AGENT_PASSWORD');
  });

  it('documents every variable in .env.example', () => {
    const env = read('.env.example');
    for (const name of [
      'CROWDSEC_LAPI_BIND',
      'CROWDSEC_AGENT_MACHINES',
      'CROWDSEC_EXTRA_BOUNCERS',
      'CROWDSEC_CENTRAL_LAPI_URL',
      'CROWDSEC_AGENT_ID',
      'CROWDSEC_AGENT_PASSWORD',
      'CROWDSEC_WEB_MACHINE_PASSWORD',
    ]) {
      expect(env).toMatch(new RegExp(`\\n# ${name}=`));
    }
  });
});

describe('docker/crowdsec image, agent mode', () => {
  const dockerfile = read('docker/crowdsec/Dockerfile');
  const agentConfig = read('docker/crowdsec/config.agent.yaml.local');
  const entrypoint = read('docker/crowdsec/ingressi-entrypoint.sh');
  const sync = read('docker/crowdsec/ingressi-sync.sh');

  it('ships the agent configuration: no local API, no database, no variables', () => {
    expect(dockerfile).toContain('docker/crowdsec/config.agent.yaml.local');
    expect(dockerfile).toContain('/usr/local/share/ingressi/config.agent.yaml.local');
    expect(agentConfig).toMatch(/\napi:\n {2}server:\n {4}enable: false\n/);
    expect(agentConfig).not.toContain('db_config');
    expect(agentConfig).not.toMatch(/\$\{/);
  });

  it('chooses the role by DISABLE_LOCAL_API and needs only the agent credentials then', () => {
    expect(entrypoint).toContain('case "${DISABLE_LOCAL_API:-}" in');
    expect(entrypoint).toContain('export INGRESSI_AGENT_MODE="$agent_mode"');
    expect(entrypoint).toMatch(/if \[ "\$agent_mode" = true \]; then\n(?: {2}.*\n)*? {2}install -m 0600 "\$share\/config\.agent\.yaml\.local" \/etc\/crowdsec\/config\.yaml\.local\nelse\n(?: {2}.*\n)*? {2}install -m 0600 "\$share\/config\.yaml\.local"/);
    for (const name of ['LOCAL_API_URL', 'AGENT_USERNAME', 'AGENT_PASSWORD']) expect(entrypoint).toContain(`: "\${${name}:?`);
    expect(entrypoint).toMatch(/\n {2}bootstrap_agent &\n/);
  });

  it('registers the satellites on the central node: machines every start, bouncers once', () => {
    expect(entrypoint).toContain('for entry in ${CROWDSEC_AGENT_MACHINES:-}; do');
    expect(entrypoint).toContain('machines add "$id" --password "$password" -f /dev/null --force');
    expect(entrypoint).toContain('for entry in $CROWDSEC_EXTRA_BOUNCERS; do');
    expect(entrypoint).toContain('bouncers add "$name" -k "$key"');
    expect(entrypoint).toContain('bouncers list -o json');
    expect(entrypoint).toMatch(/register_agents\n {2}register_bouncers\n {2}exec \/usr\/local\/bin\/ingressi-sync\.sh/);
  });

  it('leaves the allowlist to the central node and reports no bouncers or machines', () => {
    expect(sync).toContain('agent_mode="${INGRESSI_AGENT_MODE:-false}"');
    expect(sync).toContain('if [ "$agent_mode" != true ] && [ -f "$desired/allowlist.txt" ]; then');
    expect(sync).toContain('if [ "$agent_mode" = true ] && [ "$what" != hub ]; then');
    expect(sync).toContain("'{at: $at, agent: $agent, bouncers: $bouncers[0], machines: $machines[0], hub: $hub[0]}'");
  });
});
