/**
 * MOBI-WAF: how the compose files fit together (documentation/production-deployment.md,
 * "Compose files by node role"). docker-compose.yml is the whole single-node
 * stack and each overlay adds one feature or role. The l4-port-manager
 * recreates caddy from docker-compose.yml with at most one extra file, so no
 * overlay may change caddy; the WAF rule clones' host folder must resolve the
 * same inside that sidecar as on the host. No YAML parser: the files are
 * plain block style, as in compose-postgres.test.ts.
 */
import { readdirSync, readFileSync } from 'node:fs';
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

const OVERLAYS = readdirSync(ROOT)
  .filter((file) => /^docker-compose\..+\.yml$/.test(file))
  .sort();
const RULES_DIR = '${WAF_RULES_HOST_DIR:-${HOME}}';

/** The COMPOSE_FILE examples in .env.example, each as its list of files. */
function envRecipes(): string[][] {
  return [...read('.env.example').matchAll(/^# COMPOSE_FILE=(.+)$/gm)].map((m) => m[1].split(':'));
}

describe('compose file layout', () => {
  it('finds the overlays', () => {
    expect(OVERLAYS).toEqual(
      expect.arrayContaining([
        'docker-compose.argus.yml',
        'docker-compose.clickhouse-central.yml',
        'docker-compose.clickhouse-shard.yml',
        'docker-compose.crowdsec-agent.yml',
        'docker-compose.crowdsec-central.yml',
        'docker-compose.crowdsec.yml',
      ])
    );
    // Upstream's HA and bundled-PostgreSQL examples are not shipped (not run here).
    expect(OVERLAYS).not.toContain('docker-compose.ha.yml');
    expect(OVERLAYS).not.toContain('docker-compose.postgres.yml');
  });

  it('leaves caddy to docker-compose.yml: the l4-port-manager recreates it from there', () => {
    for (const file of OVERLAYS) {
      expect([...entries(file, 'services').keys()], file).not.toContain('caddy');
    }
  });

  it('mounts the WAF rule clones from WAF_RULES_HOST_DIR, else $HOME, the same in web, caddy and the L4 sidecar', () => {
    const services = entries('docker-compose.yml', 'services');
    for (const name of ['web', 'caddy']) {
      const body = services.get(name)!;
      expect(body, name).toContain(`- ${RULES_DIR}/coreruleset:/etc/coraza/coreruleset:ro`);
      expect(body, name).toContain(`- ${RULES_DIR}/coraza-coreruleset:/etc/coraza/coraza-coreruleset:ro`);
    }
    // Resolved on the host: inside the sidecar HOME is /root.
    expect(services.get('l4-port-manager')).toContain(`WAF_RULES_HOST_DIR: ${RULES_DIR}`);
    // No other spelling of the variable anywhere in the base file.
    const uses = read('docker-compose.yml')
      .split('\n')
      .filter((line) => !/^\s*#/.test(line))
      .flatMap((line) => line.match(/\$\{WAF_RULES_HOST_DIR[^}]*\}+/g) ?? []);
    expect(uses.length).toBe(5);
    expect(new Set(uses)).toEqual(new Set([RULES_DIR]));
    expect(read('.env.example')).toMatch(/\n# WAF_RULES_HOST_DIR=\/home\/<user>\n/);
  });

  it('gives each node role a COMPOSE_FILE example that follows the ordering rules', () => {
    const recipes = envRecipes();
    expect(recipes.length).toBeGreaterThanOrEqual(3);
    for (const files of recipes) {
      const label = files.join(':');
      expect(files[0], label).toBe('docker-compose.yml');
      for (const file of files.slice(1)) expect(OVERLAYS, label).toContain(file);
      expect(new Set(files).size, label).toBe(files.length);
      // The agent replaces the full CrowdSec overlay; the central one extends it.
      expect(files.includes('docker-compose.crowdsec-agent.yml') && files.includes('docker-compose.crowdsec.yml'), label).toBe(false);
      const central = files.indexOf('docker-compose.crowdsec-central.yml');
      if (central >= 0) expect(files.indexOf('docker-compose.crowdsec.yml'), label).toBeGreaterThanOrEqual(0);
      if (central >= 0) expect(files.indexOf('docker-compose.crowdsec.yml'), label).toBeLessThan(central);
      expect(files.includes('docker-compose.clickhouse-central.yml') && files.includes('docker-compose.clickhouse-shard.yml'), label).toBe(false);
    }
  });

  it('documents every overlay in the production deployment guide', () => {
    const guide = read('documentation/production-deployment.md');
    for (const file of OVERLAYS) {
      expect(guide, file).toContain(`| \`${file}\` |`);
    }
  });
});
