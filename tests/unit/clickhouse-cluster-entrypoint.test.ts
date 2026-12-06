/**
 * MOBI-WAF: the central node's ClickHouse writes the cluster waf_cluster from
 * CH_SHARD_HOSTS at every start (docker/clickhouse/cluster/entrypoint.sh,
 * docker-compose.clickhouse-central.yml), so any number of nodes works
 * without editing a file of the repository. The script runs under the
 * image's BusyBox sh; here under the system's POSIX sh.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '../..');
const SCRIPT = join(ROOT, 'docker/clickhouse/cluster/entrypoint.sh');
const read = (file: string) => readFileSync(join(ROOT, file), 'utf8').replace(/\r\n/g, '\n');

let dir: string | null = null;
afterEach(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = null;
});

function run(env: Record<string, string>) {
  dir = mkdtempSync(join(tmpdir(), 'ch-cluster-'));
  const out = join(dir, 'remote-servers.xml');
  const result = spawnSync('sh', [SCRIPT, 'started'], {
    env: { NODE_ENV: 'test', PATH: process.env.PATH ?? '/usr/bin:/bin', CH_REMOTE_SERVERS_FILE: out, CH_ENTRYPOINT: 'echo', ...env },
    encoding: 'utf8',
  });
  let xml: string | null;
  try {
    xml = readFileSync(out, 'utf8');
  } catch {
    xml = null;
  }
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, xml };
}

/** host:port of every replica, in order. */
function replicas(xml: string): string[] {
  return [...xml.matchAll(/<host>([^<]*)<\/host>\s*<port>(\d+)<\/port>/g)].map((m) => `${m[1]}:${m[2]}`);
}

describe('clickhouse cluster entrypoint', () => {
  it('writes this server and one shard per listed node, then runs the image entrypoint', () => {
    const result = run({ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '10.0.0.12, 10.0.0.13 node4.lan:9440 [fd00::5]' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.trim()).toBe('started');
    expect(replicas(result.xml!)).toEqual(['localhost:9000', '10.0.0.12:9000', '10.0.0.13:9000', 'node4.lan:9440', 'fd00::5:9000']);
    expect(result.xml).toContain('<waf_cluster>');
    // Credentials come from the container's environment, never the file.
    expect(result.xml).not.toContain('>p<');
    expect(result.xml!.match(/<password from_env="CLICKHOUSE_PASSWORD"\/>/g)).toHaveLength(5);
    expect(result.xml!.match(/<user from_env="CLICKHOUSE_USER"\/>/g)).toHaveLength(5);
  });

  it('works for two nodes and lists a repeated address once', () => {
    const result = run({ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '10.0.0.12 10.0.0.12:9000 ' });
    expect(result.status, result.stderr).toBe(0);
    expect(replicas(result.xml!)).toEqual(['localhost:9000', '10.0.0.12:9000']);
  });

  it.each([
    [{ CH_SHARD_HOSTS: '10.0.0.12' }, /CLICKHOUSE_PASSWORD/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: ' , ' }, /CH_SHARD_HOSTS is empty/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '10.0.0.12 localhost' }, /always the first shard/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '127.0.0.1' }, /always the first shard/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: 'fd00::5' }, /as \[fd00::5\]/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '10.0.0.12:99999' }, /no valid port/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: '10.0.0.12:' }, /no valid port/],
    [{ CLICKHOUSE_PASSWORD: 'p', CH_SHARD_HOSTS: 'a<b>' }, /not a host name/],
  ])('refuses to start with %j', (env, message) => {
    const result = run(env as Record<string, string>);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(message);
    expect(result.stdout).not.toContain('started');
    expect(result.xml).toBeNull();
  });

  it('is valid POSIX sh with LF line endings', () => {
    expect(readFileSync(SCRIPT, 'utf8')).not.toContain('\r');
    expect(() => execFileSync('sh', ['-n', SCRIPT])).not.toThrow();
  });
});

describe('docker-compose.clickhouse-central.yml', () => {
  const overlay = read('docker-compose.clickhouse-central.yml');

  it('runs the cluster entrypoint with the shard list and points web at the cluster', () => {
    expect(overlay).toContain('entrypoint: ["/bin/sh", "/usr/local/bin/ingressi-cluster-entrypoint.sh"]');
    expect(overlay).toContain('- ./docker/clickhouse/cluster/entrypoint.sh:/usr/local/bin/ingressi-cluster-entrypoint.sh:ro');
    expect(overlay).toMatch(/CH_SHARD_HOSTS: \$\{CH_SHARD_HOSTS:-\$\{CH_SHARD2_HOST:\?[^}]*\} \$\{CH_SHARD3_HOST:-\}\}/);
    expect(overlay).toContain('CLICKHOUSE_CLUSTER: waf_cluster');
    // The cluster name the script writes is the one web reads through.
    expect(readFileSync(SCRIPT, 'utf8')).toContain('<waf_cluster>');
  });

  it('no longer ships a fixed list of shards', () => {
    expect(overlay).not.toContain('remote-servers.xml');
    expect(() => readFileSync(join(ROOT, 'docker/clickhouse/cluster/remote-servers.xml'))).toThrow();
  });
});
