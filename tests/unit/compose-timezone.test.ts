/**
 * MOBI-WAF runs its containers in Vietnam time (documentation/configuration.md,
 * "Container time zone"): every service that sets TZ also mounts the host's
 * zoneinfo database and /etc/localtime, and no compose file mounts the
 * deprecated /etc/timezone, which many hosts lack (Docker would then create a
 * directory there, or fail under rootless Docker).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '../..');
const COMPOSE_FILES = readdirSync(ROOT).filter((f) => /^docker-compose(\.[\w-]+)?\.ya?ml$/.test(f));
const read = (file: string) => readFileSync(join(ROOT, file), 'utf8').replace(/\r\n/g, '\n');

/** Each service block (`  name:` under top-level `services:`) of a compose file. */
function services(file: string): Map<string, string> {
  const lines = read(file).split('\n');
  const start = lines.indexOf('services:');
  const out = new Map<string, string>();
  if (start < 0) return out;
  let name: string | null = null;
  let body: string[] = [];
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line)) break;
    const m = /^ {2}([\w.-]+):\s*$/.exec(line);
    if (m) {
      if (name) out.set(name, body.join('\n'));
      name = m[1];
      body = [];
    } else if (name) {
      body.push(line);
    }
  }
  if (name) out.set(name, body.join('\n'));
  return out;
}

describe('container time zone', () => {
  it('finds the compose files', () => {
    expect(COMPOSE_FILES).toContain('docker-compose.yml');
  });

  it.each(COMPOSE_FILES)('%s never mounts /etc/timezone', (file) => {
    expect(read(file)).not.toContain('/etc/timezone');
  });

  it.each(COMPOSE_FILES)('%s: services with TZ mount zoneinfo and /etc/localtime', (file) => {
    for (const [name, body] of services(file)) {
      if (!/\bTZ[:=] ?Asia\/Ho_Chi_Minh/.test(body)) continue;
      expect(body, `${file} ${name}`).toContain('- /usr/share/zoneinfo:/usr/share/zoneinfo:ro');
      expect(body, `${file} ${name}`).toContain('- /etc/localtime:/etc/localtime:ro');
    }
  });

  it('runs the base stack in Vietnam time', () => {
    const base = services('docker-compose.yml');
    for (const name of ['web', 'caddy', 'clickhouse']) {
      expect(base.get(name), name).toMatch(/\bTZ[:=] ?Asia\/Ho_Chi_Minh/);
    }
  });
});
