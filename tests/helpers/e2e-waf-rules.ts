/**
 * MOBI-WAF: docker-compose.yml mounts WAF_RULES_HOST_DIR (the host folder of
 * the OWASP CRS clones, $HOME when unset) into caddy and web. The e2e stacks
 * run on the CRS embedded in Caddy (tests/docker-compose.test.yml sets
 * WAF_RULES_DIR empty), so a temporary folder keeps Docker from creating
 * empty clone folders in the home directory; an explicit value is kept.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function wafRulesComposeEnv(): Record<string, string> {
  return { WAF_RULES_HOST_DIR: process.env.WAF_RULES_HOST_DIR || join(tmpdir(), 'mobiwaf-e2e-waf-rules') };
}
