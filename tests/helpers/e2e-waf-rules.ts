/**
 * MOBI-WAF: docker-compose.yml requires WAF_RULES_HOST_DIR (the host folder
 * of the OWASP CRS clones mounted into caddy). The e2e stacks run on the CRS
 * embedded in Caddy (tests/docker-compose.test.yml sets WAF_RULES_DIR empty),
 * so any folder satisfies the mount; an explicit value is kept.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function wafRulesComposeEnv(): Record<string, string> {
  return { WAF_RULES_HOST_DIR: process.env.WAF_RULES_HOST_DIR || join(tmpdir(), 'mobiwaf-e2e-waf-rules') };
}
