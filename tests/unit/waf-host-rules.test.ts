/**
 * MOBI-WAF: the OWASP CRS read from rule clones mounted into the Caddy
 * container (src/lib/waf-host-rules.ts, WAF_RULES_DIR).
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildWafHandler } from '../../src/lib/caddy-waf';
import type { WafExclusionRule } from '../../src/lib/waf-exclusions';
import { crsIncludeDirectives, wafHostRulesDir } from '../../src/lib/waf-host-rules';

const baseWaf = {
  enabled: true,
  mode: 'On' as const,
  load_owasp_crs: true,
  custom_directives: '',
};

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('wafHostRulesDir', () => {
  it('is null when WAF_RULES_DIR is unset or empty', () => {
    expect(wafHostRulesDir({})).toBeNull();
    expect(wafHostRulesDir({ WAF_RULES_DIR: '' })).toBeNull();
    expect(wafHostRulesDir({ WAF_RULES_DIR: '   ' })).toBeNull();
  });

  it('returns a plain absolute path without its trailing slash', () => {
    expect(wafHostRulesDir({ WAF_RULES_DIR: '/etc/coraza' })).toBe('/etc/coraza');
    expect(wafHostRulesDir({ WAF_RULES_DIR: ' /etc/coraza/ ' })).toBe('/etc/coraza');
  });

  it.each([
    'etc/coraza',
    '/',
    '/etc/co raza',
    '/etc/coraza\nSecRuleEngine Off',
    '/etc/"coraza"',
    '/etc/../root',
    'C:\\rules',
  ])('falls back to the embedded CRS for %j', (value) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(wafHostRulesDir({ WAF_RULES_DIR: value })).toBeNull();
    expect(warn).toHaveBeenCalled();
  });
});

describe('crsIncludeDirectives', () => {
  it('keeps the embedded includes without a rules dir', () => {
    const crs = crsIncludeDirectives(null);
    expect(crs.embedded).toBe(true);
    expect(crs.setup).toEqual(['Include @coraza.conf-recommended', 'Include @crs-setup.conf.example']);
    expect(crs.rules).toEqual(['Include @owasp_crs/*.conf']);
    expect(crs.beforeRules).toEqual([]);
    expect(crs.afterRules).toEqual([]);
  });

  it('includes the host clones and the CRS plugins', () => {
    const crs = crsIncludeDirectives('/etc/coraza');
    expect(crs.embedded).toBe(false);
    expect(crs.setup).toEqual([
      'Include /etc/coraza/coraza-coreruleset/coraza/v3/files/@coraza.conf-recommended',
      'Include /etc/coraza/coreruleset/crs-setup.conf.example',
      'Include /etc/coraza/coreruleset/plugins/*-config.conf',
    ]);
    expect(crs.beforeRules).toEqual(['Include /etc/coraza/coreruleset/plugins/*-before.conf']);
    expect(crs.rules).toEqual(['Include /etc/coraza/coreruleset/rules/*.conf']);
    expect(crs.afterRules).toEqual(['Include /etc/coraza/coreruleset/plugins/*-after.conf']);
  });

  it('includes the @coraza.conf-recommended the last build found', () => {
    const legacy = '/etc/coraza/coraza-coreruleset/rules/@coraza.conf-recommended';
    const crs = crsIncludeDirectives('/etc/coraza', {
      token: 't',
      corazaConf: legacy,
      crsSetup: null,
      rules: null,
      pluginsConfig: [],
      pluginsBefore: [],
      pluginsAfter: [],
    });
    expect(crs.setup.slice(0, 2)).toEqual(['# MOBI-WAF rule files t', `Include ${legacy}`]);
  });
});

describe('buildWafHandler with WAF_RULES_DIR', () => {
  it('uses the embedded CRS when WAF_RULES_DIR is empty', () => {
    vi.stubEnv('WAF_RULES_DIR', '');
    const handler = buildWafHandler(baseWaf);
    expect(handler.load_owasp_crs).toBe(true);
    expect(handler.directives).toContain('Include @owasp_crs/*.conf');
    expect(handler.directives).not.toContain('/etc/coraza');
  });

  it('includes the host rules and leaves load_owasp_crs off', () => {
    vi.stubEnv('WAF_RULES_DIR', '/etc/coraza');
    const handler = buildWafHandler(baseWaf);
    const directives = handler.directives as string;
    // load_owasp_crs would serve every "@…" path from the embedded copy.
    expect(handler.load_owasp_crs).toBeUndefined();
    expect(directives).toContain('Include /etc/coraza/coraza-coreruleset/coraza/v3/files/@coraza.conf-recommended');
    expect(directives).toContain('Include /etc/coraza/coreruleset/rules/*.conf');
    expect(directives).not.toContain('Include @');
  });

  it('orders the includes like the CRS plugin docs, around the tuning and exclusions', () => {
    vi.stubEnv('WAF_RULES_DIR', '/etc/coraza');
    const directives = buildWafHandler(
      { ...baseWaf, paranoia_level: 2, excluded_rule_ids: [942100] } as typeof baseWaf,
      'test',
      [{ id: 1, ruleId: 941100, pathMatch: 'prefix', path: '/upload', variable: null }] satisfies WafExclusionRule[]
    ).directives as string;
    const at = (needle: string) => {
      const index = directives.indexOf(needle);
      expect(index, needle).toBeGreaterThanOrEqual(0);
      return index;
    };
    const coraza = at('@coraza.conf-recommended');
    const setup = at('crs-setup.conf.example');
    const config = at('plugins/*-config.conf');
    const before = at('plugins/*-before.conf');
    const rules = at('coreruleset/rules/*.conf');
    const after = at('plugins/*-after.conf');
    const removed = at('SecRuleRemoveById');
    const engine = at('SecRuleEngine On');
    expect(coraza).toBeLessThan(setup);
    expect(setup).toBeLessThan(config);
    expect(config).toBeLessThan(before);
    expect(before).toBeLessThan(rules);
    expect(rules).toBeLessThan(after);
    expect(after).toBeLessThan(removed);
    expect(removed).toBeLessThan(engine);
  });

  it('adds no CRS or plugin include when the CRS is off', () => {
    vi.stubEnv('WAF_RULES_DIR', '/etc/coraza');
    const directives = buildWafHandler({ ...baseWaf, load_owasp_crs: false }).directives as string;
    expect(directives).not.toContain('Include');
  });

  it('points custom @owasp_crs/ data-file rules at the host rules dir', () => {
    vi.stubEnv('WAF_RULES_DIR', '/etc/coraza');
    const directives = buildWafHandler({
      ...baseWaf,
      custom_directives: [
        'SecRule REQUEST_HEADERS:User-Agent "@pmFromFile @owasp_crs/scanners-user-agents.data" "id:9301,phase:1,deny"',
        'SecRule REMOTE_ADDR "!@ipMatchFromFile @owasp_crs/ssrf.data" "id:9302,phase:1,deny"',
        'SecRule ARGS "@contains @owasp_crs/x" "id:9303,phase:2,deny"',
      ].join('\n'),
    }).directives as string;
    expect(directives).toContain('"@pmFromFile /etc/coraza/coreruleset/rules/scanners-user-agents.data"');
    expect(directives).toContain('"!@ipMatchFromFile /etc/coraza/coreruleset/rules/ssrf.data"');
    // Only data-file operator arguments are rewritten.
    expect(directives).toContain('"@contains @owasp_crs/x"');
  });
});
