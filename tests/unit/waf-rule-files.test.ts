/**
 * MOBI-WAF: WAF rule files edited from the dashboard (src/lib/waf-rule-files.ts):
 * the paths and limits the setting accepts, the files each node writes to
 * <WAF_RULES_DIR>/managed/active, the Include lines and the reload token.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lstat, mkdir, mkdtemp, readFile, readlink, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestDb } from '../helpers/db';

const ctx = vi.hoisted(() => ({ db: null as unknown as TestDb }));

vi.mock('../../src/lib/db', async () => {
  const { createTestDb } = await import('../helpers/db');
  ctx.db = createTestDb();
  return (await import('../helpers/db-module')).mockDbModule(() => ctx.db);
});

import { setSetting } from '../../src/lib/settings';
import { buildWafHandler } from '../../src/lib/caddy-waf';
import { preparedWafRules, setPreparedWafRules } from '../../src/lib/waf-host-rules';
import {
  listWafRuleTree,
  managedWafRuleKind,
  MAX_WAF_RULE_FILE_BYTES,
  parseWafRulesSetting,
  prepareWafRuleFiles,
  readWafRuleSource,
  searchWafRules,
  WAF_RULES_LOCAL_RELOAD_KEY,
  WAF_RULES_SETTING_KEY,
  wafRuleFileError,
  WafRuleFilesError,
  withManagedWafRuleFile,
  withoutManagedWafRuleFile,
} from '../../src/lib/waf-rule-files';

const NOW = '2026-12-06T00:00:00.000Z';
const crsWaf = { enabled: true, mode: 'On' as const, load_owasp_crs: true, custom_directives: '' };

describe('managed rule file paths', () => {
  it.each([
    ['plugins/mobifone-before.conf', 'plugin-before'],
    ['plugins/mobifone-after.conf', 'plugin-after'],
    ['plugins/mobifone-config.conf', 'plugin-config'],
    ['plugins/bad-agents.data', 'plugin-data'],
    ['rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf', 'rule'],
    ['rules/sql-errors.data', 'rule-data'],
    ['crs-setup.conf', 'crs-setup'],
  ])('accepts %s', (path, kind) => {
    expect(managedWafRuleKind(path)).toBe(kind);
  });

  it.each([
    'plugins/mobifone.conf',
    'plugins/../x-before.conf',
    'plugins/.hidden-before.conf',
    'plugins/a b-before.conf',
    'plugins/x-before.conf\nInclude /etc/passwd',
    'plugins/sub/x-before.conf',
    'rules/x.txt',
    '/etc/x-before.conf',
    'other/x-before.conf',
    'crs-setup.conf.example',
    '',
  ])('refuses %j', (path) => {
    expect(managedWafRuleKind(path)).toBeNull();
    expect(wafRuleFileError(path, '')).not.toBeNull();
  });

  it('refuses NUL bytes and files over the size limit', () => {
    expect(wafRuleFileError('plugins/a-before.conf', 'a\0b')).toMatch(/NUL/);
    expect(wafRuleFileError('plugins/a.data', 'x'.repeat(MAX_WAF_RULE_FILE_BYTES + 1))).toMatch(/larger/);
  });
});

describe('the waf_rules setting', () => {
  it('keeps only valid, unique entries from a stored or synced value', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const parsed = parseWafRulesSetting({
      revision: 3,
      files: [
        { path: 'plugins/b-after.conf', content: 'SecAction "id:9500002,pass,nolog"', updatedAt: NOW },
        { path: 'plugins/a-before.conf', content: 'SecAction "id:9500001,pass,nolog"' },
        { path: 'plugins/a-before.conf', content: 'duplicate' },
        { path: '../escape-before.conf', content: 'x' },
        { path: 'plugins/c-before.conf', content: 42 },
        'junk',
      ],
    });
    expect(parsed.revision).toBe(3);
    expect(parsed.files.map((file) => file.path)).toEqual(['plugins/a-before.conf', 'plugins/b-after.conf']);
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
    expect(parseWafRulesSetting(null)).toEqual({ revision: 0, files: [] });
    expect(parseWafRulesSetting({ revision: -1, files: {} })).toEqual({ revision: 0, files: [] });
  });

  it('adds, replaces and removes files', () => {
    let setting = withManagedWafRuleFile({ revision: 1, files: [] }, 'plugins/a-before.conf', 'one', NOW);
    setting = withManagedWafRuleFile(setting, 'plugins/a-before.conf', 'two', NOW);
    expect(setting.files).toEqual([{ path: 'plugins/a-before.conf', content: 'two', updatedAt: NOW }]);
    expect(withoutManagedWafRuleFile(setting, 'plugins/a-before.conf').files).toEqual([]);
    expect(() => withoutManagedWafRuleFile(setting, 'plugins/missing-before.conf')).toThrow(WafRuleFilesError);
    expect(() => withManagedWafRuleFile(setting, 'plugins/x.conf', '', NOW)).toThrow(WafRuleFilesError);
  });
});

describe('prepareWafRuleFiles and the rule browser', () => {
  let dir: string;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), 'mobiwafrules'));
    const crs = join(dir, 'coreruleset');
    await mkdir(join(crs, 'rules'), { recursive: true });
    await mkdir(join(crs, 'plugins'), { recursive: true });
    await mkdir(join(dir, 'coraza-coreruleset', 'coraza', 'v3', 'files'), { recursive: true });
    await writeFile(join(dir, 'coraza-coreruleset', 'coraza', 'v3', 'files', '@coraza.conf-recommended'), 'SecRuleEngine DetectionOnly\n');
    await writeFile(join(crs, 'crs-setup.conf.example'), '# setup\n');
    await writeFile(join(crs, 'rules', 'REQUEST-901-INITIALIZATION.conf'), `SecAction "id:901001,ver:'OWASP_CRS/4.25.0',pass"\n`);
    await writeFile(join(crs, 'rules', 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf'), 'SecRule ARGS "@rx select" "id:942100,block"\n');
    await writeFile(join(crs, 'rules', 'sql-errors.data'), 'error\n');
    await writeFile(join(crs, 'plugins', 'empty-before.conf'), '');
    vi.stubEnv('WAF_RULES_DIR', dir);
    await setSetting(WAF_RULES_SETTING_KEY, null);
    await setSetting(WAF_RULES_LOCAL_RELOAD_KEY, null);
  });

  afterEach(async () => {
    vi.unstubAllEnvs();
    setPreparedWafRules(null);
    await rm(dir, { recursive: true, force: true });
  });

  it('includes every CRS rule file by name, without managed files', async () => {
    await prepareWafRuleFiles();
    const prepared = preparedWafRules()!;
    expect(prepared.rules).toEqual([
      `${dir}/coreruleset/rules/REQUEST-901-INITIALIZATION.conf`,
      `${dir}/coreruleset/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`,
    ]);
    const directives = buildWafHandler(crsWaf).directives as string;
    expect(directives.split('\n')[0]).toBe(`# MOBI-WAF rule files ${prepared.token}`);
    expect(directives).toContain(`Include ${dir}/coreruleset/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`);
    expect(directives).not.toContain('rules/*.conf');
  });

  it('writes plugin files, a customized setup and a mirror of the CRS rules', async () => {
    await setSetting(WAF_RULES_SETTING_KEY, {
      revision: 0,
      files: [
        { path: 'plugins/mobi-before.conf', content: 'SecRule ARGS "@pmFromFile mobi.data" "id:9500010,deny"', updatedAt: NOW },
        { path: 'plugins/mobi.data', content: 'evil', updatedAt: NOW },
        { path: 'plugins/mobi-after.conf', content: '# after', updatedAt: NOW },
        { path: 'rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf', content: '# customized 942', updatedAt: NOW },
        { path: 'crs-setup.conf', content: '# my setup', updatedAt: NOW },
      ],
    });
    await prepareWafRuleFiles();
    const active = `${dir}/managed/active`;
    expect(await readFile(`${active}/plugins/mobi.data`, 'utf8')).toBe('evil\n');
    expect(await readFile(`${active}/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`, 'utf8')).toBe('# customized 942\n');
    // Not customized: a link to the clone, so relative data files still resolve.
    expect((await lstat(`${active}/rules/REQUEST-901-INITIALIZATION.conf`)).isSymbolicLink()).toBe(true);
    expect(await readlink(`${active}/rules/sql-errors.data`)).toBe(`${dir}/coreruleset/rules/sql-errors.data`);

    const directives = buildWafHandler(crsWaf).directives as string;
    const at = (line: string) => {
      const index = directives.indexOf(line);
      expect(index, line).toBeGreaterThanOrEqual(0);
      return index;
    };
    expect(directives).not.toContain('crs-setup.conf.example');
    expect(at(`Include ${active}/crs-setup.conf`)).toBeLessThan(at(`Include ${dir}/coreruleset/plugins/*-config.conf`));
    expect(at(`Include ${dir}/coreruleset/plugins/*-before.conf`)).toBeLessThan(at(`Include ${active}/plugins/mobi-before.conf`));
    expect(at(`Include ${active}/plugins/mobi-before.conf`)).toBeLessThan(at(`Include ${active}/rules/REQUEST-901-INITIALIZATION.conf`));
    expect(at(`Include ${active}/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`)).toBeLessThan(at(`Include ${active}/plugins/mobi-after.conf`));
    expect(directives).not.toContain(`Include ${active}/plugins/mobi.data`);
    // A second build swaps the tree in again and leaves nothing behind.
    await prepareWafRuleFiles();
    expect(await readFile(`${active}/crs-setup.conf`, 'utf8')).toBe('# my setup\n');
  });

  it('changes the token when a file, the clones or the reload revision change', async () => {
    const token = async () => {
      await prepareWafRuleFiles();
      return preparedWafRules()!.token;
    };
    const first = await token();
    expect(await token()).toBe(first);
    await setSetting(WAF_RULES_SETTING_KEY, { revision: 1, files: [] });
    const reloaded = await token();
    expect(reloaded).not.toBe(first);
    await writeFile(join(dir, 'coreruleset', 'plugins', 'host-after.conf'), '# from git');
    const pulled = await token();
    expect(pulled).not.toBe(reloaded);
    await setSetting(WAF_RULES_LOCAL_RELOAD_KEY, 1);
    expect(await token()).not.toBe(pulled);
  });

  it('finds @coraza.conf-recommended in the coraza/v3 layout, else in the legacy one', async () => {
    const modern = `${dir}/coraza-coreruleset/coraza/v3/files/@coraza.conf-recommended`;
    const legacy = `${dir}/coraza-coreruleset/rules/@coraza.conf-recommended`;
    await prepareWafRuleFiles();
    expect(preparedWafRules()!.corazaConf).toBe(modern);
    expect(buildWafHandler(crsWaf).directives).toContain(`Include ${modern}`);
    const modernToken = preparedWafRules()!.token;

    // A checkout of the legacy module (tags up to v4.25.0) has only rules/.
    await mkdir(join(dir, 'coraza-coreruleset', 'rules'), { recursive: true });
    await writeFile(legacy, 'SecRuleEngine DetectionOnly\n');
    await prepareWafRuleFiles();
    expect(preparedWafRules()!.corazaConf).toBe(modern);
    await rm(join(dir, 'coraza-coreruleset', 'coraza'), { recursive: true });
    await prepareWafRuleFiles();
    expect(preparedWafRules()!.corazaConf).toBe(legacy);
    expect(preparedWafRules()!.token).not.toBe(modernToken);
    const directives = buildWafHandler(crsWaf).directives as string;
    expect(directives).toContain(`Include ${legacy}`);
    expect(directives).not.toContain('coraza/v3/files');
    expect((await listWafRuleTree()).setup.map((file) => file.name)).toEqual(['crs-setup.conf.example', '@coraza.conf-recommended']);
    expect(await readWafRuleSource({ source: 'coraza', name: '@coraza.conf-recommended' })).toBe('SecRuleEngine DetectionOnly\n');
  });

  it('fails the build when the CRS clone holds no rules', async () => {
    await rm(join(dir, 'coreruleset', 'rules'), { recursive: true });
    await mkdir(join(dir, 'coreruleset', 'rules'));
    await expect(prepareWafRuleFiles()).rejects.toThrow(/holds no CRS rule files/);
  });

  it('lists, reads and searches the files', async () => {
    await setSetting(WAF_RULES_SETTING_KEY, {
      revision: 2,
      files: [{ path: 'rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf', content: 'SecRule ARGS "@rx x" "id:942100,deny"', updatedAt: NOW }],
    });
    const tree = await listWafRuleTree();
    expect(tree.crsVersion).toBe('4.25.0');
    expect(tree.revision).toBe(2);
    expect(tree.crsRules.find((file) => file.name.startsWith('REQUEST-942'))?.customized).toBe(true);
    expect(tree.setup.map((file) => file.name)).toEqual(['crs-setup.conf.example', '@coraza.conf-recommended']);
    expect(tree.hostPlugins.map((file) => file.name)).toEqual(['empty-before.conf']);

    expect(await readWafRuleSource({ source: 'crs-rules', name: 'sql-errors.data' })).toBe('error\n');
    await expect(readWafRuleSource({ source: 'crs-rules', name: '../crs-setup.conf.example' })).rejects.toThrow(WafRuleFilesError);
    await expect(readWafRuleSource({ source: 'coraza', name: 'crs-setup.conf.example' })).rejects.toThrow(WafRuleFilesError);

    const hits = await searchWafRules('942100');
    expect(hits.map((hit) => `${hit.source}:${hit.name}:${hit.line}`)).toEqual([
      'managed:rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf:1',
      'crs-rules:REQUEST-942-APPLICATION-ATTACK-SQLI.conf:1',
    ]);
    expect(await searchWafRules('SELECT')).toHaveLength(1);
  });

  it('does nothing in embedded mode', async () => {
    vi.stubEnv('WAF_RULES_DIR', '');
    await prepareWafRuleFiles();
    expect(preparedWafRules()).toBeNull();
    expect(buildWafHandler(crsWaf).load_owasp_crs).toBe(true);
  });
});
