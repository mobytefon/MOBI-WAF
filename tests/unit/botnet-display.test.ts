/**
 * MOBI-WAF: the CrowdSec integration is shown as "Botnet". Bans last any
 * length; the pages show scenarios and origins without the engine's names,
 * filters given that way reach the engine with its own names, and the old
 * /crowdsec pages redirect to /botnet.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  banAmountToDuration,
  banMinutesToGoDuration,
  describeBanMinutes,
  parseBanDuration,
} from '@/src/lib/crowdsec/ban-duration';
import { engineMessage, hideEngineNames, originLabel, scenarioLabel } from '@/app/(dashboard)/botnet/format';
import { engineOrigin, engineScenario, parseAlertQuery } from '@/src/lib/crowdsec/query';
import { NAV_PAGES } from '@/src/lib/navigation';
import { PERMISSION_AREAS } from '@/src/lib/permissions';

describe('ban durations', () => {
  it('reads any length in minutes, hours, days and weeks, alone or combined', () => {
    expect(parseBanDuration('30m')).toBe(30);
    expect(parseBanDuration('4h')).toBe(240);
    expect(parseBanDuration('7d')).toBe(7 * 1440);
    expect(parseBanDuration('2w')).toBe(14 * 1440);
    expect(parseBanDuration('1d12h')).toBe(36 * 60);
    expect(parseBanDuration(' 90 M ')).toBe(90);
    expect(parseBanDuration('1.5h')).toBe(90);
  });

  it('refuses text that is not a length, and lengths under a minute or over ten years', () => {
    for (const value of ['', '4 hours', 'forever', '10', '-5m', '30s', '3651d']) expect(parseBanDuration(value), value).toBeNull();
    expect(parseBanDuration('3650d')).toBe(3650 * 1440);
  });

  it('sends the engine Go durations, in hours and minutes', () => {
    expect(banMinutesToGoDuration(45)).toBe('45m');
    expect(banMinutesToGoDuration(240)).toBe('4h');
    expect(banMinutesToGoDuration(90)).toBe('1h30m');
    expect(banMinutesToGoDuration(30 * 1440)).toBe('720h');
  });

  it('turns the dialog number and unit into a length, months as 30 days and years as 365', () => {
    expect(banAmountToDuration(3, 'mo')).toBe(`${3 * 30 * 1440}m`);
    expect(parseBanDuration(banAmountToDuration(1, 'y')!)).toBe(365 * 1440);
    expect(parseBanDuration(banAmountToDuration(2.5, 'h')!)).toBe(150);
    expect(banAmountToDuration(0, 'h')).toBeNull();
    expect(banAmountToDuration(11, 'y')).toBeNull();
    expect(banAmountToDuration(Number.NaN, 'd')).toBeNull();
  });

  it('describes lengths in words', () => {
    expect(describeBanMinutes(45)).toBe('45 minutes');
    expect(describeBanMinutes(60)).toBe('1 hour');
    expect(describeBanMinutes(36 * 60)).toBe('1 day 12 hours');
    expect(describeBanMinutes(7 * 1440)).toBe('7 days');
  });
});

describe('what the Botnet pages show', () => {
  it('drops the engine author from scenarios and names origins in words', () => {
    expect(scenarioLabel('crowdsecurity/http-probing')).toBe('http-probing');
    expect(scenarioLabel('ltsich/http-w00tw00t')).toBe('ltsich/http-w00tw00t');
    expect(scenarioLabel('manual/ingressi')).toBe('manual ban');
    expect(originLabel('crowdsec')).toBe('detected');
    expect(originLabel('cscli')).toBe('manual');
    expect(originLabel('CAPI')).toBe('community blocklist');
    expect(originLabel('lists:firehol')).toBe('list firehol');
  });

  it('keeps engine names and paths out of messages', () => {
    expect(hideEngineNames("Ip 1.2.3.4 performed 'crowdsecurity/http-probing'")).toBe("Ip 1.2.3.4 performed 'http-probing'");
    const message = engineMessage('level=fatal msg="crowdsec init: failed to load /etc/crowdsec/parsers/s02-enrich/zz-ingressi-2.yaml"');
    expect(message).not.toMatch(/crowdsec/i);
    expect(message).toContain('engine init');
  });

  it('turns filters given the pages’ way back into the engine’s names', () => {
    expect(engineScenario('http-probing')).toBe('crowdsecurity/http-probing');
    expect(engineScenario('ltsich/http-w00tw00t')).toBe('ltsich/http-w00tw00t');
    expect(engineScenario('manual ban')).toBe('manual/ingressi');
    expect(engineOrigin('detected')).toBe('crowdsec');
    expect(engineOrigin('Community blocklist')).toBe('CAPI');
    expect(engineOrigin('list firehol')).toBe('lists:firehol');
    expect(engineOrigin('cscli')).toBe('cscli');
    expect(parseAlertQuery(new URLSearchParams('scenario=http-probing&origin=manual'))).toEqual({ scenario: 'crowdsecurity/http-probing', origin: 'cscli' });
  });

  it('lives under /botnet, and the old /crowdsec pages redirect there', () => {
    expect(NAV_PAGES.filter((page) => page.permission === 'crowdsec:read').map((page) => page.href)).toEqual([
      '/botnet',
      '/botnet/alerts',
      '/botnet/decisions',
      '/botnet/whitelists',
      '/botnet/settings',
    ]);
    expect(NAV_PAGES.every((page) => !/crowdsec/i.test(page.href) && !/crowdsec/i.test(page.label))).toBe(true);
    expect(PERMISSION_AREAS.crowdsec.label).toBe('Botnet');
    const nextConfig = readFileSync('next.config.mjs', 'utf8');
    expect(nextConfig).toContain("{ source: '/crowdsec', destination: '/botnet', permanent: true }");
    expect(nextConfig).toContain("{ source: '/crowdsec/:path*', destination: '/botnet/:path*', permanent: true }");
  });
});
