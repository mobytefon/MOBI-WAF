/**
 * MOBI-WAF: times shown in Vietnam time (UTC+7), analytics buckets aligned
 * to it, and the Botnet subpages kept out of the sidebar.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { formatVn, fromZonedInputValue, isoToZonedInput, toZonedInputValue, vnDay, vnStamp, zoned, zonedInputToIso } from '@/src/lib/display-time';
import { fmtDateTime, fmtDay, fromLocalInput, toLocalInput } from '@/app/(dashboard)/access-lists/rule-format';
import { formatClock, formatWhen as fleetWhen } from '@/ee/fleet/ui/fleet-view';
import { shortTime } from '@/ee/monetization/ui/shared';
import { resolveRange } from '@/src/lib/analytics/range';
import { formatWhen } from '@/app/(dashboard)/botnet/format';
import { NAV_GROUPS, NAV_PAGES } from '@/src/lib/navigation';

const AT = Date.UTC(2026, 9, 3, 18, 30, 5); // 3 Oct 2026 18:30:05 UTC = 4 Oct 01:30:05 UTC+7

describe('display time (UTC+7)', () => {
  it('reads Vietnam wall-clock time through getUTC*', () => {
    const d = zoned(AT);
    expect([d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes()]).toEqual([4, 1, 30]);
    expect(Number.isNaN(zoned('not a date').getTime())).toBe(true);
  });

  it('round-trips datetime-local values as Vietnam time', () => {
    expect(toZonedInputValue(AT / 1000)).toBe('2026-10-04T01:30');
    expect(fromZonedInputValue('2026-10-04T01:30')).toBe(Math.floor(AT / 1000) - 5);
    expect(fromZonedInputValue('2026-10-04')).toBeNull();
  });

  it('labels Botnet times UTC+7', () => {
    expect(formatWhen('2026-10-03T18:30:05Z')).toBe('4 Oct 2026, 01:30:05 UTC+7');
  });

  it('starts day buckets at midnight in Vietnam', () => {
    const r = resolveRange({ range: '30d' }, Math.floor(AT / 1000));
    expect((r.start + 7 * 3600) % 86_400).toBe(0);
    expect(r.end - 86_400).toBeLessThanOrEqual(Math.floor(AT / 1000));
    expect(r.end).toBeGreaterThan(Math.floor(AT / 1000));
  });
});

describe('every page in Vietnam time, whatever the browser or server zone', () => {
  const ISO = '2026-10-03T18:30:05.000Z'; // 4 Oct 01:30:05 UTC+7

  it('formats, days and stamps in UTC+7', () => {
    expect(formatVn(ISO, { day: 'numeric', month: 'short', year: 'numeric' })).toBe('4 Oct 2026');
    expect(formatVn('nonsense', { day: 'numeric' })).toBe('');
    expect(vnDay(ISO)).toBe('2026-10-04');
    expect(vnStamp(ISO)).toBe('2026-10-04 01:30 UTC+7');
    expect(vnStamp(ISO, true)).toBe('2026-10-04 01:30:05 UTC+7');
    expect(vnStamp('nonsense')).toBe('');
  });

  it('reads and writes datetime-local inputs as UTC+7', () => {
    expect(isoToZonedInput(ISO)).toBe('2026-10-04T01:30');
    expect(isoToZonedInput(null)).toBe('');
    expect(zonedInputToIso('2026-10-04T01:30')).toBe('2026-10-03T18:30:00.000Z');
    expect(zonedInputToIso('')).toBeNull();
    expect(toLocalInput(ISO)).toBe('2026-10-04T01:30');
    expect(fromLocalInput('2026-10-04T01:30')).toBe('2026-10-03T18:30:00.000Z');
    expect(fromLocalInput('')).toBe('');
  });

  it('shows access list dates in UTC+7', () => {
    expect(fmtDay(ISO)).toBe('4 Oct 2026');
    expect(fmtDateTime(ISO)).toBe('4 Oct, 01:30 UTC+7');
  });

  it('shows Fleet and API monetization times in UTC+7', () => {
    const now = Date.parse('2026-10-04T03:00:00Z'); // 10:00 UTC+7 on 4 Oct
    expect(formatClock(ISO)).toBe('01:30');
    expect(fleetWhen(ISO, now)).toBe('01:30:05');
    expect(fleetWhen('2026-10-02T12:00:00Z', now)).toBe('2 Oct 19:00');
    expect(shortTime(ISO, '2026-10-04T03:00:00.000Z')).toBe('01:30');
    expect(shortTime('2026-10-02T12:00:00.000Z', '2026-10-04T03:00:00.000Z')).toBe('2 Oct 19:00');
  });
});

describe('Botnet in the sidebar', () => {
  it('lists only the Botnet dashboard; its subpages stay in the command palette', () => {
    const security = NAV_GROUPS.flatMap((g) => g.entries).find((e) => e.key === 'security')!;
    const shown = security.pages.filter((p) => !p.hideInSidebar).map((p) => p.href);
    expect(shown.filter((href) => href.startsWith('/botnet'))).toEqual(['/botnet']);
    expect(NAV_PAGES.map((p) => p.href)).toEqual(expect.arrayContaining(['/botnet/alerts', '/botnet/decisions', '/botnet/whitelists', '/botnet/settings']));
  });
});

/** Source files of the dashboard, the API and ee/, without tests. */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sourceFiles(path);
    return /\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name) ? [path] : [];
  });
}

describe('display time conventions (src/lib/display-time.ts)', () => {
  const ROOT = join(__dirname, '../..');
  const HELPER = join(ROOT, 'src/lib/display-time.ts');
  const COMMENT = /^\s*(\*|\/\*|\/\/)/;

  it('names and labels the zone only through DISPLAY_TIME_ZONE and DISPLAY_TIME_ZONE_LABEL', () => {
    const literals: string[] = [];
    for (const file of ['app', 'ee', 'src'].flatMap((dir) => sourceFiles(join(ROOT, dir)))) {
      if (file === HELPER) continue;
      readFileSync(file, 'utf8').split(/\r?\n/).forEach((line, i) => {
        if (!COMMENT.test(line) && /UTC\+7|Asia\/Ho_Chi_Minh/.test(line)) literals.push(`${file.slice(ROOT.length + 1)}:${i + 1}`);
      });
    }
    expect(literals).toEqual([]);
  });
});
