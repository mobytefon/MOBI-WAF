/**
 * How long a manual ban lasts. People enter any length (30m, 4h, 7d, 2w,
 * 1d12h, or a number and a unit in the ban dialog); the local API takes Go
 * durations only (hours and minutes), so lengths are carried as minutes and
 * sent as "<h>h<m>m". Safe to import in client components.
 */

export const BAN_MINUTES_MIN = 1;
/** Ten years. */
export const BAN_MINUTES_MAX = 10 * 365 * 24 * 60;

const UNIT_MINUTES: Record<string, number> = { s: 1 / 60, m: 1, h: 60, d: 24 * 60, w: 7 * 24 * 60 };
const PART = /(\d+(?:\.\d+)?)\s*(s|m|h|d|w)/g;
const WHOLE = /^(?:\s*\d+(?:\.\d+)?\s*(?:s|m|h|d|w)\s*)+$/;

/** A length such as "30m", "4h", "7d", "2w" or "1d12h" in whole minutes, or null when it is not one or out of range. */
export function parseBanDuration(value: string): number | null {
  const text = value.trim().toLowerCase();
  if (!text || !WHOLE.test(text)) return null;
  let minutes = 0;
  for (const [, amount, unit] of text.matchAll(PART)) minutes += Number(amount) * UNIT_MINUTES[unit];
  if (minutes < BAN_MINUTES_MIN) return null;
  const rounded = Math.round(minutes);
  return rounded >= BAN_MINUTES_MIN && rounded <= BAN_MINUTES_MAX ? rounded : null;
}

/** Minutes as the Go duration the local API takes: "168h", "1h30m", "45m". */
export function banMinutesToGoDuration(minutes: number): string {
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (hours === 0) return `${rest}m`;
  return rest === 0 ? `${hours}h` : `${hours}h${rest}m`;
}

/** A length people read: "45 minutes", "4 hours", "7 days", "1 day 12 hours". */
export function describeBanMinutes(minutes: number): string {
  const parts: string[] = [];
  const add = (value: number, unit: string) => {
    if (value > 0) parts.push(`${value} ${unit}${value === 1 ? "" : "s"}`);
  };
  const days = Math.floor(minutes / 1440);
  add(days, "day");
  add(Math.floor((minutes % 1440) / 60), "hour");
  add(minutes % 60, "minute");
  return parts.slice(0, 2).join(" ") || "0 minutes";
}

/** The units the ban dialog offers, in minutes; a month is 30 days and a year 365. */
export const BAN_DURATION_UNITS = [
  { value: "m", label: "minutes", minutes: 1 },
  { value: "h", label: "hours", minutes: 60 },
  { value: "d", label: "days", minutes: 1440 },
  { value: "w", label: "weeks", minutes: 7 * 1440 },
  { value: "mo", label: "months", minutes: 30 * 1440 },
  { value: "y", label: "years", minutes: 365 * 1440 },
] as const;
export type BanDurationUnit = (typeof BAN_DURATION_UNITS)[number]["value"];

/** A number and a dialog unit as a length the server takes ("90d" for 3 months). */
export function banAmountToDuration(amount: number, unit: BanDurationUnit): string | null {
  const entry = BAN_DURATION_UNITS.find((item) => item.value === unit);
  if (!entry || !Number.isFinite(amount) || amount <= 0) return null;
  const minutes = Math.round(amount * entry.minutes);
  if (minutes < BAN_MINUTES_MIN || minutes > BAN_MINUTES_MAX) return null;
  return `${minutes}m`;
}
