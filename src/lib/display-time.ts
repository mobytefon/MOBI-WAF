/**
 * MOBI-WAF shows times in Vietnam time (Asia/Ho_Chi_Minh, UTC+7, no daylight
 * saving), not UTC. Pages that format with getUTC*() call `zoned()` first:
 * the returned Date's UTC fields read Vietnam wall-clock time. Pure; safe on
 * the server and the client, so server and browser render the same text.
 */

export const DISPLAY_TIME_ZONE = "Asia/Ho_Chi_Minh";
/** The label shown next to times, e.g. "14:05 UTC+7". */
export const DISPLAY_TIME_ZONE_LABEL = "UTC+7";
export const DISPLAY_OFFSET_SECONDS = 7 * 3600;
export const DISPLAY_OFFSET_MS = DISPLAY_OFFSET_SECONDS * 1000;

type DateInput = Date | number | string;

/** A Date shifted by +7 h: read it with getUTC*() to get Vietnam time. Never send it anywhere. */
export function zoned(value: DateInput): Date {
  const ms = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  return new Date(ms + DISPLAY_OFFSET_MS);
}

/** "YYYY-MM-DDTHH:mm" of a Unix time in Vietnam time (an <input type="datetime-local"> value). */
export function toZonedInputValue(seconds: number): string {
  return zoned(seconds * 1000).toISOString().slice(0, 16);
}

/** The Unix time of a datetime-local value read as Vietnam time, or null. */
export function fromZonedInputValue(value: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(value)) return null;
  const ms = Date.parse(`${value.length === 16 ? `${value}:00` : value}Z`);
  return Number.isNaN(ms) ? null : Math.floor((ms - DISPLAY_OFFSET_MS) / 1000);
}

/** An ISO 8601 time as a datetime-local value in Vietnam time; "" when empty or invalid. */
export function isoToZonedInput(iso: string | null | undefined): string {
  const ms = iso ? Date.parse(iso) : NaN;
  return Number.isNaN(ms) ? "" : toZonedInputValue(ms / 1000);
}

/** A datetime-local value read as Vietnam time, as ISO 8601 UTC; null when empty or invalid. */
export function zonedInputToIso(value: string): string | null {
  const seconds = fromZonedInputValue(value);
  return seconds === null ? null : new Date(seconds * 1000).toISOString();
}

function msOf(value: DateInput): number {
  return value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
}

const formatters = new Map<string, Intl.DateTimeFormat>();

/**
 * Intl formatting pinned to Vietnam time and en-GB, whatever the browser or
 * server says: formatVn(iso, { day: "numeric", month: "short", year: "numeric" })
 * is "6 Dec 2026". "" for an invalid time.
 */
export function formatVn(value: DateInput, options: Intl.DateTimeFormatOptions): string {
  const ms = msOf(value);
  if (Number.isNaN(ms)) return "";
  const key = JSON.stringify(options);
  let formatter = formatters.get(key);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-GB", { ...options, timeZone: DISPLAY_TIME_ZONE });
    formatters.set(key, formatter);
  }
  return formatter.format(new Date(ms));
}

/** "YYYY-MM-DD" of the Vietnam day; "" for an invalid time. */
export function vnDay(value: DateInput): string {
  const ms = msOf(value);
  return Number.isNaN(ms) ? "" : zoned(ms).toISOString().slice(0, 10);
}

/** "2026-12-06 22:41 UTC+7" (with seconds: "22:41:07"); "" for an invalid time. */
export function vnStamp(value: DateInput, withSeconds = false): string {
  const ms = msOf(value);
  if (Number.isNaN(ms)) return "";
  const iso = zoned(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, withSeconds ? 19 : 16)} ${DISPLAY_TIME_ZONE_LABEL}`;
}
