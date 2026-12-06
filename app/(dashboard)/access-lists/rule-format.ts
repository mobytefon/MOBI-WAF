/** What the access list pages show for a rule's kind, and the dates of rules and users. */
import { CONTINENTS, type AccessListRuleKind } from "@/src/lib/access-list-rules";
import { DISPLAY_TIME_ZONE_LABEL, formatVn, isoToZonedInput, zonedInputToIso } from "@/src/lib/display-time";

export const KIND_OPTIONS: Record<AccessListRuleKind, { label: string; placeholder: string; hint: string }> = {
  ip: {
    label: "Address or network",
    placeholder: "203.0.113.0/24, 2001:db8::/48",
    hint: "IPv4 or IPv6 addresses and CIDR ranges, separated by commas. private_ranges covers the private networks.",
  },
  country: { label: "Country", placeholder: "IT, FR, DE", hint: "Two-letter country codes, separated by commas." },
  continent: {
    label: "Continent",
    placeholder: "EU",
    hint: `Continent codes: ${CONTINENTS.map((continent) => `${continent.code} ${continent.name}`).join(", ")}.`,
  },
  asn: { label: "AS number", placeholder: "AS64500", hint: "AS numbers, with or without the AS prefix." },
};

export function fmtDay(iso: string | null): string {
  if (!iso) return "";
  return formatVn(iso, { day: "numeric", month: "short", year: "numeric" });
}

/** "6 Dec, 22:41 UTC+7". */
export function fmtDateTime(iso: string): string {
  return `${formatVn(iso, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" })} ${DISPLAY_TIME_ZONE_LABEL}`;
}

/** MOBI-WAF: ISO 8601 to the value of a datetime-local input, in Vietnam time (UTC+7). */
export function toLocalInput(iso: string): string {
  return isoToZonedInput(iso);
}

/** MOBI-WAF: a datetime-local value, read as Vietnam time (UTC+7), to ISO 8601 ("" when empty or invalid). */
export function fromLocalInput(value: string): string {
  return zonedInputToIso(value) ?? "";
}
