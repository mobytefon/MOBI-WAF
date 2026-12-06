/** Formatting shared by the botnet protection pages (client-safe). */
import type { CrowdSecAlert } from "@/src/lib/crowdsec/lapi-client";
import { DISPLAY_TIME_ZONE_LABEL, formatVn } from "@/src/lib/display-time";

/** A LAPI time as "16 Nov 2026, 14:03:12 UTC+7", or "—". */
export function formatWhen(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime()) || date.getUTCFullYear() < 2000) return "—";
  return `${formatVn(date, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" })} ${DISPLAY_TIME_ZONE_LABEL}`;
}

/** An alert's source address and where it is (country · AS). */
export function sourceOf(alert: CrowdSecAlert): { address: string; where: string } {
  const source = alert.source ?? {};
  const address = source.ip || source.range || source.value || "unknown";
  const where = [source.cn, source.as_number ? `AS${source.as_number}${source.as_name ? ` ${source.as_name}` : ""}` : null].filter(Boolean).join(" · ");
  return { address, where };
}

/** Scenario authors whose name is left out of what the pages show (the engine's own). */
const HIDDEN_SCENARIO_AUTHOR = "crowdsecurity/";
const MANUAL_SCENARIO = "manual/ingressi";

/** A scenario as the pages show it: "http-probing", not the engine's "crowdsecurity/http-probing". */
export function scenarioLabel(scenario: string | null | undefined): string {
  if (!scenario) return "unknown";
  if (scenario === MANUAL_SCENARIO) return "manual ban";
  return scenario.startsWith(HIDDEN_SCENARIO_AUTHOR) ? scenario.slice(HIDDEN_SCENARIO_AUTHOR.length) : scenario;
}

/** Where a decision comes from, in words: detected here, manual, the community blocklist or a list. */
export function originLabel(origin: string | null | undefined): string {
  if (!origin) return "unknown";
  if (origin === "crowdsec") return "detected";
  if (origin === "cscli" || origin === "console") return "manual";
  if (origin === "CAPI") return "community blocklist";
  if (origin.startsWith("lists:")) return `list ${origin.slice("lists:".length)}`;
  if (origin === "lists") return "lists";
  return origin;
}

/** Free text from the engine (alert messages, event fields) without its own scenario author. */
export function hideEngineNames(text: string | null | undefined): string {
  return (text ?? "").replaceAll(HIDDEN_SCENARIO_AUTHOR, "");
}

/** An engine message (a refused configuration test) without its paths and name. */
export function engineMessage(text: string | null | undefined): string {
  return hideEngineNames(text)
    .replace(/\/etc\/crowdsec\/\S*/gi, "(rules)")
    .replace(/crowdsec/gi, "engine");
}
