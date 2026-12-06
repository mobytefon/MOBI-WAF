/**
 * MOBI-WAF: OWASP CRS read from rule repositories mounted into the Caddy
 * container instead of the copy embedded in the Caddy binary.
 *
 * WAF_RULES_DIR (web container env) names the directory, inside the CADDY
 * container, that holds two git clones (docker-compose.yml mounts them):
 *
 *   <dir>/coraza-coreruleset   https://github.com/corazawaf/coraza-coreruleset
 *   <dir>/coreruleset          https://github.com/coreruleset/coreruleset
 *
 * Only @coraza.conf-recommended is read from coraza-coreruleset, at
 * coraza/v3/files/ (tags coraza/v3.x, one per Coraza release) or, in
 * checkouts of the legacy module frozen at v4.25.0, at rules/.
 *
 * Unset or empty keeps the upstream behaviour: `Include @…` paths served from
 * the embedded coraza-coreruleset filesystem (load_owasp_crs on the handler).
 *
 * In host mode the handler must NOT set load_owasp_crs: coraza-caddy then
 * reads files through coraza-coreruleset's wrapper, whose ReadFile cuts every
 * path at its first "@" — so `<dir>/coraza-coreruleset/rules/@coraza.conf-
 * recommended` would silently come from the embedded copy, not the host file.
 * Without it Coraza reads straight from the OS filesystem (absolute paths,
 * globs through filepath.Glob; a glob that matches nothing is only a warning).
 *
 * CRS plugins (https://coreruleset.org/docs/concepts/plugins/) are loaded from
 * <dir>/coreruleset/plugins in the CRS order: *-config.conf after the CRS
 * setup, *-before.conf just before the CRS rules, *-after.conf after them.
 *
 * Kept in its own file so syncing the upstream fork touches caddy-waf.ts only
 * at the include hook.
 */

/** Container path of the rule clones, as the web container's env gives it. */
export const WAF_RULES_DIR_ENV = "WAF_RULES_DIR";

// Interpolated into SecLang `Include` lines: only a plain absolute POSIX path,
// so a newline, quote or space can never smuggle in another directive.
const SAFE_DIR = /^\/[A-Za-z0-9._/-]*$/;

let warnedInvalid: string | null = null;

/**
 * The validated rules directory without a trailing slash, or null for the
 * embedded CRS (unset, empty, or not a plain absolute path).
 */
export function wafHostRulesDir(env: Readonly<Record<string, string | undefined>> = process.env): string | null {
  const raw = env[WAF_RULES_DIR_ENV]?.trim();
  if (!raw) return null;
  const dir = raw.replace(/\/+$/, "");
  if (!SAFE_DIR.test(raw) || dir === "" || dir.split("/").includes("..")) {
    if (warnedInvalid !== raw) {
      warnedInvalid = raw;
      console.warn(
        `[waf] ${WAF_RULES_DIR_ENV}=${JSON.stringify(raw)} is not a plain absolute path; using the OWASP CRS embedded in Caddy`
      );
    }
    return null;
  }
  return dir;
}

/**
 * Where coraza-coreruleset keeps @coraza.conf-recommended, relative to the
 * clone, in the order they are tried: the coraza/v3 module (tags coraza/v3.x)
 * first, then the legacy single module (tags up to v4.25.0).
 */
export const CORAZA_CONF_PATHS = ["coraza/v3/files/@coraza.conf-recommended", "rules/@coraza.conf-recommended"] as const;

/**
 * What the last Caddy build wrote for this node (src/lib/waf-rule-files.ts):
 * the rule files managed from the dashboard and how to include them. Null
 * before any build, in tests and in embedded mode: the plain globs then.
 */
export type PreparedWafRules = {
  /** Changes whenever a rule file Caddy reads changes; goes into a comment. */
  token: string;
  /** The @coraza.conf-recommended found in the clone; null: the coraza/v3 path. */
  corazaConf: string | null;
  /** The dashboard's copy of crs-setup.conf, replacing crs-setup.conf.example. */
  crsSetup: string | null;
  /** Every CRS rule file, one Include each; null: the rules/*.conf glob. */
  rules: string[] | null;
  /** Dashboard plugin files, after the host's plugins of the same kind. */
  pluginsConfig: string[];
  pluginsBefore: string[];
  pluginsAfter: string[];
};

// On globalThis: Next.js may load this module in more than one bundle.
const PREPARED = Symbol.for("mobiwaf.preparedWafRules");
type PreparedHolder = { [PREPARED]?: PreparedWafRules | null };

export function setPreparedWafRules(prepared: PreparedWafRules | null): void {
  (globalThis as PreparedHolder)[PREPARED] = prepared;
}

export function preparedWafRules(): PreparedWafRules | null {
  return (globalThis as PreparedHolder)[PREPARED] ?? null;
}

/** Where the CRS directives go around the tuning/exclusion lines in buildWafHandler. */
export type CrsIncludeDirectives = {
  /** coraza.conf-recommended and the CRS setup (+ plugin config in host mode). */
  setup: string[];
  /** Right before the CRS rules (plugin *-before.conf). */
  beforeRules: string[];
  /** The CRS rules themselves. */
  rules: string[];
  /** After the CRS rules and the tuning updates (plugin *-after.conf). */
  afterRules: string[];
  /** True when the handler must set load_owasp_crs (embedded CRS filesystem). */
  embedded: boolean;
  /** Rewrites `@owasp_crs/<name>.data` operator arguments for host mode. */
  rewrite: (directives: string) => string;
};

// The data-file operators caddy-waf.ts lets through with an `@owasp_crs/`
// argument (exact Coraza spelling; Coraza trims U+0085 as a space too).
const CRS_DATA_FILE_ARG = /(@(?:pmFromFile|pmf|ipMatchFromFile|ipMatchF)[\s\u0085]+)@owasp_crs\//g;

const include = (path: string) => `Include ${path}`;

export function crsIncludeDirectives(
  dir: string | null = wafHostRulesDir(),
  prepared: PreparedWafRules | null = preparedWafRules()
): CrsIncludeDirectives {
  if (!dir) {
    return {
      setup: ["Include @coraza.conf-recommended", "Include @crs-setup.conf.example"],
      beforeRules: [],
      rules: ["Include @owasp_crs/*.conf"],
      afterRules: [],
      embedded: true,
      rewrite: (directives) => directives,
    };
  }
  const crs = `${dir}/coreruleset`;
  return {
    setup: [
      // coraza-caddy reuses a built WAF while its directives stay the same, so
      // the token makes Caddy read the files again once one of them changed.
      ...(prepared ? [`# MOBI-WAF rule files ${prepared.token}`] : []),
      include(prepared?.corazaConf ?? `${dir}/coraza-coreruleset/${CORAZA_CONF_PATHS[0]}`),
      include(prepared?.crsSetup ?? `${crs}/crs-setup.conf.example`),
      include(`${crs}/plugins/*-config.conf`),
      ...(prepared?.pluginsConfig ?? []).map(include),
    ],
    beforeRules: [include(`${crs}/plugins/*-before.conf`), ...(prepared?.pluginsBefore ?? []).map(include)],
    // One Include per file when known: a missing file then fails the config,
    // where a glob that matches nothing only logs a warning.
    rules: prepared?.rules ? prepared.rules.map(include) : [include(`${crs}/rules/*.conf`)],
    afterRules: [include(`${crs}/plugins/*-after.conf`), ...(prepared?.pluginsAfter ?? []).map(include)],
    embedded: false,
    // Custom rules may read a CRS data file as `@owasp_crs/<name>.data`, which
    // only the embedded filesystem serves; point them at the host rules dir.
    rewrite: (directives) => directives.replace(CRS_DATA_FILE_ARG, `$1${crs}/rules/`),
  };
}
