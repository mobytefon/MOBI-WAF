/**
 * MOBI-WAF: WAF rule files edited from the dashboard, and the files Caddy
 * reads from the host rule clones (src/lib/waf-host-rules.ts).
 *
 * The edited files live in the `waf_rules` setting, not on disk: settings
 * reach instance-sync slaves and pull replicas (src/lib/instance-sync.ts),
 * files do not. Every node writes them, on each Caddy build, to
 * <WAF_RULES_DIR>/managed/active — the waf-managed volume, writable by web and
 * read-only in caddy — and buildWafHandler includes them from there:
 *
 *   plugins/<name>-config.conf | -before.conf | -after.conf | <name>.data
 *       CRS plugins of your own, after the host's plugins of the same kind
 *   rules/<name>.conf | <name>.data
 *       a customized copy of a CRS rule or data file (or a new one). With any
 *       of these, active/rules mirrors the CRS rules directory through
 *       symlinks, so relative data files still resolve next to the rules.
 *   crs-setup.conf
 *       replaces coreruleset/crs-setup.conf.example
 *
 * coraza-caddy reuses a built WAF while its directives text stays the same,
 * so the directives carry a token of everything Caddy reads (these files,
 * the clones' sizes and modification times, a reload revision): a change
 * then makes Caddy read the files again, without a restart.
 */
import { createHash, randomBytes } from "node:crypto";
import { mkdir, readdir, readFile, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import { getEffectiveSetting, getSetting } from "./settings";
import { CORAZA_CONF_PATHS, setPreparedWafRules, wafHostRulesDir, type PreparedWafRules } from "./waf-host-rules";

/** Synced to slaves (instance-sync.ts LIVE_SYNC_SETTINGS). */
export const WAF_RULES_SETTING_KEY = "waf_rules";
/** Per node, never synced: "Reload WAF rules" on a slave. */
export const WAF_RULES_LOCAL_RELOAD_KEY = "waf_rules_local_reload";

export const MAX_WAF_RULE_FILE_BYTES = 1024 * 1024;
// The whole setting rides in every sync payload (10 MB by default, and JSON
// escaping of the many backslashes in SecLang regexes inflates it).
export const MAX_WAF_RULE_FILES_BYTES = 3 * 1024 * 1024;
export const MAX_WAF_RULE_FILES = 200;
const MAX_READ_BYTES = 4 * 1024 * 1024;

export type ManagedWafRuleFile = { path: string; content: string; updatedAt: string };
export type WafRulesSetting = { revision: number; files: ManagedWafRuleFile[] };

export type ManagedWafRuleKind =
  | "crs-setup"
  | "rule"
  | "rule-data"
  | "plugin-config"
  | "plugin-before"
  | "plugin-after"
  | "plugin-data";

/** An error worth showing as it is (no paths beyond the rules directory, no secrets). */
export class WafRuleFilesError extends Error {
  override name = "WafRuleFilesError";
}

// A plain file name: written to disk under a fixed folder and interpolated
// into an Include line, so no separators, spaces, quotes or leading dot.
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const PLUGIN_CONF = /-(config|before|after)\.conf$/;

/** What a managed path is, or null when it is not one the dashboard may write. */
export function managedWafRuleKind(path: string): ManagedWafRuleKind | null {
  if (path === "crs-setup.conf") return "crs-setup";
  const slash = path.indexOf("/");
  if (slash < 0) return null;
  const folder = path.slice(0, slash);
  const name = path.slice(slash + 1);
  if (!FILE_NAME.test(name) || name.includes("..")) return null;
  if (folder === "rules") {
    if (name.endsWith(".conf")) return "rule";
    if (name.endsWith(".data")) return "rule-data";
    return null;
  }
  if (folder === "plugins") {
    const plugin = PLUGIN_CONF.exec(name);
    if (plugin) return `plugin-${plugin[1] as "config" | "before" | "after"}`;
    if (name.endsWith(".data")) return "plugin-data";
  }
  return null;
}

/** Why `path`/`content` cannot be stored, or null. */
export function wafRuleFileError(path: string, content: string): string | null {
  if (!managedWafRuleKind(path)) {
    return `${path || "The file name"} is not allowed: use plugins/<name>-before.conf, -after.conf, -config.conf or <name>.data, rules/<name>.conf or .data, or crs-setup.conf (letters, digits, ".", "_" and "-")`;
  }
  if (content.includes("\0")) return `${path} contains a NUL character`;
  if (Buffer.byteLength(content, "utf8") > MAX_WAF_RULE_FILE_BYTES) {
    return `${path} is larger than ${MAX_WAF_RULE_FILE_BYTES / 1024} KiB`;
  }
  return null;
}

/**
 * The stored setting, checked again: it may come from a master's sync
 * payload or an older release, and every entry is written to disk.
 */
export function parseWafRulesSetting(value: unknown): WafRulesSetting {
  const record = value && typeof value === "object" ? (value as Record<string, unknown>) : {};
  const revision =
    typeof record.revision === "number" && Number.isSafeInteger(record.revision) && record.revision >= 0 ? record.revision : 0;
  const files: ManagedWafRuleFile[] = [];
  const seen = new Set<string>();
  let total = 0;
  let skipped = 0;
  for (const entry of Array.isArray(record.files) ? record.files : []) {
    const file = entry && typeof entry === "object" ? (entry as Record<string, unknown>) : {};
    const path = typeof file.path === "string" ? file.path : "";
    const content = typeof file.content === "string" ? file.content : null;
    const bytes = content === null ? 0 : Buffer.byteLength(content, "utf8");
    if (
      content === null ||
      seen.has(path) ||
      wafRuleFileError(path, content) !== null ||
      files.length >= MAX_WAF_RULE_FILES ||
      total + bytes > MAX_WAF_RULE_FILES_BYTES
    ) {
      skipped++;
      continue;
    }
    seen.add(path);
    total += bytes;
    files.push({ path, content, updatedAt: typeof file.updatedAt === "string" ? file.updatedAt : "" });
  }
  if (skipped > 0) console.warn(`[waf] ${skipped} stored WAF rule file(s) are invalid or over the limits and left out`);
  files.sort((a, b) => compareNames(a.path, b.path));
  return { revision, files };
}

/** This node's view: a slave reads the master's synced copy. */
export async function readWafRulesSetting(): Promise<WafRulesSetting> {
  return parseWafRulesSetting(await getEffectiveSetting<unknown>(WAF_RULES_SETTING_KEY));
}

/** Byte order, as Go's filepath.Glob sorts (and as Coraza includes a glob). */
function compareNames(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The setting with `path` stored as `content`; throws WafRuleFilesError. */
export function withManagedWafRuleFile(
  setting: WafRulesSetting,
  path: string,
  content: string,
  now: string
): WafRulesSetting {
  const error = wafRuleFileError(path, content);
  if (error) throw new WafRuleFilesError(error);
  const files = setting.files.filter((file) => file.path !== path);
  files.push({ path, content, updatedAt: now });
  if (files.length > MAX_WAF_RULE_FILES) {
    throw new WafRuleFilesError(`At most ${MAX_WAF_RULE_FILES} rule files can be managed from the dashboard`);
  }
  const total = files.reduce((sum, file) => sum + Buffer.byteLength(file.content, "utf8"), 0);
  if (total > MAX_WAF_RULE_FILES_BYTES) {
    throw new WafRuleFilesError(`All managed rule files together may hold at most ${MAX_WAF_RULE_FILES_BYTES / 1024 / 1024} MiB`);
  }
  files.sort((a, b) => compareNames(a.path, b.path));
  return { revision: setting.revision, files };
}

/** The setting without `path`; throws WafRuleFilesError when it is not stored. */
export function withoutManagedWafRuleFile(setting: WafRulesSetting, path: string): WafRulesSetting {
  if (!setting.files.some((file) => file.path === path)) throw new WafRuleFilesError(`${path} is not a managed rule file`);
  return { revision: setting.revision, files: setting.files.filter((file) => file.path !== path) };
}

// ---------------------------------------------------------------------------
// The host clones as this container sees them (docker-compose.yml mounts
// them into web read-only, at the same path as in caddy)
// ---------------------------------------------------------------------------

type DiskFile = { name: string; size: number; mtimeMs: number };

/** Regular files (symlinks followed) directly in `dir`, sorted; null when unreadable. */
async function listFiles(dir: string, accept: (name: string) => boolean = (name) => FILE_NAME.test(name)): Promise<DiskFile[] | null> {
  let names: string[];
  try {
    names = await readdir(dir);
  } catch {
    return null;
  }
  const files: DiskFile[] = [];
  for (const name of names.filter(accept).sort(compareNames)) {
    try {
      const info = await stat(`${dir}/${name}`);
      if (info.isFile()) files.push({ name, size: info.size, mtimeMs: info.mtimeMs });
    } catch {
      // vanished or a dangling link
    }
  }
  return files;
}

const isRuleOrData = (name: string) => FILE_NAME.test(name) && /\.(conf|data)$/.test(name);

function paths(dir: string) {
  const crs = `${dir}/coreruleset`;
  return {
    crs,
    crsRules: `${crs}/rules`,
    crsPlugins: `${crs}/plugins`,
    crsSetup: `${crs}/crs-setup.conf.example`,
    corazaClone: `${dir}/coraza-coreruleset`,
    managedRoot: `${dir}/managed`,
    active: `${dir}/managed/active`,
  };
}

async function fileStamp(path: string): Promise<string> {
  try {
    const info = await stat(path);
    return `${info.size}:${info.mtimeMs}`;
  } catch {
    return "missing";
  }
}

/** The clone's @coraza.conf-recommended (CORAZA_CONF_PATHS order), or null. */
async function findCorazaConf(where: ReturnType<typeof paths>): Promise<string | null> {
  for (const relative of CORAZA_CONF_PATHS) {
    const path = `${where.corazaClone}/${relative}`;
    try {
      if ((await stat(path)).isFile()) return path;
    } catch {
      // try the next layout
    }
  }
  return null;
}

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/**
 * Writes the managed files for this node and records how buildWafHandler
 * includes them. Called at the start of every Caddy build
 * (buildCaddyDocumentFromDatabase). Throws WafRuleFilesError when the files
 * Caddy would need cannot be written, so the apply fails instead of loading a
 * WAF without them.
 */
export async function prepareWafRuleFiles(): Promise<void> {
  const dir = wafHostRulesDir();
  if (!dir) {
    setPreparedWafRules(null);
    return;
  }
  const where = paths(dir);
  const setting = await readWafRulesSetting();
  const localReload = Number(await getSetting<number>(WAF_RULES_LOCAL_RELOAD_KEY)) || 0;
  const crsRules = await listFiles(where.crsRules, isRuleOrData);
  const overrides = setting.files.filter((file) => file.path.startsWith("rules/"));

  if (crsRules && !crsRules.some((file) => file.name.endsWith(".conf"))) {
    throw new WafRuleFilesError(`${where.crsRules} holds no CRS rule files: check the coreruleset clone (WAF_RULES_HOST_DIR)`);
  }
  if (overrides.length > 0 && !crsRules) {
    throw new WafRuleFilesError(
      `The web container cannot read ${where.crsRules}, which customized CRS rule files need: mount the coreruleset clone into web as docker-compose.yml does`
    );
  }

  if (setting.files.length > 0) {
    await writeActive(where, setting.files, overrides.length > 0 ? crsRules : null);
  } else {
    await rm(where.active, { recursive: true, force: true }).catch(() => undefined);
  }

  let rules: string[] | null = null;
  if (crsRules) {
    const names = new Set(crsRules.filter((file) => file.name.endsWith(".conf")).map((file) => file.name));
    for (const file of overrides) if (file.path.endsWith(".conf")) names.add(file.path.slice("rules/".length));
    const base = overrides.length > 0 ? `${where.active}/rules` : where.crsRules;
    rules = [...names].sort(compareNames).map((name) => `${base}/${name}`);
  }
  const corazaConf = await findCorazaConf(where);
  const managedOf = (kind: ManagedWafRuleKind) =>
    setting.files.filter((file) => managedWafRuleKind(file.path) === kind).map((file) => `${where.active}/${file.path}`);

  const disk = [
    ...(crsRules ?? []).map((file) => `rules/${file.name}:${file.size}:${file.mtimeMs}`),
    ...((await listFiles(where.crsPlugins)) ?? []).map((file) => `plugins/${file.name}:${file.size}:${file.mtimeMs}`),
    `setup:${await fileStamp(where.crsSetup)}`,
    `coraza:${corazaConf ?? "missing"}:${corazaConf ? await fileStamp(corazaConf) : ""}`,
  ];
  const digest = sha256(
    JSON.stringify({
      revision: setting.revision,
      localReload,
      files: setting.files.map((file) => [file.path, sha256(file.content)]),
      disk,
    })
  );
  const prepared: PreparedWafRules = {
    token: `r${setting.revision}.${localReload}-${digest.slice(0, 16)}`,
    corazaConf,
    crsSetup: setting.files.some((file) => file.path === "crs-setup.conf") ? `${where.active}/crs-setup.conf` : null,
    rules,
    pluginsConfig: managedOf("plugin-config"),
    pluginsBefore: managedOf("plugin-before"),
    pluginsAfter: managedOf("plugin-after"),
  };
  setPreparedWafRules(prepared);
}

/**
 * Builds the new tree beside the live one and swaps it in with two renames,
 * so Caddy never reads a half-written set.
 */
async function writeActive(
  where: ReturnType<typeof paths>,
  files: readonly ManagedWafRuleFile[],
  mirror: readonly DiskFile[] | null
): Promise<void> {
  const suffix = randomBytes(6).toString("hex");
  const next = `${where.managedRoot}/.next-${suffix}`;
  const old = `${where.managedRoot}/.old-${suffix}`;
  try {
    await mkdir(`${next}/plugins`, { recursive: true });
    await mkdir(`${next}/rules`, { recursive: true });
    const written = new Set(files.map((file) => file.path));
    for (const file of mirror ?? []) {
      if (!written.has(`rules/${file.name}`)) await symlink(`${where.crsRules}/${file.name}`, `${next}/rules/${file.name}`);
    }
    for (const file of files) {
      await writeFile(`${next}/${file.path}`, file.content.endsWith("\n") ? file.content : `${file.content}\n`, { mode: 0o644 });
    }
    try {
      await rename(where.active, old);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    await rename(next, where.active);
  } catch (error) {
    await rm(next, { recursive: true, force: true }).catch(() => undefined);
    const code = (error as NodeJS.ErrnoException).code ?? "error";
    throw new WafRuleFilesError(`Could not write the WAF rule files to ${where.managedRoot} (${code}): check the waf-managed volume of the web container`);
  }
  // Leftovers of this swap and of builds that stopped half-way.
  const entries = await readdir(where.managedRoot).catch(() => [] as string[]);
  await Promise.all(
    entries
      .filter((name) => name.startsWith(".old-") || (name.startsWith(".next-") && name !== `.next-${suffix}`))
      .map((name) => rm(`${where.managedRoot}/${name}`, { recursive: true, force: true }).catch(() => undefined))
  );
}

// ---------------------------------------------------------------------------
// The rule browser (app/(dashboard)/waf/rules)
// ---------------------------------------------------------------------------

/** Where a file shown in the browser comes from. */
export type WafRuleSource = "managed" | "crs-rules" | "crs-setup" | "coraza" | "host-plugins";
export type WafRuleRef = { source: WafRuleSource; name: string };

export type WafRuleFileEntry = WafRuleRef & {
  size: number;
  /** ISO time a managed file was saved. */
  updatedAt?: string;
  /** A CRS file with a managed copy (rules/<name> or crs-setup.conf). */
  customized?: boolean;
};

export type WafRuleTree = {
  /** The rules directory inside the containers; null: the CRS embedded in Caddy. */
  dir: string | null;
  /** False when the web container cannot read the clones (no mount). */
  clonesReadable: boolean;
  crsVersion: string | null;
  revision: number;
  managed: WafRuleFileEntry[];
  crsRules: WafRuleFileEntry[];
  setup: WafRuleFileEntry[];
  hostPlugins: WafRuleFileEntry[];
};

export async function listWafRuleTree(): Promise<WafRuleTree> {
  const dir = wafHostRulesDir();
  const setting = await readWafRulesSetting();
  const managed = setting.files.map((file) => ({
    source: "managed" as const,
    name: file.path,
    size: Buffer.byteLength(file.content, "utf8"),
    updatedAt: file.updatedAt || undefined,
  }));
  if (!dir) {
    return { dir: null, clonesReadable: false, crsVersion: null, revision: setting.revision, managed, crsRules: [], setup: [], hostPlugins: [] };
  }
  const where = paths(dir);
  const stored = new Set(setting.files.map((file) => file.path));
  const crsRules = await listFiles(where.crsRules, isRuleOrData);
  const plugins = await listFiles(where.crsPlugins);
  const setup: WafRuleFileEntry[] = [];
  const corazaConf = await findCorazaConf(where);
  for (const [source, path, name] of [
    ["crs-setup", where.crsSetup, "crs-setup.conf.example"],
    ["coraza", corazaConf, "@coraza.conf-recommended"],
  ] as const) {
    if (!path) continue;
    try {
      const info = await stat(path);
      setup.push({ source, name, size: info.size, customized: source === "crs-setup" && stored.has("crs-setup.conf") });
    } catch {
      // not mounted
    }
  }
  return {
    dir,
    clonesReadable: crsRules !== null,
    crsVersion: crsRules ? await readCrsVersion(where.crsRules) : null,
    revision: setting.revision,
    managed,
    crsRules: (crsRules ?? []).map((file) => ({
      source: "crs-rules",
      name: file.name,
      size: file.size,
      customized: stored.has(`rules/${file.name}`),
    })),
    setup,
    hostPlugins: (plugins ?? []).map((file) => ({ source: "host-plugins", name: file.name, size: file.size })),
  };
}

async function readCrsVersion(rulesDir: string): Promise<string | null> {
  try {
    const text = await readFile(`${rulesDir}/REQUEST-901-INITIALIZATION.conf`, "utf8");
    return /ver:'OWASP_CRS\/([0-9][0-9A-Za-z.-]*)'/.exec(text)?.[1] ?? null;
  } catch {
    return null;
  }
}

/** The text of one file; only names the directory listing returns are read. */
export async function readWafRuleSource(ref: WafRuleRef): Promise<string> {
  if (ref.source === "managed") {
    const file = (await readWafRulesSetting()).files.find((entry) => entry.path === ref.name);
    if (!file) throw new WafRuleFilesError(`${ref.name} is not a managed rule file`);
    return file.content;
  }
  const dir = wafHostRulesDir();
  if (!dir) throw new WafRuleFilesError("The WAF uses the Core Rule Set embedded in Caddy (WAF_RULES_DIR is empty)");
  const where = paths(dir);
  let path: string | null = null;
  if (ref.source === "crs-setup" && ref.name === "crs-setup.conf.example") path = where.crsSetup;
  else if (ref.source === "coraza" && ref.name === "@coraza.conf-recommended") path = await findCorazaConf(where);
  else if (ref.source === "crs-rules" || ref.source === "host-plugins") {
    const folder = ref.source === "crs-rules" ? where.crsRules : where.crsPlugins;
    const listed = await listFiles(folder);
    if (listed?.some((file) => file.name === ref.name)) path = `${folder}/${ref.name}`;
  }
  if (!path) throw new WafRuleFilesError(`${ref.name} was not found`);
  const info = await stat(path);
  if (info.size > MAX_READ_BYTES) throw new WafRuleFilesError(`${ref.name} is too large to show (${Math.round(info.size / 1024)} KiB)`);
  return await readFile(path, "utf8");
}

export type WafRuleSearchHit = WafRuleRef & { line: number; text: string };

/**
 * Lines matching `query` in every rule file: a number finds the rule with
 * that id, anything else is a case-insensitive text search. At most `limit`.
 */
export async function searchWafRules(query: string, limit = 200): Promise<WafRuleSearchHit[]> {
  const needle = query.trim();
  if (needle.length < 2) return [];
  const matches = /^\d+$/.test(needle)
    ? (line: string) => new RegExp(`\\bid\\s*:\\s*'?${needle}\\b`).test(line)
    : (line: string) => line.toLowerCase().includes(needle.toLowerCase());
  const tree = await listWafRuleTree();
  const refs: WafRuleRef[] = [
    ...tree.managed,
    ...tree.setup,
    ...tree.crsRules.filter((file) => file.name.endsWith(".conf")),
    ...tree.hostPlugins.filter((file) => file.name.endsWith(".conf")),
  ];
  const hits: WafRuleSearchHit[] = [];
  for (const ref of refs) {
    let text: string;
    try {
      text = await readWafRuleSource(ref);
    } catch {
      continue;
    }
    const lines = text.split("\n");
    for (let index = 0; index < lines.length; index++) {
      if (!matches(lines[index])) continue;
      hits.push({ source: ref.source, name: ref.name, line: index + 1, text: lines[index].trim().slice(0, 300) });
      if (hits.length >= limit) return hits;
    }
  }
  return hits;
}
