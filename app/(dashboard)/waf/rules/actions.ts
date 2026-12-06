"use server";

// MOBI-WAF: the WAF rule file browser and editor (src/lib/waf-rule-files.ts).

import { revalidatePath } from "next/cache";
import { requirePermission } from "@/src/lib/auth";
import { applyCaddyConfig } from "@/src/lib/caddy";
import { CaddyApplyError, caddyRejectionDetail } from "@/src/lib/caddy-apply-error";
import { logAuditEvent } from "@/src/lib/audit";
import { clearSetting, getInstanceModeForSettings, getSetting, setSetting } from "@/src/lib/settings";
import { withSettingsUpdateLock } from "@/src/lib/settings-update-lock";
import {
  parseWafRulesSetting,
  readWafRuleSource,
  searchWafRules,
  WAF_RULES_LOCAL_RELOAD_KEY,
  WAF_RULES_SETTING_KEY,
  WafRuleFilesError,
  withManagedWafRuleFile,
  withoutManagedWafRuleFile,
  type WafRuleRef,
  type WafRuleSearchHit,
  type WafRulesSetting,
} from "@/src/lib/waf-rule-files";

export type WafRulesActionResult<T = undefined> = { ok: true; value: T; message?: string } | { ok: false; error: string };

const SOURCES = new Set(["managed", "crs-rules", "crs-setup", "coraza", "host-plugins"]);

function failure(error: unknown, fallback: string): { ok: false; error: string } {
  if (error instanceof WafRuleFilesError) return { ok: false, error: error.message };
  console.error("[waf] rule files:", error);
  return { ok: false, error: fallback };
}

function isRef(value: unknown): value is WafRuleRef {
  const ref = value as WafRuleRef | null;
  return !!ref && typeof ref === "object" && typeof ref.name === "string" && SOURCES.has(ref.source);
}

/** One rule file's text. */
export async function readWafRuleFileAction(ref: WafRuleRef): Promise<WafRulesActionResult<string>> {
  await requirePermission("waf:read");
  if (!isRef(ref)) return { ok: false, error: "Unknown rule file" };
  try {
    return { ok: true, value: await readWafRuleSource(ref) };
  } catch (error) {
    return failure(error, "The rule file could not be read.");
  }
}

/** Lines of every rule file matching a rule id or a text. */
export async function searchWafRulesAction(query: string): Promise<WafRulesActionResult<WafRuleSearchHit[]>> {
  await requirePermission("waf:read");
  try {
    return { ok: true, value: await searchWafRules(typeof query === "string" ? query.slice(0, 200) : "") };
  } catch (error) {
    return failure(error, "The rule files could not be searched.");
  }
}

/**
 * Stores the change, applies it and puts the previous files back when Caddy
 * refuses the result (a SecLang error in a file, a duplicate rule id…).
 */
async function changeManagedRules(
  userId: number,
  change: (current: WafRulesSetting) => WafRulesSetting,
  audit: { action: string; summary: string; data?: unknown },
  message: string
): Promise<WafRulesActionResult> {
  if ((await getInstanceModeForSettings()) === "slave") {
    return { ok: false, error: "This node is a slave: rule files edited from the dashboard come from the master. Edit them there." };
  }
  return await withSettingsUpdateLock(async () => {
    const stored = await getSetting<unknown>(WAF_RULES_SETTING_KEY);
    let next: WafRulesSetting;
    try {
      next = change(parseWafRulesSetting(stored));
    } catch (error) {
      return failure(error, "The rule file could not be saved.");
    }
    await setSetting(WAF_RULES_SETTING_KEY, next);
    let warning: string | undefined;
    try {
      await applyCaddyConfig();
    } catch (error) {
      if (error instanceof CaddyApplyError && error.code === "INSTANCE_SYNC_FAILED") {
        warning = "Applied here, but sending it to the other nodes failed; the next sync sends it.";
      } else {
        if (stored === null) await clearSetting(WAF_RULES_SETTING_KEY);
        else await setSetting(WAF_RULES_SETTING_KEY, stored);
        await applyCaddyConfig().catch(() => undefined);
        if (error instanceof WafRuleFilesError) return { ok: false, error: `${error.message}. Nothing was changed.` };
        const detail = caddyRejectionDetail(error, { withHost: false });
        if (error instanceof CaddyApplyError && error.code === "CADDY_REJECTED") {
          return { ok: false, error: `Caddy did not accept the rule files, so nothing was changed${detail ? `: ${detail}` : "."}` };
        }
        return failure(error, "Caddy could not be reached, so nothing was changed.");
      }
    }
    await logAuditEvent({ userId, action: audit.action, entityType: "waf_rule_file", summary: audit.summary, data: audit.data });
    revalidatePath("/waf/rules");
    return { ok: true, value: undefined, message: warning ?? message };
  });
}

/** Creates or replaces a rule file managed from the dashboard, then applies it. */
export async function saveWafRuleFileAction(path: string, content: string): Promise<WafRulesActionResult> {
  const session = await requirePermission("waf:write");
  if (typeof path !== "string" || typeof content !== "string") return { ok: false, error: "Invalid rule file" };
  const normalized = content.replace(/\r\n?/g, "\n");
  return await changeManagedRules(
    Number(session.user.id),
    (current) => withManagedWafRuleFile(current, path, normalized, new Date().toISOString()),
    { action: "update", summary: `Saved the WAF rule file ${path}`, data: { path, bytes: Buffer.byteLength(normalized, "utf8") } },
    `${path} saved and applied.`
  );
}

/** Deletes a managed rule file (for a customized CRS file: back to the original). */
export async function deleteWafRuleFileAction(path: string): Promise<WafRulesActionResult> {
  const session = await requirePermission("waf:write");
  if (typeof path !== "string") return { ok: false, error: "Invalid rule file" };
  return await changeManagedRules(
    Number(session.user.id),
    (current) => withoutManagedWafRuleFile(current, path),
    { action: "delete", summary: `Deleted the WAF rule file ${path}`, data: { path } },
    `${path} deleted and applied.`
  );
}

/**
 * Makes Caddy read every rule file again, e.g. after a `git pull` of the
 * clones: on a master or standalone node for the whole fleet (the revision is
 * synced), on a slave for this node only.
 */
export async function reloadWafRulesAction(): Promise<WafRulesActionResult> {
  const session = await requirePermission("waf:write");
  const userId = Number(session.user.id);
  if ((await getInstanceModeForSettings()) !== "slave") {
    return await changeManagedRules(
      userId,
      (current) => ({ revision: current.revision + 1, files: current.files }),
      { action: "reload", summary: "Reloaded the WAF rule files" },
      "Caddy read the WAF rule files again."
    );
  }
  return await withSettingsUpdateLock(async () => {
    const stored = await getSetting<number>(WAF_RULES_LOCAL_RELOAD_KEY);
    await setSetting(WAF_RULES_LOCAL_RELOAD_KEY, (Number(stored) || 0) + 1);
    try {
      await applyCaddyConfig();
    } catch (error) {
      if (stored === null) await clearSetting(WAF_RULES_LOCAL_RELOAD_KEY);
      else await setSetting(WAF_RULES_LOCAL_RELOAD_KEY, stored);
      await applyCaddyConfig().catch(() => undefined);
      const detail = caddyRejectionDetail(error, { withHost: false });
      if (error instanceof WafRuleFilesError) return { ok: false, error: error.message };
      return error instanceof CaddyApplyError && error.code === "CADDY_REJECTED"
        ? { ok: false, error: `Caddy did not accept the rule files on this node${detail ? `: ${detail}` : "."}` }
        : failure(error, "Caddy could not be reached.");
    }
    await logAuditEvent({ userId, action: "reload", entityType: "waf_rule_file", summary: "Reloaded the WAF rule files on this node" });
    revalidatePath("/waf/rules");
    return { ok: true, value: undefined, message: "Caddy read this node's WAF rule files again." };
  });
}
