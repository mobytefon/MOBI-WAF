export const dynamic = 'force-dynamic';

// MOBI-WAF: browse every WAF rule file and edit the ones managed from the dashboard.

import WafRuleFilesClient from "./WafRuleFilesClient";
import { requirePermission } from "@/src/lib/auth";
import { can } from "@/src/lib/permissions";
import { getInstanceModeForSettings } from "@/src/lib/settings";
import { listWafRuleTree } from "@/src/lib/waf-rule-files";

export default async function WafRuleFilesPage() {
  const { access } = await requirePermission("waf:read");
  const [tree, mode] = await Promise.all([listWafRuleTree(), getInstanceModeForSettings()]);
  return <WafRuleFilesClient tree={tree} canWrite={can(access, "waf:write")} isSlave={mode === "slave"} />;
}
