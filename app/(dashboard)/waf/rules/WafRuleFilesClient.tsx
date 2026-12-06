"use client";

// MOBI-WAF: the WAF rule file browser and editor (src/lib/waf-rule-files.ts).

import { useEffect, useMemo, useRef, useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { FilePlus2, RefreshCw, Search, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { PageHeader } from "@/components/ui/PageHeader";
import { Banner } from "@/components/ui/Banner";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn } from "@/lib/utils";
import type { WafRuleFileEntry, WafRuleRef, WafRuleSearchHit, WafRuleTree } from "@/src/lib/waf-rule-files";
import {
  deleteWafRuleFileAction,
  readWafRuleFileAction,
  reloadWafRulesAction,
  saveWafRuleFileAction,
  searchWafRulesAction,
} from "./actions";

type Open = {
  ref: WafRuleRef;
  /** Text as loaded (or the template of a new file). */
  original: string;
  content: string;
  /** Managed path a save writes; null: read-only. */
  savePath: string | null;
  isNew: boolean;
};

const NEW_FILE_KINDS = [
  { value: "before", label: "Before the CRS (-before.conf)", template: "# Runs before the OWASP Core Rule Set: allow-lists, early blocks, ctl:ruleRemove*.\n# Use your own rule ids (e.g. 9500000-9599999).\n" },
  { value: "after", label: "After the CRS (-after.conf)", template: "# Runs after the OWASP Core Rule Set: SecRuleUpdateTargetById, SecRuleRemoveById,\n# rules that read the anomaly score.\n" },
  { value: "config", label: "Plugin config (-config.conf)", template: "# Loaded right after the CRS setup: SecAction setting tx.* variables.\n" },
  { value: "data", label: "Data file (.data)", template: "" },
] as const;
type NewFileKind = (typeof NEW_FILE_KINDS)[number]["value"];

const LINE_HEIGHT = 20;
// Vertical padding of the editor (py-2.5 twice), its border and a horizontal scrollbar.
const EDITOR_CHROME = 20 + 2 + 18;

const keyOf = (ref: WafRuleRef) => `${ref.source}:${ref.name}`;

function formatSize(bytes: number): string {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(bytes < 10240 ? 1 : 0)} KiB`;
}

export default function WafRuleFilesClient({ tree, canWrite, isSlave }: { tree: WafRuleTree; canWrite: boolean; isSlave: boolean }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<Open | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<WafRuleSearchHit[] | null>(null);
  const [newName, setNewName] = useState("");
  const [newKind, setNewKind] = useState<NewFileKind>("before");
  const [showNew, setShowNew] = useState(false);
  const scroller = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const pendingLine = useRef<number | null>(null);

  const hostMode = tree.dir !== null;
  const editable = canWrite && !isSlave && hostMode;
  const dirty = open !== null && (open.isNew || open.content !== open.original);
  const managedPaths = useMemo(() => new Set(tree.managed.map((file) => file.name)), [tree.managed]);

  useEffect(() => {
    if (pendingLine.current === null || !scroller.current || loading) return;
    scroller.current.scrollTop = Math.max(0, (pendingLine.current - 4) * LINE_HEIGHT);
    pendingLine.current = null;
  }, [open, loading]);

  const confirmDiscard = () => !dirty || window.confirm("Discard the unsaved changes to this file?");

  async function openFile(ref: WafRuleRef, line?: number) {
    if (!confirmDiscard()) return;
    setError(null);
    setLoading(true);
    const result = await readWafRuleFileAction(ref);
    setLoading(false);
    if (!result.ok) {
      setError(result.error);
      return;
    }
    pendingLine.current = line ?? null;
    setOpen({
      ref,
      original: result.value,
      content: result.value,
      savePath: ref.source === "managed" && editable ? ref.name : null,
      isNew: false,
    });
  }

  function customize() {
    if (!open) return;
    const savePath = open.ref.source === "crs-setup" ? "crs-setup.conf" : `rules/${open.ref.name}`;
    setOpen({ ...open, savePath, isNew: true });
  }

  function createFile() {
    const kind = NEW_FILE_KINDS.find((entry) => entry.value === newKind)!;
    const base = newName.trim().replace(/\.(conf|data)$/, "").replace(/-(config|before|after)$/, "");
    const path = kind.value === "data" ? `plugins/${base}.data` : `plugins/${base}-${kind.value}.conf`;
    if (managedPaths.has(path)) {
      setError(`${path} already exists.`);
      return;
    }
    if (!confirmDiscard()) return;
    setError(null);
    setShowNew(false);
    setNewName("");
    setOpen({ ref: { source: "managed", name: path }, original: kind.template, content: kind.template, savePath: path, isNew: true });
  }

  function save() {
    if (!open?.savePath) return;
    const path = open.savePath;
    const content = open.content;
    startTransition(async () => {
      const result = await saveWafRuleFileAction(path, content);
      if (!result.ok) {
        setError(result.error);
        toast.error("Rule file not saved");
        return;
      }
      setError(null);
      toast.success(result.message ?? "Saved");
      setOpen({ ref: { source: "managed", name: path }, original: content, content, savePath: path, isNew: false });
      router.refresh();
    });
  }

  function remove() {
    if (!open || open.ref.source !== "managed" || open.isNew) return;
    const path = open.ref.name;
    const customizedCopy = path.startsWith("rules/") || path === "crs-setup.conf";
    if (!window.confirm(customizedCopy ? `Delete ${path} and go back to the Core Rule Set's original?` : `Delete ${path}?`)) return;
    startTransition(async () => {
      const result = await deleteWafRuleFileAction(path);
      if (!result.ok) {
        setError(result.error);
        toast.error("Rule file not deleted");
        return;
      }
      setError(null);
      toast.success(result.message ?? "Deleted");
      setOpen(null);
      router.refresh();
    });
  }

  function reload() {
    startTransition(async () => {
      const result = await reloadWafRulesAction();
      if (!result.ok) {
        setError(result.error);
        toast.error("WAF rules not reloaded");
        return;
      }
      setError(null);
      toast.success(result.message ?? "Reloaded");
      router.refresh();
    });
  }

  function search(event: React.FormEvent) {
    event.preventDefault();
    if (query.trim().length < 2) {
      setHits(null);
      return;
    }
    startTransition(async () => {
      const result = await searchWafRulesAction(query);
      if (!result.ok) setError(result.error);
      else setHits(result.value);
    });
  }

  const lines = open ? open.content.split("\n") : [];
  const readOnlyView = !open?.savePath;
  const matchFilter = (entry: WafRuleFileEntry) => !filter || entry.name.toLowerCase().includes(filter.toLowerCase());

  const groups: Array<{ title: string; note?: string; entries: WafRuleFileEntry[] }> = [
    { title: "Managed from the dashboard", note: isSlave ? "synced from the master" : "synced to every node", entries: tree.managed },
    { title: "Core Rule Set rules", note: tree.crsVersion ? `v${tree.crsVersion}` : undefined, entries: tree.crsRules },
    { title: "Setup", entries: tree.setup },
    { title: "Host plugins", note: "this node's files", entries: tree.hostPlugins },
  ];

  return (
    <div className="flex w-full flex-col gap-5">
      <PageHeader
        className="mb-0"
        breadcrumb={["Observe", { label: "Security events", href: "/security" }, { label: "WAF settings", href: "/waf" }, "Rule files"]}
        title="WAF rule files"
        description="Every file the WAF loads, in the order Caddy reads them. Edit your own plugin files and customized copies of Core Rule Set files here."
        actions={
          <>
            <Button asChild variant="outline">
              <Link href="/waf">WAF settings</Link>
            </Button>
            {canWrite && hostMode && (
              <Button onClick={reload} disabled={pending} variant="outline">
                <RefreshCw aria-hidden="true" className={cn(pending && "animate-spin")} />
                Reload WAF rules
              </Button>
            )}
          </>
        }
      />

      {!hostMode && (
        <Banner tone="neutral" title="The WAF uses the Core Rule Set embedded in Caddy.">
          WAF_RULES_DIR is empty, so no rule files are read from the host and none can be edited here. See documentation/waf-host-rules.md.
        </Banner>
      )}
      {hostMode && !tree.clonesReadable && (
        <Banner tone="warn" title={`The web container cannot read the rule clones under ${tree.dir}.`}>
          Mount the coreruleset and coraza-coreruleset clones into the web service as docker-compose.yml does (WAF_RULES_HOST_DIR).
        </Banner>
      )}
      {isSlave && hostMode && (
        <Banner tone="info" title="This node is a slave.">
          Files managed from the dashboard come from the master and are read-only here. Reload WAF rules makes this node&apos;s Caddy read its files again.
        </Banner>
      )}
      {!canWrite && <Banner tone="neutral" title="Read-only: editing rule files needs the waf:write permission." />}
      {error && (
        <Banner tone="bad" live>
          <span className="whitespace-pre-wrap break-words">{error}</span>
        </Banner>
      )}

      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-xl border bg-card px-4 py-2.5 text-sm text-muted-foreground">
        <span>Rules directory <span className="font-mono text-foreground">{tree.dir ?? "embedded"}</span></span>
        {tree.crsVersion && <span>Core Rule Set <span className="text-foreground">v{tree.crsVersion}</span></span>}
        <span>{tree.crsRules.filter((file) => file.name.endsWith(".conf")).length} CRS rule files</span>
        <span>{tree.managed.length} managed {tree.managed.length === 1 ? "file" : "files"}</span>
        <span>Reload revision {tree.revision}</span>
      </div>

      <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
        <aside className="flex w-full flex-none flex-col gap-3 rounded-xl border bg-card p-4 lg:w-[340px]">
          <form onSubmit={search} className="flex gap-2">
            <div className="relative flex-1">
              <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
              <Input
                aria-label="Search rules by id or text"
                placeholder="Rule id or text, Enter"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                className="pl-8"
              />
            </div>
            {hits !== null && (
              <Button type="button" variant="ghost" size="icon" aria-label="Clear the search" onClick={() => { setHits(null); setQuery(""); }}>
                <X aria-hidden="true" />
              </Button>
            )}
          </form>

          {hits !== null ? (
            <div className="flex flex-col gap-1">
              <span className="text-xs text-muted-foreground">
                {hits.length === 0 ? "No line matches." : `${hits.length}${hits.length >= 200 ? "+" : ""} matching ${hits.length === 1 ? "line" : "lines"}`}
              </span>
              <ul className="flex max-h-[65vh] flex-col overflow-y-auto">
                {hits.map((hit, index) => (
                  <li key={`${keyOf(hit)}:${hit.line}:${index}`}>
                    <button
                      type="button"
                      onClick={() => openFile(hit, hit.line)}
                      className="flex w-full flex-col gap-0.5 rounded-md px-2 py-1.5 text-left hover:bg-muted"
                    >
                      <span className="text-xs text-muted-foreground">{hit.name}:{hit.line}</span>
                      <span className="line-clamp-2 break-all font-mono text-xs">{hit.text}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <>
              <div className="flex gap-2">
                <Input aria-label="Filter files" placeholder="Filter files" value={filter} onChange={(event) => setFilter(event.target.value)} />
                {editable && (
                  <Button type="button" variant="outline" size="icon" aria-label="New rule file" onClick={() => setShowNew((value) => !value)}>
                    <FilePlus2 aria-hidden="true" />
                  </Button>
                )}
              </div>
              {showNew && editable && (
                <div className="flex flex-col gap-2 rounded-lg border bg-muted/30 p-3">
                  <Input aria-label="File name" placeholder="name, e.g. mobifone" value={newName} onChange={(event) => setNewName(event.target.value)} />
                  <Select value={newKind} onValueChange={(value) => setNewKind(value as NewFileKind)}>
                    <SelectTrigger aria-label="File kind"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {NEW_FILE_KINDS.map((kind) => (
                        <SelectItem key={kind.value} value={kind.value}>{kind.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button type="button" size="sm" onClick={createFile} disabled={!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(newName.trim())}>
                    Create
                  </Button>
                </div>
              )}
              <nav aria-label="Rule files" className="flex max-h-[65vh] flex-col gap-3 overflow-y-auto">
                {groups.map((group) => {
                  const entries = group.entries.filter(matchFilter);
                  return (
                    <div key={group.title} className="flex flex-col gap-0.5">
                      <div className="flex items-baseline justify-between px-2 pb-1">
                        <span className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">{group.title}</span>
                        {group.note && <span className="text-xs text-muted-foreground">{group.note}</span>}
                      </div>
                      {entries.length === 0 && <span className="px-2 text-xs text-muted-foreground">None</span>}
                      {entries.map((entry) => {
                        const active = open !== null && keyOf(open.ref) === keyOf(entry);
                        return (
                          <button
                            key={keyOf(entry)}
                            type="button"
                            onClick={() => openFile(entry)}
                            className={cn(
                              "flex items-center justify-between gap-2 rounded-md px-2 py-1 text-left font-mono text-xs hover:bg-muted",
                              active && "bg-muted font-semibold"
                            )}
                          >
                            <span className="truncate">{entry.name}</span>
                            <span className="flex flex-none items-center gap-1.5">
                              {entry.customized && <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">customized</Badge>}
                              <span className="text-muted-foreground">{formatSize(entry.size)}</span>
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  );
                })}
              </nav>
            </>
          )}
        </aside>

        <section aria-label="Rule file" className="flex min-w-0 flex-1 flex-col gap-3 rounded-xl border bg-card p-4">
          {!open ? (
            <p className="py-16 text-center text-sm text-muted-foreground">{loading ? "Loading…" : "Choose a file, or search the rules by id or text."}</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                <div className="flex min-w-0 flex-[1_1_280px] flex-col">
                  <span className="truncate font-mono text-sm font-semibold">{open.savePath ?? open.ref.name}</span>
                  <span className="text-xs text-muted-foreground">
                    {open.savePath
                      ? open.isNew && open.ref.source !== "managed"
                        ? `A customized copy of ${open.ref.name}, used instead of the original once saved.`
                        : "Managed from the dashboard, synced to every node. Saving applies it at once."
                      : open.ref.source === "managed"
                        ? "Read-only here."
                        : "Read-only: a file of the host clones."}
                  </span>
                </div>
                {readOnlyView && editable && (open.ref.source === "crs-rules" || open.ref.source === "crs-setup") && (
                  (() => {
                    const copy = open.ref.source === "crs-setup" ? "crs-setup.conf" : `rules/${open.ref.name}`;
                    return managedPaths.has(copy) ? (
                      <Button size="sm" variant="outline" onClick={() => openFile({ source: "managed", name: copy })}>Open the customized copy</Button>
                    ) : (
                      <Button size="sm" variant="outline" onClick={customize}>Customize</Button>
                    );
                  })()
                )}
                {open.savePath && (
                  <>
                    {!open.isNew && open.ref.source === "managed" && (
                      <Button size="sm" variant="outline" onClick={remove} disabled={pending}>
                        {open.ref.name.startsWith("rules/") || open.ref.name === "crs-setup.conf" ? "Revert to the original" : "Delete"}
                      </Button>
                    )}
                    {dirty && (
                      <Button size="sm" variant="ghost" onClick={() => (open.isNew && open.ref.source === "managed" ? setOpen(null) : setOpen({ ...open, content: open.original, savePath: open.ref.source === "managed" ? open.savePath : null, isNew: false }))} disabled={pending}>
                        Discard
                      </Button>
                    )}
                    <Button size="sm" onClick={save} disabled={pending || !dirty}>Save and apply</Button>
                  </>
                )}
              </div>
              {/* The textarea scrolls by itself; the line numbers follow its scrollTop. */}
              <div
                className="flex overflow-hidden rounded-lg border bg-background focus-within:ring-2 focus-within:ring-ring"
                style={{ height: `min(70vh, ${(lines.length + 1) * LINE_HEIGHT + EDITOR_CHROME}px)` }}
              >
                <div ref={gutter} aria-hidden="true" className="min-w-12 flex-none overflow-hidden border-r bg-muted">
                  {/* Bottom padding: room for the textarea's horizontal scrollbar. */}
                  <div className="flex flex-col pt-2.5 pb-10 text-right font-mono text-xs leading-5 text-muted-foreground">
                    {lines.map((_, index) => (
                      <span key={index} className="px-2.5">{index + 1}</span>
                    ))}
                  </div>
                </div>
                <label htmlFor="waf-rule-file" className="sr-only">Rule file content</label>
                <textarea
                  id="waf-rule-file"
                  ref={scroller}
                  wrap="off"
                  spellCheck={false}
                  readOnly={readOnlyView}
                  value={open.content}
                  onChange={(event) => setOpen({ ...open, content: event.target.value })}
                  onScroll={(event) => {
                    if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop;
                  }}
                  className="h-full min-w-0 flex-1 resize-none overflow-auto whitespace-pre bg-transparent px-3 py-2.5 font-mono text-[13px] leading-5 outline-none"
                />
              </div>
              <span className="text-xs text-muted-foreground">
                {lines.length} lines, {formatSize(new TextEncoder().encode(open.content).length)}
                {dirty && " · not saved"}
              </span>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
