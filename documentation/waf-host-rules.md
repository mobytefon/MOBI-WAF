# WAF rules from the host (MOBI-WAF)

MOBI-WAF loads the OWASP Core Rule Set (CRS) from two git clones on the Docker host instead of the copy compiled into the Caddy binary, so you can update the rules with `git pull` and add your own rules as CRS plugins without rebuilding the image. The **WAF rule files** page (Observe → Security events → WAF rule files, `/waf/rules`) shows every file, edits your own rule files and customized copies of CRS files, syncs them to every node, and reloads the rules without restarting Caddy.

## Setup

1. Clone both repositories into one folder on the host, usually the folder that contains `MOBI-WAF`:

   ```sh
   cd /home/<user>            # the folder that holds MOBI-WAF
   git clone https://github.com/coreruleset/coreruleset.git
   git clone https://github.com/corazawaf/coraza-coreruleset.git
   ```

   Check out release tags, not `main`:

   - **coreruleset**: the CRS rules. The LTS line (`v4.25.x`, patched quarterly through Q3 2027) changes the least; a newer `v4.X.Y` brings new detections, so run it in DetectionOnly for a while to catch false positives.
   - **coraza-coreruleset**: only its `@coraza.conf-recommended` is used, the base config of the Coraza engine. Check out the `coraza/v3.X.Y` tag that matches the Coraza in the Caddy image (`github.com/corazawaf/coraza/v3` in `docker/caddy/go.mod`, v3.8.1 today), and move it together with Caddy: a newer file can use directives an older engine does not know. The file is read from `coraza/v3/files/`; checkouts of the legacy tags (up to `v4.25.0`, the old single module, file under `rules/`) still work.

   ```sh
   git -C coreruleset checkout v4.25.2
   git -C coraza-coreruleset checkout coraza/v3.8.1
   ```

2. If that folder is the home of the user who runs `docker compose`, there is nothing to set: `WAF_RULES_HOST_DIR` defaults to `$HOME`. Otherwise set its **absolute** path in `MOBI-WAF/.env`:

   ```sh
   WAF_RULES_HOST_DIR=/srv/waf-rules
   ```

   Write the path in full, not relative and not with `~`: the `l4-port-manager` sidecar recreates the caddy container with `docker compose` inside its own container (from its `/compose` mount, with `/root` as home). It receives the value already resolved on the host, `$HOME` included. Run `docker compose` as the user whose home holds the clones, not through `sudo` (which makes `$HOME` `/root`).

3. `docker compose up -d`. The clones are mounted read-only into caddy and web, at the same paths, and web and caddy share the `waf-managed` volume for the files edited from the dashboard:

   | Host | Inside caddy and web |
   |---|---|
   | `$WAF_RULES_HOST_DIR/coreruleset` | `/etc/coraza/coreruleset` (read-only) |
   | `$WAF_RULES_HOST_DIR/coraza-coreruleset` | `/etc/coraza/coraza-coreruleset` (read-only) |
   | volume `waf-managed` | `/etc/coraza/managed` (web writes, caddy reads) |

   The web container's `WAF_RULES_DIR` (default `/etc/coraza`) tells it where to point the `Include` lines. Set `WAF_RULES_DIR=` (empty) in `.env` to go back to the CRS embedded in Caddy.

Every node (instance sync slaves, pull replicas, HA nodes) builds its own Caddy config from its own disk, so each one needs the clones and the `.env` setting. Files edited from the dashboard are synced (see [Syncing to slaves](#syncing-to-slaves)); the clones are not.

## What Caddy receives

With **Load OWASP CRS** on, each WAF handler gets, in this order:

```
# MOBI-WAF rule files r<revision>.<node reload>-<hash>
Include /etc/coraza/coraza-coreruleset/coraza/v3/files/@coraza.conf-recommended   (rules/… in a legacy checkout)
Include /etc/coraza/coreruleset/crs-setup.conf.example     (or managed/active/crs-setup.conf)
Include /etc/coraza/coreruleset/plugins/*-config.conf
Include /etc/coraza/managed/active/plugins/<name>-config.conf   (dashboard files, one line each)
  (raw-body rule, paranoia/threshold tuning, rule exclusions, phase 1 allow rules)
Include /etc/coraza/coreruleset/plugins/*-before.conf
Include /etc/coraza/managed/active/plugins/<name>-before.conf
Include /etc/coraza/coreruleset/rules/REQUEST-901-INITIALIZATION.conf   (one line per CRS file;
Include …                                                              managed/active/rules/… when
Include /etc/coraza/coreruleset/rules/RESPONSE-980-CORRELATION.conf     a CRS file is customized)
  (tuning updates of CRS rules)
Include /etc/coraza/coreruleset/plugins/*-after.conf
Include /etc/coraza/managed/active/plugins/<name>-after.conf
SecRuleRemoveById …               (excluded rule ids)
SecRuleEngine / SecAuditLog / body limits …   (from the dashboard)
  (Custom SecLang directives)
```

The first line is a comment whose hash covers every file Caddy reads (see [Applying changes](#applying-changes-to-the-rule-files)). CRS rule files are named one by one, from what the web container sees in the clone, so a missing file fails the apply loudly instead of a glob that silently matches nothing.

The handler no longer sets `load_owasp_crs`: with it, coraza-caddy serves every path containing `@` from the embedded copy, so the host's `@coraza.conf-recommended` would be ignored. Custom rules that read a CRS data file as `@owasp_crs/<name>.data` are rewritten to `/etc/coraza/coreruleset/rules/<name>.data`.

With **Load OWASP CRS** off, none of these files (plugins included) are loaded.

## The WAF rule files page

`/waf/rules` (needs `waf:read`; editing needs `waf:write`) lists, in groups:

- **Managed from the dashboard**: the files you edit here. They are stored in the database (setting `waf_rules`), synced to every node, and written by each node's web container to `/etc/coraza/managed/active` before every Caddy apply.
- **Core Rule Set rules**: `coreruleset/rules/*.conf` and `*.data`, read-only. **Customize** opens an editable copy; once saved, `managed/active/rules/<name>` is used instead of the original (marked *customized*). **Revert to the original** deletes the copy.
- **Setup**: `crs-setup.conf.example` (customizable as `crs-setup.conf`) and `@coraza.conf-recommended` (read-only).
- **Host plugins**: the files in `coreruleset/plugins` on this node, read-only.

The search box finds a rule by id (`942100`) or any text in every file. **New rule file** creates `plugins/<name>-before.conf`, `-after.conf`, `-config.conf` or `<name>.data`.

**Save and apply** stores the file and applies the configuration at once. If Caddy refuses it (a SecLang error, a duplicate rule id, a missing data file) the previous files are put back and Caddy's error is shown; nothing changes. Saves are in the audit log (`waf_rule_file`).

Limits: 1 MiB per file, 3 MiB and 200 files in all (they travel in every sync payload). Unlike Custom SecLang directives, these files are not filtered: any SecLang Coraza accepts goes, so `waf:write` is a strong permission.

When a CRS file is customized, `managed/active/rules` mirrors the whole CRS rules folder with symlinks plus your copies, so the rules still find their `.data` files next to them. A customized copy does not follow `git pull`: compare it with the new original after an upgrade.

## Writing your own rules as plugins

Write them on the WAF rule files page (synced to every node), or as files on each node. The plugin files follow the [CRS plugin convention](https://coreruleset.org/docs/concepts/plugins/). Put them in `$WAF_RULES_HOST_DIR/coreruleset/plugins/` (the clone ships `empty-config.conf`, `empty-before.conf` and `empty-after.conf`, so the globs always match). Files you add there are untracked in the clone and survive `git pull`. A plugin downloaded from the CRS plugin registry is copied there the same way.

| File | Loaded | Use it for |
|---|---|---|
| `<name>-config.conf` | right after the CRS setup | `SecAction` that set `tx.*` variables for your plugin |
| `<name>-before.conf` | before the CRS rules | rules that must run first: allow-lists, `ctl:ruleRemoveTargetById`, early blocks |
| `<name>-after.conf` | after the CRS rules | `SecRuleUpdateTargetById`, `SecRuleRemoveById`, rules that read the anomaly score |

Example `mobifone-before.conf`:

```
# Block a known bad user agent before the CRS runs
SecRule REQUEST_HEADERS:User-Agent "@pmFromFile mobifone-bad-agents.data" \
    "id:9500010,phase:1,deny,status:403,log,msg:'MobiFone: bad user agent'"
```

with `mobifone-bad-agents.data` (one string per line) next to it in `plugins/`: relative data files are looked up in the directory of the rule file.

Use your own id range (the CRS reserves 900000–999999; the dashboard's custom rules and quick templates use ids from 9000 up). An id used twice makes Coraza refuse the whole config. Do not set the paranoia level or anomaly thresholds in a plugin with the CRS setup ids (900000, 900001, 900110): the dashboard's WAF tuning emits rules with those ids.

## Plugins or Custom SecLang directives?

| | Plugin files on the host | Custom SecLang directives (dashboard) |
|---|---|---|
| Scope | every WAF handler with the CRS loaded (global and every host) | global settings, or one proxy host |
| Position | before the CRS (`-before`), after it (`-after`) or in the setup (`-config`) | after the CRS and the dashboard settings; phase 1 allow rules are moved before the CRS |
| Allowed SecLang | everything Coraza supports: `Include`, `@pmFromFile` with your own data files, `ctl:ruleEngine`, … | an allow-list: no `Include`, no file operators except `@owasp_crs/*.data`, no `setenv`/`ctl:ruleEngine`, no duplicate ids |
| Checked on save | no: an error shows up when Caddy loads the config | yes, lines that would be dropped are listed |
| Stored in | dashboard files: the database, synced to every node; host plugins: files on each node | the database, synced to replicas and in the audit log |
| Takes effect | dashboard files: at once on save; host files: on **Reload WAF rules** or the next apply | at once on save |
| Without the CRS | not loaded | still applied |

Use plugins for rule sets you maintain as files (large lists, data files, a CRS plugin, rules tied to the CRS order); use custom directives for small per-host rules you want to manage, review and sync from the dashboard.

## Applying changes to the rule files

Coraza reads the files when Caddy builds a WAF, and coraza-caddy reuses a built WAF while its directives text stays the same. So the first directive line is a comment with a hash of everything Caddy reads: the dashboard files, the size and modification time of every file in the clones, and a reload revision. When any of them changes, the next apply gives Caddy new directives and Caddy reads the files again, with no restart and no dropped connections.

- **Files edited on the page**: applied when you save.
- **After `git pull` of the clones, or editing a host plugin file**: click **Reload WAF rules**. On a master or standalone node it bumps the revision, which is synced, so every node reads its own files again; on a slave it reloads that node only. Any other apply also picks up the change. If Caddy refuses the new files, it keeps the previous configuration and the error is shown.

`docker restart ingressi-caddy` is no longer needed. If you restart anyway, run `docker exec ingressi-caddy caddy validate --config /config/caddy/autosave.json` first: Caddy restarts from its saved config, and a broken rule file would then stop it from starting.

## Syncing to slaves

Instance sync does not copy files or the built Caddy JSON: the master sends database rows and an allow-list of settings, and each slave or pull replica builds its own Caddy config from them and from its own disk.

- **Dashboard rule files** travel as the `waf_rules` setting with every sync (push to slaves, pull replicas, the periodic sync). It is a *live* setting like the CrowdSec whitelists: always the master's current files, also when a pinned fleet revision is pushed, and it is not part of configuration export or history. It is in the sync fingerprint, so pull replicas fetch it when it changes. Each node checks every entry again before writing it. On a slave the page shows them read-only.
- **The clones** are not synced: run the same `git pull` (same tag) on every node, then **Reload WAF rules** on the master. A node with a different CRS release may refuse a customized copy or a rule id the others have.
- **Host plugin files** are per node; use dashboard files for rules every node needs.

## Troubleshooting

- `failed to readfile: open /etc/coraza/...: no such file or directory` when applying: a clone is missing, or `WAF_RULES_HOST_DIR` (unset: `$HOME`) points at the wrong folder (Docker then mounts an empty directory it created). Check with `docker exec ingressi-caddy ls /etc/coraza/coreruleset/rules /etc/coraza/coraza-coreruleset/coraza/v3/files`. A missing `@coraza.conf-recommended` usually means coraza-coreruleset is on `main` or a `crs/…` tag of an older layout; check out a `coraza/v3.X.Y` tag.
- `failed to compile the directive "secrule": … duplicated id` or an unknown operator/action/directive: a plugin rule reuses an id, or the CRS checkout or the `coraza/v3.X.Y` tag is newer than the Coraza in the Caddy image supports. Check out releases that match the Caddy image.
- Dashboard paranoia level, thresholds or rule exclusions report a rule id that does not exist: the checked-out CRS release no longer has that rule.
- `Could not write the WAF rule files to /etc/coraza/managed`: the web container lacks the `waf-managed` volume (an older docker-compose.yml). `holds no CRS rule files`: the coreruleset clone is empty on that node.
- The page says the web container cannot read the clones: mount them into web as in docker-compose.yml; CRS rules are then included with a glob and cannot be customized.
