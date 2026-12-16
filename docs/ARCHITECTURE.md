# Architecture

How policyd-ui is built, and why.

- [Design goals](#design-goals)
- [Why these choices](#why-these-choices)
- [Big picture](#big-picture)
- [Code tour](#code-tour)
- [Module registry and schema binding](#module-registry-and-schema-binding)
- [Request lifecycle](#request-lifecycle)
- [Writes, safety and backups](#writes-safety-and-backups)
- [Quota decay estimate](#quota-decay-estimate)
- [Extending policyd-ui](#extending-policyd-ui)
- [Limitations](#limitations)

## Design goals

1. **Nothing extra on the mail server:** no PHP, no Apache, no pip packages, no Node.js.
2. **Secure by default:** listens on localhost, uses a real login, and is safe to leave running.
3. **A complete replacement** for the PHP WebUI, so admins can delete it.
4. **Hard to break production:** validation, referential checks, confirmations and backups.
5. **Easy to audit:** one readable file that a mail admin can review in an afternoon.

## Why these choices

| Choice | Reason |
|---|---|
| **Python standard library only** | Python 3 is already on every modern Linux. With no dependencies there's nothing to install, nothing to patch, and no supply-chain risk. |
| **Single file** | Deploying is one copy. Upgrading is one copy. Auditing means one file. |
| **`http.server` + `ThreadingMixIn`** | The admin console has a few users. A threaded standard-library server is plenty, and it avoids a WSGI stack. |
| **Server-rendered HTML, no JavaScript** | It works through SSH tunnels and in locked-down browsers, allows a CSP with no script at all, and leaves no client-side build. |
| **Direct SQLite access** | cbpolicyd reads its rules straight from the database, so editing the database *is* the configuration. There's no API to wrap. |
| **Config-file users** | No extra database to secure or migrate. Ops teams manage the file like any other secret. |
| **In-memory sessions** | Nothing sensitive on disk, and a restart is a clean "log everyone out". |
| **Outside `/opt/zimbra`** | Zimbra upgrades replace `/opt/zimbra` content. Keeping the console out of it means it survives them. |

## Big picture

```
 Browser ──(SSH tunnel or VPN+TLS)──► policyd-ui (python3, user zimbra, 127.0.0.1:8099)
                                            │  reads/writes (SQLite, one transaction per change)
                                            ▼
                         /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
                                            ▲
 Postfix ──(policy protocol)──► cbpolicyd ──┘ reads rules, updates counters as mail flows
```

policyd-ui never talks to cbpolicyd or Postfix directly. The database is the only interface.

## Where data lives

policyd-ui has **no database of its own**:

| Data | Stored in |
|---|---|
| cbpolicyd rules and counters | cbpolicyd's own SQLite database, read and written directly |
| Users and password hashes | the config file (`[users]`, `[viewers]`) |
| Login sessions | process memory only |
| Audit trail | the log file (`[log] audit_log`) |
| Daily safety copies | SQLite files in `[database] backup_dir` |
| Which modules are in use | **read only** from `cbpolicyd.conf` and `amavisd.conf` (`[integration]`), cached until the files change |

## Code tour

`policyd_ui.py` is organised top to bottom:

| Section | Contents |
|---|---|
| helpers | escaping, PBKDF2 hashing, time formatting, the quota decay estimate |
| validation | `Invalid` exception, text/int validators, regexes for verdicts, tracks and names |
| fields & modules | the `Field` class (parse, display, widget) and the `Module` class, plus `MODULE_SPECS`, the registry of every page |
| integration | `MODULE_SECTIONS` (module → cbpolicyd section) and `Integration`: reads `cbpolicyd.conf` / `amavisd.conf`, `module_enabled()`, `amavis_status()` |
| app | `App`: schema loading, queries, transactions, backups, policy/group cross-references, sessions, login throttling |
| HTML | CSS, icons, `View` (layout, navigation, forms, buttons) |
| pages | `module_banner`, `page_home`, `page_list`, `page_edit`, `page_usage`, `page_acct_usage` |
| actions | `check_unlocked` (refuses changes to a locked module), `op_create`, `op_update`, `op_toggle`, `op_delete`, `op_quota_reset`, `op_acct_reset`, cascade rules |
| HTTP | `Handler` (routing, auth, CSRF, redirects, headers) and `Server` |
| main | CLI: `run`, `hash-password`, `--check` |

## Module registry and schema binding

Every page is described by a `Module` in `MODULE_SPECS`:

```python
Module("quotas", "Quotas", "quotas", has_policy=True, item="quota", menu=("Quotas", "Configure"),
       fields=[F("Name", required=True), F("Track", required=True, rx=TRACK_RX, ...),
               F("Period", "Period (s)", "int", lo=1, hi=10**9, default=86400), ...],
       list_cols=["Name", "Track", "Period", "Verdict", "Data"])
```

At start-up `App.load_schema()` works through these steps:

1. **Detects the table prefix.** It finds the shortest table ending in `policies`.
2. **Reads each table's columns** with `PRAGMA table_info` and calls `Module.bind()`:
   - Declared fields whose column doesn't exist are dropped.
   - The module is hidden if its table doesn't exist.
   - With `auto_extra=True` (HELO, SPF, Greylisting, Accounting, Amavis), any **extra** column gets
     a generic field typed from its SQL type: `SMALLINT` → inherit/yes/no, `INT` → number,
     `FLOAT` → decimal, `TEXT` → text area. A column `x` with a companion `x_m` becomes an Amavis
     **value + mode** pair.

So the Amavis editor isn't hard-coded: it shows whatever columns your `amavis_rules` table has.

**Installation checks.** The `Integration` class reads `cbpolicyd.conf` (the `enable=` line of each
module section) and `amavisd.conf` (an uncommented line mentioning `policyd`), caching each file
until its modification time or size changes. `App.locked(module)` is true only for Amavis when the
integration is unavailable; the pages then render the forms inside a disabled `<fieldset>`, and
`check_unlocked()` refuses any action on that module before it reaches the database. Modules that are
merely switched off get a banner but stay editable.

**Field kinds:** `text`, `textarea`, `int`, `intnull` (empty → NULL), `floatnull`, `bool` (0/1),
`tri` (NULL/1/0 = inherit/yes/no), `select`.

**Parent/child modules:** `members` → `policies`, `gmembers` → `groups`, `limits` → `quotas`.
Child rows are edited inline on the parent's page.

## Request lifecycle

**GET**
1. `/login` is public. Every other path needs a valid session, otherwise the user is redirected to
   `/login?next=…`.
2. The page function builds HTML through `View`, which escapes every value.
3. The response is sent with the security headers.

**POST**
1. `/login` → throttle check → constant-time verify → create the session → `Set-Cookie` →
   redirect to `next`, which must be an internal page.
2. Any other POST needs a session and a matching CSRF token.
3. `/logout` destroys the session and clears the cookie.
4. `/action`:
   - Viewer → 403.
   - Admin → look up `op`.
   - Take the write lock, run the daily backup if it's due, then run the op inside a transaction.
   - Audit-log the change.
   - Put the result message in the session ("flash") and redirect back with
     **Post/Redirect/Get**, so a reload never resubmits.

## Writes, safety and backups

- `App.write([...])` runs a list of statements in **one transaction**. Either all of them apply
  or none do.
- A process-wide `write_lock` serialises changes from concurrent admins.
- `cascade()` adds the dependent deletes, or refuses:

| Deleting | Effect |
|---|---|
| policy | refused if any module row or unknown table references it; members deleted |
| group | refused if a policy member references `%name`; group members deleted |
| quota | its limits and their tracking rows deleted |
| limit | its tracking rows deleted |
| accounting rule | its tracking rows deleted |

- SQLite's busy timeout is 15 s, so a write waits briefly if cbpolicyd is mid-update instead of
  failing.
- `maybe_backup()` uses `sqlite3.Connection.backup()`, a consistent online copy, once per day
  before the first change, and rotates the copies.

## Quota decay estimate

cbpolicyd doesn't reset quota counters at fixed times. Each counter **decays linearly**: over one
`Period` it loses `CounterLimit`. policyd-ui mirrors that to show **Est. now**:

```
elapsed = now - LastUpdate
estimate = max(0, Counter - (elapsed / Period) * CounterLimit)
usage %  = estimate / CounterLimit * 100
```

**Reset** deletes the `quotas_tracking` row, the same state as a sender that has never sent.

## Extending policyd-ui

To support another cbpolicyd table:

1. Add a `Module(...)` to `MODULE_SPECS`:
   - key, title, table and `menu=("Group", "Label")`
   - `fields=[...]` and `list_cols=[...]`
   - `has_policy=True` if it has a `PolicyID`
   - `parent=`/`fk=` for child tables, `editable=False` for learned/read-only tables
   - `auto_extra=True` to pick up columns automatically
2. If deleting it must clean up other tables, add a branch to `cascade()`.
3. Add the table to `schema/cbpolicyd-sqlite.sql` and demo rows to `scripts/make_demo_db.py`.
4. Add a test to `tests/test_policyd_ui.py` and run `python3 -m unittest discover -s tests`.

## Limitations

- **SQLite only.** policyd-ui works directly on cbpolicyd's SQLite database through Python's built-in
  `sqlite3` module. MySQL/MariaDB/PostgreSQL back-ends of cbpolicyd aren't supported, for two reasons:
  - Talking to them needs a third-party driver, which breaks the *standard library only* goal.
  - Schema introspection (`PRAGMA table_info`), the online backup and the locking behaviour are
    SQLite-specific.

  Support could come later as an **optional** extra (driver installed only by those who need it). The
  SQL used for rules is mostly portable.
- **Learned tracking tables are not shown:** HELO tracking and greylisting triplets. Quota and
  accounting counters are shown.
- **The installation check reads files, not the running process.** It reports what `cbpolicyd.conf`
  says, which is what cbpolicyd uses after its next restart. For Amavis it only sees whether the hook
  is included in `amavisd.conf`, not whether amavisd was patched correctly.
- **Values typed into a form are lost when validation fails.** The error message says which field
  to fix.
- See also [SECURITY.md › Known limitations](SECURITY.md#known-limitations).
