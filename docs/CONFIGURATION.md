# Configuration reference

policyd-ui reads one INI file, by default `/etc/policyd-ui/policyd-ui.conf`. You can point it
elsewhere with `--config PATH`. The annotated template is
[`config/policyd-ui.conf.example`](../config/policyd-ui.conf.example).

> **Changes take effect after a restart:** `sudo systemctl restart policyd-ui`. Restarting signs
> everyone out.

- [\[server\]](#server)
- [\[session\]](#session)
- [\[database\]](#database)
- [\[users\] and \[viewers\]](#users-and-viewers)
- [\[integration\]](#integration)
- [\[log\]](#log)
- [Command-line options](#command-line-options)
- [Example configurations](#example-configurations)
- [Fixed security settings](#fixed-security-settings)

---

## [server]

| Key | Default | Description |
|---|---|---|
| `bind` | `127.0.0.1` | Address to listen on. Keep `127.0.0.1` and use an SSH tunnel, or set the server's **private** IP for VPN access. Never bind to a public address. |
| `port` | `8099` | TCP port. |
| `tls_cert` | *(empty)* | PEM certificate (chain) file. Set it together with `tls_key` to serve HTTPS. The `zimbra` user can read Zimbra's `/opt/zimbra/ssl/zimbra/commercial/commercial.crt`. |
| `tls_key` | *(empty)* | PEM private key for `tls_cert`. |
| `cookie_secure` | `auto` | Adds the `Secure` flag to the session cookie. `auto` means yes when TLS is configured. `yes` forces it, which is useful behind a TLS-terminating proxy. `no` never sets it. |

If you bind to a non-localhost address without TLS, policyd-ui starts but logs a warning,
because passwords would cross the network in clear text.

TLS is limited to TLS 1.2 and newer.

## [session]

| Key | Default | Description |
|---|---|---|
| `idle_timeout` | `1800` | Seconds without a request after which the session ends (30 minutes). |
| `max_lifetime` | `43200` | Seconds after login when the session ends regardless of activity (12 hours). |

Sessions live in memory. A restart signs everyone out, and no session data is ever written to
disk.

## [database]

> **SQLite only.** `path` must point to the SQLite file cbpolicyd actually uses (check with
> `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`). policyd-ui has no database of its own, and MySQL/MariaDB/PostgreSQL back-ends
> aren't supported.

| Key | Default | Description |
|---|---|---|
| `path` | *(required)* | cbpolicyd's SQLite database. On Zimbra: `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb`. |
| `table_prefix` | `auto` | Table name prefix. `auto` finds the `*policies` table and uses whatever comes before it (Zimbra uses no prefix). Only letters, digits and `_` are accepted. |
| `backup_dir` | *(empty = off)* | Before the **first change of each day**, policyd-ui copies the database here as `cbpolicyd-YYYYMMDD.sqlitedb`, using SQLite's online backup API, which is safe while cbpolicyd is running. The directory is created if needed. |
| `backup_keep` | `14` | Number of daily backups to keep. Older ones are deleted. `0` keeps all of them. |

The service account needs **write access to the directory** that holds the database, because
SQLite creates a journal file next to it. On Zimbra that's `/opt/zimbra/data/cbpolicyd/db`,
owned by `zimbra`.

## [users] and [viewers]

Each line is `username = password-hash`.

| Section | Role | Can do |
|---|---|---|
| `[users]` | **admin** | everything: view, add, edit, enable/disable, delete, reset counters |
| `[viewers]` | **viewer** | view every page; forms are hidden and the server refuses any change (HTTP 403) |

- At least one admin is required.
- User names may contain letters, digits and `. _ @ -` (maximum 64 characters).
- User names are case-sensitive.
- Hashes must come from `hash-password`:

```bash
python3 /opt/policyd-ui/policyd_ui.py hash-password
```

**Change a password, add a user or remove a user:** edit the file and restart. To **lock someone
out immediately**, delete their line and restart. That also ends all sessions.

**Forgotten admin password:** generate a new hash, replace the line, and restart.

## [integration]

Read-only checks of the installation, so the console can show which features are really in use. The
files are never written, and are re-read automatically when they change: no restart needed.

| Key | Default | Description |
|---|---|---|
| `cbpolicyd_conf` | `/opt/zimbra/conf/cbpolicyd.conf` | cbpolicyd's config file. Each module section (`[Quotas]`, `[Amavis]`, ...) has `enable=1` or `enable=0`, which tells which modules are switched on. Empty = don't check. |
| `amavisd_conf` | `/opt/zimbra/conf/amavisd.conf` | amavisd's main config. Checked for an (uncommented) line that includes cbpolicyd's `amavisd-policyd.pm`. Empty = don't check. |
| `amavis` | `auto` | `auto` detects, `enabled` / `disabled` override the detection for the Amavis pages. |

**Amavis pages.** Amavis rules only take effect when **both** are true: the Amavis module is on in
cbpolicyd, *and* amavisd has been patched and set up to include cbpolicyd's `amavisd-policyd.pm`.
Zimbra's bundled amavisd isn't, so on Zimbra the result is normally *not in use*.

| State | When | What the Amavis pages do |
|---|---|---|
| **Not in use** | module off, or no hook in `amavisd.conf`, or `amavis = disabled` | Warning banner with the reasons. Existing rules are listed and can be opened; every option is shown **greyed out**. Add, edit, enable/disable and delete are refused, also by the server. |
| **In use** | module on and hook found, or `amavis = enabled` | Work normally. |
| **Unknown** | a file is missing or unreadable (e.g. not a Zimbra server) | Note that the integration couldn't be confirmed. Editing stays available. |

![Amavis not in use](screenshots/25-amavis-not-in-use.png)

**Other modules.** A module switched off in cbpolicyd gets a **module off** tag in the navigation tree
and on the dashboard, and its pages show a banner with the command to switch it on. Its rules stay
editable, so you can prepare them before turning the module on.

![Module off](screenshots/26-module-off.png)

**Not on Zimbra?** Point the keys at your own files, for example
`cbpolicyd_conf = /etc/cluebringer/cluebringer.conf` and `amavisd_conf = /etc/amavisd/amavisd.conf`.
Only that one amavisd file is checked; if your hook is included from another file (for example
Debian's `/etc/amavis/conf.d/`), point `amavisd_conf` at the file with the include line, or set
`amavis = enabled`. The service user must be able to read both files.

## [log]

| Key | Default | Description |
|---|---|---|
| `audit_log` | *(empty = stderr/journal only)* | File for the audit log. Everything is also written to stderr, so it appears in `journalctl -u policyd-ui`. |

Log lines (format `date time LEVEL message`):

| Event | Example |
|---|---|
| Successful login | `INFO LOGIN user=admin role=admin ip=127.0.0.1` |
| Failed login | `WARNING AUTH FAIL ip=192.0.2.7 user=admin` |
| Lockout hit | `WARNING LOGIN BLOCKED ip=192.0.2.7 user=admin` |
| Logout | `INFO LOGOUT user=admin ip=127.0.0.1` |
| Change | `INFO CHANGE user=admin ip=127.0.0.1 op=update data={'m': 'quotas', 'id': '3', ...}` |
| Viewer tried to change something | `WARNING DENIED read-only user=helpdesk ip=... op=delete` |
| Forged/expired form | `WARNING CSRF FAIL ip=... user=...` |
| Daily backup | `INFO BACKUP created /opt/zimbra/data/cbpolicyd/ui-backups/cbpolicyd-20261215.sqlitedb` |

Passwords are never logged. The `AUTH FAIL ip=<HOST>` line is what the bundled fail2ban filter
matches.

## Command-line options

```
policyd_ui.py [run|hash-password] [--config PATH] [--check] [--verbose] [--version]
```

| Option | Description |
|---|---|
| `run` (default) | Start the web server. |
| `hash-password` | Prompt for a password and print its PBKDF2 hash. Needs no config. |
| `--config PATH` | Config file (default `/etc/policyd-ui/policyd-ui.conf`). |
| `--check` | Validate the config and database, list the modules found, the cbpolicyd module switches and the Amavis integration state, then exit. Run it after every install, upgrade or Zimbra upgrade. |
| `--verbose` | Also log every HTTP request (debug level). |
| `--version` | Print the version. |

## Example configurations

### Minimal, using an SSH tunnel (recommended)

```ini
[server]
bind = 127.0.0.1
port = 8099

[database]
path = /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
backup_dir = /opt/zimbra/data/cbpolicyd/ui-backups

[users]
admin = pbkdf2_sha256$310000$...

[log]
audit_log = /opt/zimbra/log/policyd-ui.log
```

### VPN access with TLS, helpdesk viewer and short sessions

```ini
[server]
bind = 10.0.1.25
port = 8099
tls_cert = /opt/zimbra/ssl/zimbra/commercial/commercial.crt
tls_key  = /opt/zimbra/ssl/zimbra/commercial/commercial.key

[session]
idle_timeout = 900
max_lifetime = 28800

[database]
path = /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
backup_dir = /opt/zimbra/data/cbpolicyd/ui-backups
backup_keep = 30

[users]
alice.admin = pbkdf2_sha256$310000$...
bob.admin   = pbkdf2_sha256$310000$...

[viewers]
helpdesk = pbkdf2_sha256$310000$...

[log]
audit_log = /opt/zimbra/log/policyd-ui.log
```

## Fixed security settings

These are constants in `policyd_ui.py`, not configuration options. They're deliberately strict:

| Setting | Value |
|---|---|
| Lockout per IP | 5 failures in 5 minutes block that IP for the rest of the window |
| Lockout per user name | 10 failures in 15 minutes |
| Password hashing | PBKDF2-HMAC-SHA256, 310,000 iterations, 16-byte random salt |
| Minimum password length (`hash-password`) | 12 characters |
| Maximum request body | 256 KB |
| Cookie | `policydui_session`, `HttpOnly`, `SameSite=Strict`, `Path=/` |
