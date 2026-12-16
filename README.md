# policyd-ui

**A modern, secure, PHP-free web console for [cbpolicyd](#what-is-cbpolicyd) (PolicyD v2), the policy daemon bundled with Zimbra.**

policyd-ui replaces the old PHP "PolicyD Web Administration" WebUI with a single Python file
that uses only the standard library. It covers every module of that WebUI and adds a real login,
read-only accounts, live quota usage and an audit trail.

![CI](https://github.com/dubey-omprakash/policyd-ui/actions/workflows/ci.yml/badge.svg) ![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![License](https://img.shields.io/badge/license-MIT-green)

| Sign in | Dashboard |
|---|---|
| ![Login](docs/screenshots/01-login.png) | ![Dashboard](docs/screenshots/02-dashboard.png) |
| **Quotas** | **Amavis rule editor** |
| ![Quotas](docs/screenshots/15-quotas.png) | ![Amavis](docs/screenshots/20-amavis.png) |

> **Not affiliated with Zimbra or Synacor.** "Zimbra" is a trademark of its owner. policyd-ui is an
> independent community project. Its look is *inspired by* admin consoles such as Zimbra's, but it
> uses no Zimbra code, logos or assets.

> **Database support: SQLite only.** policyd-ui has **no database of its own**. It reads and writes
> the SQLite database that cbpolicyd already uses (Zimbra default:
> `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb`), with Python's built-in `sqlite3` module. If your
> cbpolicyd runs on **MySQL/MariaDB or PostgreSQL**, for example one shared database for several MTAs,
> policyd-ui **can't manage it**. Check your backend with `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`:
> `DBI:SQLite:…` is supported, while `DBI:mysql:…` or `DBI:Pg:…` is not.

---

## Contents

- [Why policyd-ui?](#why-policyd-ui)
- [Features](#features)
- [Quick start (demo in 60 seconds)](#quick-start-demo-in-60-seconds)
- [Installing on a mail server](#installing-on-a-mail-server)
- [Compatibility](#compatibility)
- [Limitations](#limitations)
- [Security at a glance](#security-at-a-glance)
- [Documentation](#documentation)
- [Project layout](#project-layout)
- [What is cbpolicyd?](#what-is-cbpolicyd)
- [Contributing, license, credits](#contributing)

---

## Why policyd-ui?

Zimbra ships **cbpolicyd** for rate limiting, access control, greylisting, HELO/SPF checks and
per-policy Amavis settings. Its only web interface is an old PHP WebUI. Running it means you have
to:

- **keep PHP and Apache enabled on your mail server** (Zimbra's `zimbra-spell`/`zimbra-apache`)
  just to edit a few database rows,
- protect a WebUI with **no login of its own**. Admins add `.htaccess` basic auth or firewall
  rules by hand,
- live with no **audit trail**, no **read-only** role, no view of **who is near their quota**,
  and no way to **unblock** a user without SQL.

policyd-ui fixes all of that:

| | PHP WebUI | policyd-ui |
|---|---|---|
| Runtime | Apache + PHP on the mail server | Python 3 standard library, one file |
| Login | none (add-on basic auth) | login page, sessions, sign out, timeouts |
| Roles | none | administrators and read-only viewers |
| Brute-force protection | none | per-IP and per-user lockout, fail2ban-ready log |
| CSRF / XSS protection | none | per-session CSRF token, strict CSP, no JavaScript |
| Audit trail | none | every login, change and denied action logged |
| Quota usage / unblock user | no | live usage with **Reset** button |
| Safety | deletes anything | confirm boxes, refuses to delete in-use policies/groups, daily DB backup |
| Survives Zimbra upgrades | lives in `/opt/zimbra` | lives outside `/opt/zimbra` |

## Features

- **Every module of the PHP WebUI, with the same menu:**
  - Policies: Main and Groups
  - Access Control
  - HELO/EHLO Checks: Configure, Blacklist and Whitelist
  - SPF Checks
  - Greylisting: Configure and Whitelist, plus *Auto-whitelist / Auto-blacklist*
  - Quotas, with their limits
  - Accounting
  - Amavis Integration
- **Live usage pages** for quotas and accounting, with a decay-aware usage estimate and a
  one-click reset that unblocks a sender.
- **Cross-references.** Each policy shows every rule that uses it. Each group shows which policies
  reference it. Lists can be filtered by policy.
- **Schema-aware.** Modules appear only if their tables exist. HELO, SPF, Greylisting, Accounting
  and Amavis forms are built from the real table columns, so extra columns in your build still
  show up.
- **Knows your installation.** Reads `cbpolicyd.conf` and `amavisd.conf` (read-only): modules that are
  switched off are tagged *module off*, and the Amavis pages are greyed out when amavisd doesn't use
  cbpolicyd.
- **Inherit / yes / no** for cbpolicyd's three-state settings, and **inherit / merge / overwrite**
  for every Amavis setting.
- **Safe by default.**
  - Validated input.
  - Confirmation before deletes.
  - Policies and groups still in use cannot be deleted.
  - Child rows (limits, counters, members) are removed with their parent.
  - The database is backed up automatically before the first change of the day.
- **No JavaScript, no external assets.** It works through an SSH tunnel and under a strict
  Content-Security-Policy.
- A **look and feel familiar to Zimbra admins**: navy top bar, navigation tree, breadcrumbs, list
  views and panels.

## Quick start (demo in 60 seconds)

No mail server needed. The demo uses a fictitious database:

```bash
git clone https://github.com/dubey-omprakash/policyd-ui.git
cd policyd-ui
python3 scripts/make_demo_db.py demo/cbpolicyd.sqlitedb --config demo/policyd-ui.conf
python3 policyd_ui.py --config demo/policyd-ui.conf
```

Open <http://127.0.0.1:8099/> and sign in as `admin` / `demo-admin-pass` (full access) or
`helpdesk` / `demo-viewer-pass` (read-only).

## Installing on a mail server

The short version for Zimbra on Rocky/RHEL 8–9 or Ubuntu 20.04–24.04. The full guide, with
every step explained, is in **[docs/INSTALL.md](docs/INSTALL.md)**. If cbpolicyd isn't enabled on
your Zimbra server yet, start with the **[Zimbra setup guide](docs/ZIMBRA-SETUP.md)**.

```bash
sudo mkdir -p /opt/policyd-ui /etc/policyd-ui
sudo cp policyd_ui.py /opt/policyd-ui/
sudo cp config/policyd-ui.conf.example /etc/policyd-ui/policyd-ui.conf
sudo chown root:zimbra /etc/policyd-ui/policyd-ui.conf && sudo chmod 640 /etc/policyd-ui/policyd-ui.conf

python3 /opt/policyd-ui/policyd_ui.py hash-password     # paste result into [users]
sudo install -o zimbra -g zimbra -m 640 /dev/null /opt/zimbra/log/policyd-ui.log
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check

sudo cp systemd/policyd-ui.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now policyd-ui

# from your workstation
ssh -L 8099:127.0.0.1:8099 you@mail.example.com    # then open http://127.0.0.1:8099/
```

## Compatibility

| Component | Supported |
|---|---|
| Python | 3.9 – 3.13 (tested in CI). The standard library only. |
| cbpolicyd | 2.0.x / 2.1.x schema, **SQLite backend only** (Zimbra's default). MySQL/MariaDB/PostgreSQL back-ends are **not supported**. |
| Zimbra | 8.8.15 and 9.x/10.x (FOSS and Network Edition), any build that ships cbpolicyd |
| OS | Rocky/Alma/RHEL 8–9, Ubuntu 20.04–24.04, or any Linux with systemd and Python 3.9+ |
| Browsers | any current browser (no JavaScript required) |

> **Which database does my cbpolicyd use?** Run `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf` on the mail server. `DBI:SQLite:…`
> works with policyd-ui; `DBI:mysql:…` or `DBI:Pg:…` doesn't (yet).
>
> On **CentOS 7**, the system Python is 3.6, which is too old. Run policyd-ui on the new server, or
> see [INSTALL.md › Older systems](docs/INSTALL.md#older-systems-centos-7).

## Limitations

- **SQLite only.** policyd-ui edits cbpolicyd's SQLite database directly and has no database of its own.
  cbpolicyd set up on MySQL/MariaDB/PostgreSQL (e.g. shared by several MTAs) can't be managed. Supporting
  them would need a database driver, which conflicts with the *standard library only* rule, so it would
  come as an optional extra if at all.
- **One database per installation.** With several Zimbra MTAs on SQLite, each MTA has its own database,
  so install policyd-ui on each (see [ZIMBRA-SETUP.md › Multi-server](docs/ZIMBRA-SETUP.md#part-e-multi-server-zimbra)).
- **Amavis rules are ignored by Zimbra's Amavis.** policyd-ui detects this and shows the Amavis pages
  greyed out and read-only, with the reason. They become editable on servers where amavisd is integrated
  with cbpolicyd (see [MODULE-REFERENCE.md › Part 9](docs/MODULE-REFERENCE.md#part-9-amavis-rules-and-why-zimbra-ignores-them)).
- No two-factor authentication or LDAP/SSO login. Keep the console behind an SSH tunnel or VPN.

Full list: [ARCHITECTURE.md › Limitations](docs/ARCHITECTURE.md#limitations) and
[SECURITY.md › Known limitations](docs/SECURITY.md#known-limitations).

## Security at a glance

- Listens on **127.0.0.1** by default. Reach it with an SSH tunnel, or over a VPN with TLS.
- **PBKDF2-SHA256** password hashes, server-side sessions, `HttpOnly` + `SameSite=Strict`
  cookies, idle and absolute timeouts.
- **Lockout:** 5 failed logins per IP in 5 minutes, or 10 per user in 15 minutes.
- **CSRF token** on every change. Changes are POST-only.
- **Strict CSP**, `X-Frame-Options: DENY`, `no-store`, every value HTML-escaped. No JavaScript.
- **Hardened systemd unit.** The service can write only to the cbpolicyd data directory and its
  own log.
- **Audit log** of logins, logouts, failures, denials and every change.

Details and the threat model are in [docs/SECURITY.md](docs/SECURITY.md). To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

| Document | What's inside |
|---|---|
| [docs/ZIMBRA-SETUP.md](docs/ZIMBRA-SETUP.md) | **Zimbra end to end:** enable cbpolicyd, choose modules, install policyd-ui, TLS/firewall, retire the PHP WebUI, multi-server, upgrades |
| [docs/INSTALL.md](docs/INSTALL.md) | Requirements, step-by-step install, access methods, upgrades, uninstall |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every configuration option, user management, examples |
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | How cbpolicyd works, every page explained with screenshots, common tasks |
| [docs/MODULE-REFERENCE.md](docs/MODULE-REFERENCE.md) | Every module in depth: Zimbra switches, restarts, all fields, worked examples, safe testing |
| [docs/MIGRATION.md](docs/MIGRATION.md) | Moving from the PHP WebUI and removing PHP from your mail server |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, security controls, hardening checklist |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design decisions, how it works internally, extending it |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Error messages, FAQs, recovery |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, tests, guidelines |

## Project layout

```
policyd_ui.py                  the application (single file, standard library only)
config/policyd-ui.conf.example annotated configuration template
systemd/policyd-ui.service     hardened systemd unit
contrib/fail2ban/              fail2ban filter + jail for failed logins
schema/cbpolicyd-sqlite.sql    reference cbpolicyd schema (demo/tests only)
scripts/make_demo_db.py        builds a demo database + config
tests/test_policyd_ui.py       end-to-end test suite (python3 -m unittest)
docs/                          documentation and screenshots
```

## What is cbpolicyd?

cbpolicyd (also called *PolicyD v2* or *Cluebringer*) is a Postfix policy daemon. Postfix asks it
about each message, and it answers based on **policies**: rules that match senders/recipients and
apply **modules** such as quotas (rate limits), access control, greylisting, HELO and SPF checks,
accounting and per-policy Amavis settings. Zimbra bundles it as the `cbpolicyd` service and stores
its configuration in a SQLite database. The [User Guide](docs/USER-GUIDE.md) explains the
concepts.

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md).
The project's rules: one file, standard library only, no JavaScript, and every change covered by
a test.

## License

[MIT](LICENSE). cbpolicyd itself is a separate project with its own license. policyd-ui does not
include any cbpolicyd code. It only reads and writes cbpolicyd's database.
