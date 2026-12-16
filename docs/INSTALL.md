# Installation guide

This guide installs policyd-ui on a Zimbra mail server that runs cbpolicyd. Each step says
**what** to do and **why**.

- [1. Requirements](#1-requirements)
- [2. Check that cbpolicyd uses SQLite](#2-check-that-cbpolicyd-uses-sqlite)
- [3. Install the files](#3-install-the-files)
- [4. Create users](#4-create-users)
- [5. Prepare the log file](#5-prepare-the-log-file)
- [6. Test against a copy first (recommended)](#6-test-against-a-copy-first-recommended)
- [7. Run as a service](#7-run-as-a-service)
- [8. Access the console](#8-access-the-console)
- [9. Optional: fail2ban](#9-optional-fail2ban)
- [10. Upgrading policyd-ui](#10-upgrading-policyd-ui)
- [11. Uninstalling](#11-uninstalling)
- [Older systems (CentOS 7)](#older-systems-centos-7)
- [Non-Zimbra cbpolicyd installations](#non-zimbra-cbpolicyd-installations)

---

## 1. Requirements

| Requirement | Why |
|---|---|
| Linux with **systemd** | to run policyd-ui as a hardened service |
| **Python 3.9+** at `/usr/bin/python3` | the application is pure Python standard library |
| **cbpolicyd with a SQLite database** (MySQL/MariaDB/PostgreSQL not supported) | policyd-ui has no database of its own and edits cbpolicyd's SQLite file directly |
| Shell access as root (sudo) | to install files and the service |
| SSH or VPN access from your workstation | the console listens on localhost by default |

Check Python:

```bash
/usr/bin/python3 --version      # needs 3.9 or newer
```

| OS | System Python | OK? |
|---|---|---|
| Rocky / Alma / RHEL 9 | 3.9 | ✅ |
| Rocky / Alma / RHEL 8 | 3.6 (platform), but `dnf install python39` gives 3.9 | ✅ with `python39`; use `/usr/bin/python3.9` |
| Ubuntu 22.04 / 24.04 | 3.10 / 3.12 | ✅ |
| Ubuntu 20.04 | 3.8 | ⚠️ likely works, not covered by CI |
| CentOS 7 | 3.6 | ❌ see [Older systems](#older-systems-centos-7) |

You don't need pip, a virtualenv, PHP, Apache or Node.js.

## 2. Check that cbpolicyd uses SQLite

policyd-ui works **only with a SQLite database**. Zimbra's cbpolicyd uses SQLite by default, but it
can be reconfigured to MySQL/MariaDB (Zimbra's wiki suggests that for busy or multi-MTA systems).
Check which one yours uses:

```bash
grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf
ls -l /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
```

| `DSN` line shows | Database file exists | Result |
|---|---|---|
| `DBI:SQLite:dbname=/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb` | yes | ✅ supported, continue |
| `DBI:mysql:…` (MySQL/MariaDB) or `DBI:Pg:…` (PostgreSQL) | – | ❌ **not supported**: policyd-ui can't manage this installation |
| no output | – | cbpolicyd isn't enabled yet, see below |

> Pointing policyd-ui at an old SQLite file while cbpolicyd actually uses MySQL would show and edit
> rules that cbpolicyd **ignores**. Always check the `DSN` line first.

See [ARCHITECTURE.md › Limitations](ARCHITECTURE.md#limitations).

**cbpolicyd not enabled yet, or not sure?** Follow the
**[Zimbra setup guide](ZIMBRA-SETUP.md)** first. It enables cbpolicyd with the official Zimbra
procedure, verifies the Postfix hook, chooses modules and reviews the sample policies, then returns
here.

Also make sure cbpolicyd is enabled. policyd-ui only edits its rules; it doesn't run the daemon:

```bash
su - zimbra -c "zmprov gs $(su - zimbra -c zmhostname) zimbraServiceEnabled" | grep cbpolicyd
```

## 3. Install the files

```bash
git clone https://github.com/dubey-omprakash/policyd-ui.git
cd policyd-ui

sudo mkdir -p /opt/policyd-ui /etc/policyd-ui
sudo install -m 755 policyd_ui.py /opt/policyd-ui/policyd_ui.py
sudo install -o root -g zimbra -m 640 config/policyd-ui.conf.example /etc/policyd-ui/policyd-ui.conf
```

**Why these locations?**
- **`/opt/policyd-ui`** is outside `/opt/zimbra`, so Zimbra upgrades, patches and reinstalls never
  overwrite it.
- **`/etc/policyd-ui`** holds the configuration. Mode `640 root:zimbra` lets the service, which runs
  as `zimbra`, read the password hashes, while ordinary users can't.

Open `/etc/policyd-ui/policyd-ui.conf` and review it. The defaults suit a standard Zimbra install.
[CONFIGURATION.md](CONFIGURATION.md) explains every option.

## 4. Create users

Generate a password hash. You'll be asked for the password twice (at least 12 characters):

```bash
python3 /opt/policyd-ui/policyd_ui.py hash-password
# pbkdf2_sha256$310000$Qm9...$c2l...
```

Paste the hash into the config. Use **`[users]`** for administrators and **`[viewers]`** for
read-only accounts:

```ini
[users]
admin = pbkdf2_sha256$310000$...

[viewers]
helpdesk = pbkdf2_sha256$310000$...
```

**Why hashes in a file?** You don't need a user database, and plain-text passwords are never
stored. PBKDF2 with 310,000 iterations makes stolen hashes expensive to crack.

## 5. Prepare the log file

```bash
sudo install -o zimbra -g zimbra -m 640 /dev/null /opt/zimbra/log/policyd-ui.log
```

**Why create it in advance?** The systemd unit makes the whole filesystem read-only for the service
(`ProtectSystem=strict`), except the cbpolicyd data directory and this one file. The service can
write to the log but can't create it.

## 6. Test against a copy first (recommended)

Before you point the console at the live database, try it on a copy:

```bash
# consistent online copy (works while cbpolicyd is running; no sqlite3 CLI needed)
sudo -u zimbra python3 -c "import sqlite3; s=sqlite3.connect('/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb'); d=sqlite3.connect('/tmp/cbp-copy.sqlitedb'); s.backup(d); d.close()"
sudo cp /etc/policyd-ui/policyd-ui.conf /tmp/policyd-ui-test.conf
sudo sed -i 's#^path = .*#path = /tmp/cbp-copy.sqlitedb#; s#^audit_log = .*#audit_log =#' /tmp/policyd-ui-test.conf
sudo chown zimbra /tmp/cbp-copy.sqlitedb /tmp/policyd-ui-test.conf

sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /tmp/policyd-ui-test.conf --check
```

`--check` prints every module and whether its table was found:

```
Database : /tmp/cbp-copy.sqlitedb
Prefix   : ''
Users    : admin (admin), helpdesk (viewer)
  Policies                       policies                     OK (3 fields)
  Members                        policy_members               OK (3 fields)
  ...
  Amavis Rules                   amavis_rules                 OK (30 fields)
  (usage)                        quotas_tracking              OK
cbpolicyd modules (/opt/zimbra/conf/cbpolicyd.conf): AccessControl=on, Accounting=off, Amavis=off, ...
Amavis integration: unavailable
  - The Amavis module is switched off in cbpolicyd (/opt/zimbra/conf/cbpolicyd.conf: [Amavis] enable=0).
  - amavisd is not set up to ask cbpolicyd for its settings (/opt/zimbra/conf/amavisd.conf does not include amavisd-policyd.pm).
```

Then run it in the foreground and click through every page. Compare it with the PHP WebUI:

```bash
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /tmp/policyd-ui-test.conf
```

When you're done, press Ctrl-C and delete `/tmp/cbp-copy.sqlitedb` and `/tmp/policyd-ui-test.conf`.

## 7. Run as a service

```bash
sudo install -m 644 systemd/policyd-ui.service /etc/systemd/system/policyd-ui.service
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check
sudo systemctl daemon-reload
sudo systemctl enable --now policyd-ui
sudo systemctl status policyd-ui
journalctl -u policyd-ui -n 20
```

On **Rocky/RHEL 8** with `python39`, edit `ExecStart` in the unit to use `/usr/bin/python3.9`.

**What the unit does** (see [`systemd/policyd-ui.service`](../systemd/policyd-ui.service)):
- **Runs as `zimbra`.** That user owns the cbpolicyd database, so no permission changes are needed.
- **Makes the filesystem read-only** except `/opt/zimbra/data/cbpolicyd` (the database and its
  journal, plus the daily backups) and the log file. Reading still works, which the installation
  check needs: it reads `/opt/zimbra/conf/cbpolicyd.conf` and `/opt/zimbra/conf/amavisd.conf`
  (see [CONFIGURATION.md › \[integration\]](CONFIGURATION.md#integration)). Both belong to `zimbra`.
- **Drops all privileges:** no capabilities, `NoNewPrivileges`, private `/tmp` and devices, no
  kernel tuning or namespaces.
- **Restarts automatically** if the process crashes.

## 8. Access the console

### Option A: SSH tunnel (default, recommended)

The service listens on `127.0.0.1:8099`, so nothing is exposed to the network. From your
workstation:

```bash
ssh -L 8099:127.0.0.1:8099 you@mail.example.com
```

Then open <http://127.0.0.1:8099/>. Traffic travels inside SSH, so you don't need TLS for this.

### Option B: over your VPN with TLS

1. In the config, bind to the server's **private** IP and enable TLS. Zimbra's own certificate
   works:
   ```ini
   [server]
   bind = 10.0.1.25
   port = 8099
   tls_cert = /opt/zimbra/ssl/zimbra/commercial/commercial.crt
   tls_key  = /opt/zimbra/ssl/zimbra/commercial/commercial.key
   ```
2. Allow TCP 8099 **only from your VPN/office ranges** in the host firewall and/or cloud security
   group, for example on AWS:
   *Inbound rule: TCP 8099, source 10.8.0.0/16 (VPN)*. Never allow `0.0.0.0/0`.
3. Restart: `sudo systemctl restart policyd-ui`.
4. Open `https://mail.example.com:8099/`. With TLS configured, the session cookie is
   automatically marked `Secure`.

> After Zimbra renews its certificate, restart policyd-ui so it loads the new one.

### First login

![Login](screenshots/01-login.png)

Sign in with a user from `[users]`. You land on the dashboard:

![Dashboard](screenshots/02-dashboard.png)

## 9. Optional: fail2ban

policyd-ui already locks out repeated failures, but fail2ban can block the attacker's IP at the
firewall as well:

```bash
sudo cp contrib/fail2ban/filter.d/policyd-ui.conf /etc/fail2ban/filter.d/
sudo cp contrib/fail2ban/jail.d/policyd-ui.local  /etc/fail2ban/jail.d/
sudo systemctl reload fail2ban
sudo fail2ban-client status policyd-ui
```

## 10. Upgrading policyd-ui

```bash
cd policyd-ui && git pull
sudo install -m 755 policyd_ui.py /opt/policyd-ui/policyd_ui.py
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check
sudo systemctl restart policyd-ui
```

Check [CHANGELOG.md](../CHANGELOG.md) for new configuration options. Restarting signs everyone out,
because sessions are held in memory.

New options always have defaults that suit Zimbra, so an existing config keeps working. For example,
the `[integration]` section (added after 2.1.1) can be left out entirely; add it only to change the
paths or override the Amavis detection. Compare your file with
[`config/policyd-ui.conf.example`](../config/policyd-ui.conf.example) to see what's new.

**Zimbra upgrades** (including moving to a new server) don't affect policyd-ui. After a Zimbra
upgrade, run `--check` again in case the cbpolicyd schema changed.

## 11. Uninstalling

```bash
sudo systemctl disable --now policyd-ui
sudo rm /etc/systemd/system/policyd-ui.service && sudo systemctl daemon-reload
sudo rm -r /opt/policyd-ui /etc/policyd-ui
sudo rm /opt/zimbra/log/policyd-ui.log
# optional: daily backups made by policyd-ui
sudo rm -r /opt/zimbra/data/cbpolicyd/ui-backups
```

Uninstalling leaves cbpolicyd's configuration unchanged.

## Older systems (CentOS 7)

CentOS 7 (end of life since June 2024) ships Python 3.6, which is too old. You have three options:

1. **Recommended:** install policyd-ui on your new Zimbra 10.1 server (Rocky 9 / Ubuntu 22.04+).
2. Copy the cbpolicyd database to a modern Linux machine, test policyd-ui there with the demo or
   the copy, and keep using the PHP WebUI on CentOS 7 until you migrate.
3. If you already have a Python 3.9+ interpreter on the box, point `ExecStart` at it. policyd-ui
   needs nothing else.

## Non-Zimbra cbpolicyd installations

policyd-ui works with any cbpolicyd that uses **SQLite** (MySQL/MariaDB/PostgreSQL back-ends are not supported):

- Set `[database] path` to your database file.
- Set `table_prefix` if you use one. The default `auto` detects it.
- Change `User=`/`Group=` and `ReadWritePaths=` in the systemd unit to the account and directory
  that own the database. SQLite needs write access to the **directory** for its journal file.
- Point `[integration] cbpolicyd_conf` and `amavisd_conf` at your files (for example
  `/etc/cluebringer/cluebringer.conf` and `/etc/amavisd/amavisd.conf`), readable by the service user.
  If they can't be read, every module stays editable and the Amavis page notes that the integration
  couldn't be confirmed. To skip the checks, set both to an empty value.
