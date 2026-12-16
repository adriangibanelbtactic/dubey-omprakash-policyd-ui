# Zimbra setup guide: cbpolicyd + policyd-ui, end to end

This guide takes a Zimbra server from **"cbpolicyd not enabled"** to **"cbpolicyd running and
managed with policyd-ui"**. It covers Zimbra 8.8.15 and 9.x/10.x (FOSS and Network Edition,
including community FOSS builds such as Maldua's), single-server and multi-server setups.

> **Database support: SQLite only.** policyd-ui has **no database of its own**. It reads and writes
> the SQLite database that cbpolicyd already uses (Zimbra default:
> `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb`), with Python's built-in `sqlite3` module. If your
> cbpolicyd runs on **MySQL/MariaDB or PostgreSQL**, for example one shared database for several MTAs,
> policyd-ui **can't manage it**. Check your backend with `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`:
> `DBI:SQLite:…` is supported, while `DBI:mysql:…` or `DBI:Pg:…` is not.

If cbpolicyd is already running on your server, check it with [Step 1](#step-1-check-the-current-state)
and then go straight to [Part B](#part-b-install-policyd-ui-on-zimbra).

- [Part A: Enable and configure cbpolicyd in Zimbra](#part-a-enable-and-configure-cbpolicyd-in-zimbra)
  - [Step 1: Check the current state](#step-1-check-the-current-state)
  - [Step 2: Enable the cbpolicyd service](#step-2-enable-the-cbpolicyd-service)
  - [Step 3: Verify cbpolicyd is running and hooked into Postfix](#step-3-verify-cbpolicyd-is-running-and-hooked-into-postfix)
  - [Step 4: Choose the modules](#step-4-choose-the-modules)
  - [Step 5: Review the default policies and groups](#step-5-review-the-default-policies-and-groups)
  - [Step 6: Housekeeping, logging and tuning](#step-6-housekeeping-logging-and-tuning)
- [Part B: Install policyd-ui on Zimbra](#part-b-install-policyd-ui-on-zimbra)
- [Part C: Access, TLS and firewall on Zimbra](#part-c-access-tls-and-firewall-on-zimbra)
- [Part D: Retire the old PHP WebUI](#part-d-retire-the-old-php-webui)
- [Part E: Multi-server Zimbra](#part-e-multi-server-zimbra)
- [Part F: Zimbra upgrades, server moves and disabling](#part-f-zimbra-upgrades-server-moves-and-disabling)
- [Part G: Final checklist](#part-g-final-checklist)
- [Command cheat sheet](#command-cheat-sheet)

> Run every `zmprov`, `zmlocalconfig` and `zm*ctl` command as the **zimbra** user
> (`su - zimbra`). `$(zmhostname)` expands to this server's Zimbra hostname.

---

## Part A: Enable and configure cbpolicyd in Zimbra

### What you're setting up

cbpolicyd ships with Zimbra as part of the **MTA** component (`zimbra-mta` package). When the
`cbpolicyd` service is enabled, Zimbra's configuration daemon (**zmconfigd**):

1. creates the cbpolicyd database (`/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb`) with
   sample policies,
2. writes `/opt/zimbra/conf/cbpolicyd.conf` from Zimbra settings,
3. starts cbpolicyd on `127.0.0.1:10031`, and
4. tells Postfix to consult it (`check_policy_service inet:127.0.0.1:10031`).

You never edit `cbpolicyd.conf` or Postfix files by hand. Everything goes through Zimbra settings,
and the **rules** go into the database, which policyd-ui manages.

### Step 1: Check the current state

```bash
su - zimbra
zmprov gs $(zmhostname) zimbraServiceInstalled zimbraServiceEnabled | grep -i cbpolicyd
zmcbpolicydctl status
ls -l /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
```

| What you see | Meaning | Next |
|---|---|---|
| `zimbraServiceEnabled: cbpolicyd`, status *running*, database exists | already active | [Step 3](#step-3-verify-cbpolicyd-is-running-and-hooked-into-postfix) to verify, then [Part B](#part-b-install-policyd-ui-on-zimbra) |
| `zimbraServiceInstalled: cbpolicyd` only | installed but off | [Step 2](#step-2-enable-the-cbpolicyd-service) |
| no `cbpolicyd` lines at all | this server isn't an MTA, or zimbra-mta is missing | run the steps on your **MTA** server |

### Step 2: Enable the cbpolicyd service

The official Zimbra procedure (wiki *Postfix Policyd*) is a single command on the MTA server:

```bash
zmprov ms $(zmhostname) +zimbraServiceEnabled cbpolicyd
```

zmconfigd notices the change within **about 1–2 minutes**, then creates the database and starts the
service by itself. No manual restart is needed. Wait two minutes, then continue with Step 3.

> **Before you enable it on a production server:** cbpolicyd comes with **sample policies**.
> Quotas are on by default but have no limits defined, so nothing is blocked straight away. The
> sample groups `internal_domains` and `internal_ips` still need your real values, though
> ([Step 5](#step-5-review-the-default-policies-and-groups)). Do Step 5 soon after enabling, before
> you add any rules.

### Step 3: Verify cbpolicyd is running and hooked into Postfix

```bash
zmcbpolicydctl status                                   # expect: running
ss -ltn | grep 10031                                    # expect: LISTEN ... 127.0.0.1:10031
ls -l /opt/zimbra/data/cbpolicyd/db/                    # expect: cbpolicyd.sqlitedb owned by zimbra
postconf smtpd_recipient_restrictions | grep -o 'check_policy_service[^,]*'
#                                                       # expect: check_policy_service inet:127.0.0.1:10031
tail -n 20 /opt/zimbra/log/cbpolicyd.log                # startup lines, no errors
```

**If the Postfix line is missing** (seen on some upgraded or hand-modified systems), add the policy
hook to Zimbra's MTA restrictions. zmconfigd then rewrites Postfix within about a minute:

```bash
zmprov mcf +zimbraMtaRestriction "check_policy_service inet:127.0.0.1:10031"
zmmtactl reload        # apply immediately
```

> Don't add it twice. Check `zmprov gcf zimbraMtaRestriction` first.

**Quick functional test** (no mail is sent; needs `nc`: `dnf -y install nmap-ncat` or `apt -y install netcat-openbsd`; see also
[Module reference §1.5](MODULE-REFERENCE.md#15-testing-safely)):

```bash
printf 'request=smtpd_access_policy\nprotocol_state=RCPT\nprotocol_name=ESMTP\nclient_address=192.0.2.10\nclient_name=test.example\nhelo_name=test.example\nsender=test@example.net\nrecipient=postmaster@example.com\nsasl_username=\nsize=100\ninstance=t.1\n\n' | nc 127.0.0.1 10031
# expect a line starting with "action=", e.g. action=DUNNO
```

### Step 4: Choose the modules

Each cbpolicyd module is switched on or off with a **server attribute** (Zimbra 8.6 and later;
older 8.x used `zmlocalconfig` keys such as `cbpolicyd_module_greylisting=1`).

```bash
zmprov gs $(zmhostname) | grep -i 'zimbraCBPolicyd.*Enabled'
```

| Module | Attribute | Zimbra default | Recommendation |
|---|---|---|---|
| Access Control | `zimbraCBPolicydAccessControlEnabled` | varies | **TRUE**: needed for "local delivery only" and blocking rules |
| Quotas | `zimbraCBPolicydQuotasEnabled` | **TRUE** | **TRUE**: rate limits, your main protection against abuse |
| SPF checks | `zimbraCBPolicydCheckSPFEnabled` | varies | TRUE when you plan SPF rules (start in observe mode) |
| HELO checks | `zimbraCBPolicydCheckHeloEnabled` | FALSE | optional, after preparing the blacklist/whitelist |
| Greylisting | `zimbraCBPolicydGreylistingEnabled` | FALSE | optional, use **training mode** first |
| Greylisting training | `zimbraCBPolicydGreylistingTrainingEnabled` | FALSE | TRUE during the greylisting trial |
| Accounting | `zimbraCBPolicydAccountingEnabled` | FALSE | optional (monthly allowances / statistics) |
| Amavis | `zimbraCBPolicydAmavisEnabled` | FALSE | **leave FALSE**: Zimbra's Amavis doesn't use it |

Set one, apply, and verify:

```bash
zmprov ms $(zmhostname) zimbraCBPolicydAccessControlEnabled TRUE
zmcbpolicydctl restart
grep -A1 -E '^\[(AccessControl|CheckHelo|CheckSPF|Greylisting|Quotas|Accounting|Amavis)\]' /opt/zimbra/conf/cbpolicyd.conf
#   enable=1 = active, enable=0 = off
```

The `grep` on `cbpolicyd.conf` is the definitive check, because that file is what cbpolicyd actually
runs with. policyd-ui reads the same file: modules set to `enable=0` are tagged **module off** in its
navigation, and the Amavis pages are greyed out because Zimbra's amavisd doesn't use cbpolicyd. Each module and its fields are explained in the [Module reference](MODULE-REFERENCE.md).

### Step 5: Review the default policies and groups

A new cbpolicyd database contains **sample data**. Open policyd-ui (Part B) and fix these first:

| Item | Why it matters | What to set |
|---|---|---|
| Group `internal_domains` | used by the inbound/outbound/internal policies | **all your mail domains**, one per line: `@example.com`, `@example.org` |
| Group `internal_ips` | used to recognise your own networks | `127.0.0.1`, your Zimbra servers' IPs, office/VPN ranges, e.g. `192.0.2.0/24` |
| Policies *Default*, *Default Inbound*, *Default Outbound*, *Default Internal* | the building blocks most rules attach to | keep them, and check that their members use the two groups above |
| Policy *Test* (if present) | sample only | leave **disabled**, or delete it |
| Amavis rule *Default system amavis policy* | sample only, ignored by Zimbra | leave as is, or delete it |

Then build your rules, for example the per-user outbound rate limit in
[Module reference, Example 4.1](MODULE-REFERENCE.md#examples-1).

### Step 6: Housekeeping, logging and tuning

**Log file:** `/opt/zimbra/log/cbpolicyd.log`. To change the detail level (3 is normal, 4 is for
troubleshooting):

```bash
zmprov ms $(zmhostname) zimbraCBPolicydLogLevel 4 && zmcbpolicydctl restart
```

**Cleanup of old tracking data:** ZCS **8.7 and later** install a cron job that purges old
greylisting/quota tracking rows. On 8.6 and older, nothing is purged automatically. Check:

```bash
crontab -l | grep -i cbpolicyd
```

**Behaviour when cbpolicyd is unavailable:**

```bash
zmprov gs $(zmhostname) zimbraCBPolicydBypassMode zimbraCBPolicydBypassTimeout
```

`tempfail` (recommended) means mail is deferred and retried if cbpolicyd doesn't answer within the
timeout, so limits are never skipped. `pass` lets mail through unchecked during an outage.

**Performance:** the worker counts (`zimbraCBPolicydMinServers`, `MaxServers`, `MinSpareServers`,
`MaxSpareServers`, `MaxRequests`) suit most servers as they are. On 8.0.5–8.5 they're
`zmlocalconfig` keys (`cbpolicyd_min_servers`, …). Change them only on very busy MTAs, then run
`zmcbpolicydctl restart`.

**SQLite or MariaDB?** Zimbra's wiki now recommends MariaDB over SQLite for cbpolicyd on busy or
multi-MTA systems. **policyd-ui supports SQLite only**, which is the default and fine for single-server
and moderate-volume installations. **If you plan to move cbpolicyd to MariaDB, you can't use
policyd-ui for that installation.** Check what you run now:

```bash
grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf      # DBI:SQLite:... = supported
```

See [Part E](#part-e-multi-server-zimbra) for multi-MTA setups.

---

## Part B: Install policyd-ui on Zimbra

Install policyd-ui on **the same server as cbpolicyd** (the MTA node), because it edits the local
**SQLite** database file. Confirm the backend first with `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`: it must show
`DBI:SQLite:`. These are the Zimbra-specific commands; [INSTALL.md](INSTALL.md) explains each step in
more detail.

```bash
# as root
dnf -y install git        # Rocky/RHEL;  apt -y install git  on Ubuntu
git clone https://github.com/dubey-omprakash/policyd-ui.git /root/policyd-ui
cd /root/policyd-ui

# 1. program + config (outside /opt/zimbra so Zimbra upgrades never touch them)
mkdir -p /opt/policyd-ui /etc/policyd-ui
install -m 755 policyd_ui.py /opt/policyd-ui/policyd_ui.py
install -o root -g zimbra -m 640 config/policyd-ui.conf.example /etc/policyd-ui/policyd-ui.conf

# 2. admin password -> paste the printed hash into [users] in /etc/policyd-ui/policyd-ui.conf
python3 /opt/policyd-ui/policyd_ui.py hash-password
vi /etc/policyd-ui/policyd-ui.conf

# 3. log file (must exist before the hardened service starts)
install -o zimbra -g zimbra -m 640 /dev/null /opt/zimbra/log/policyd-ui.log

# 4. check: lists every module and whether its table exists
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check

# 5. service
install -m 644 systemd/policyd-ui.service /etc/systemd/system/policyd-ui.service
systemctl daemon-reload
systemctl enable --now policyd-ui
systemctl status policyd-ui --no-pager
```

**Zimbra-specific defaults in the config** (`/etc/policyd-ui/policyd-ui.conf`) need no change on a
standard install:

| Setting | Zimbra value |
|---|---|
| `[database] path` | `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb` |
| `[database] table_prefix` | `auto` (Zimbra uses no prefix) |
| `[database] backup_dir` | `/opt/zimbra/data/cbpolicyd/ui-backups` |
| `[log] audit_log` | `/opt/zimbra/log/policyd-ui.log` |
| `[integration] cbpolicyd_conf` | `/opt/zimbra/conf/cbpolicyd.conf` (read-only: which modules are on) |
| `[integration] amavisd_conf` | `/opt/zimbra/conf/amavisd.conf` (read-only: is Amavis integrated) |
| Service user (systemd unit) | `zimbra`, which owns the database |
| Writable paths (systemd unit) | `/opt/zimbra/data/cbpolicyd`, `/opt/zimbra/log/policyd-ui.log` |

**Python:** Rocky/RHEL 9 and Ubuntu 22.04/24.04 have a suitable `/usr/bin/python3`. On Rocky/RHEL
8, run `dnf -y install python39` and change `ExecStart` in the unit to `/usr/bin/python3.9`.
CentOS 7's Python is too old (see [INSTALL.md › Older systems](INSTALL.md#older-systems-centos-7)).

**Test on a copy first:** before using it on the live database, follow
[INSTALL.md step 6](INSTALL.md#6-test-against-a-copy-first-recommended).

---

## Part C: Access, TLS and firewall on Zimbra

### Option 1: SSH tunnel (default, nothing exposed)

policyd-ui listens on `127.0.0.1:8099`. From your workstation:

```bash
ssh -L 8099:127.0.0.1:8099 you@mail.example.com
# open http://127.0.0.1:8099/
```

### Option 2: over the VPN with Zimbra's certificate

1. Edit `/etc/policyd-ui/policyd-ui.conf`, setting `bind` to the server's **private** IP (don't put comments on the same line as a value):
   ```ini
   [server]
   bind = 10.0.1.25
   port = 8099
   tls_cert = /opt/zimbra/ssl/zimbra/commercial/commercial.crt
   tls_key  = /opt/zimbra/ssl/zimbra/commercial/commercial.key
   ```
   These files are readable by `zimbra`, which is the service user.
2. Allow the port **only from VPN/office ranges**:
   - **firewalld** (Rocky/RHEL):
     ```bash
     firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.8.0.0/16" port port="8099" protocol="tcp" accept'
     firewall-cmd --reload
     ```
   - **ufw** (Ubuntu): `ufw allow from 10.8.0.0/16 to any port 8099 proto tcp`
   - **AWS EC2 security group:** inbound rule TCP 8099, source = your VPN CIDR. **Never** `0.0.0.0/0`.
3. `systemctl restart policyd-ui`, then open `https://mail.example.com:8099/`.

**When Zimbra renews its certificate** (`zmcertmgr deploycrt …`, Let's Encrypt renewals), restart
policyd-ui so it loads the new one. To automate this with a Let's Encrypt deploy hook, add
`systemctl restart policyd-ui` after your `zmcertmgr deploycrt` line.

### Protect the login

```bash
cp contrib/fail2ban/filter.d/policyd-ui.conf /etc/fail2ban/filter.d/
cp contrib/fail2ban/jail.d/policyd-ui.local  /etc/fail2ban/jail.d/
systemctl reload fail2ban && fail2ban-client status policyd-ui
```

---

## Part D: Retire the old PHP WebUI

Once policyd-ui shows the same data as the PHP WebUI
([MIGRATION.md](MIGRATION.md) has a page-by-page mapping):

1. **Remove the WebUI link** from Zimbra's Apache document root. It was created by hand when the
   WebUI was enabled, usually as a symlink named `webui` or `cluebringer`:
   ```bash
   ls -l /opt/zimbra/data/httpd/htdocs/ /opt/zimbra/httpd/htdocs/ 2>/dev/null
   rm /opt/zimbra/data/httpd/htdocs/webui          # removes the symlink only
   su - zimbra -c "zmapachectl restart"
   ```
2. **Remove any `.htaccess` or firewall rule** you created for port **7780**.
3. **Remove PHP entirely (recommended):** Zimbra runs Apache+PHP only for `zimbra-spell`
   (server-side spell check), and browsers spell-check by themselves.
   - **New server** (e.g. moving to Zimbra 10.1): answer **N** to `zimbra-spell` in the installer.
   - **Existing server:** leave it out at the next upgrade or reinstall. To stop Apache now:
     ```bash
     zmprov ms $(zmhostname) -zimbraServiceEnabled spell
     zmapachectl stop
     ```

---

## Part E: Multi-server Zimbra

| Topology | Where cbpolicyd runs | Where to install policyd-ui |
|---|---|---|
| Single server | the server | the server |
| Separate MTA node(s) | every MTA with `cbpolicyd` enabled | every MTA (see below) |
| Multiple MTAs sharing one MariaDB for cbpolicyd | every MTA, one shared database | **not supported yet** (policyd-ui is SQLite-only) |

**With several MTAs on SQLite**, each MTA has **its own** database, so:
- **Rules** must be created on each MTA. Install policyd-ui on each, or keep one as the master and
  copy its database to the others in a maintenance window (stop cbpolicyd, copy, start).
- **Quota counters are per MTA.** A user sending through two MTAs gets the limit on each, so set
  limits accordingly, or move to a shared MariaDB backend for exact global limits.

Enable cbpolicyd per MTA (`zmprov ms <mta-hostname> +zimbraServiceEnabled cbpolicyd`). Module
attributes are per server too.

---

## Part F: Zimbra upgrades, server moves and disabling

**Zimbra upgrades / patches** (e.g. a new Maldua 10.1.x build):
- policyd-ui lives in `/opt/policyd-ui` and `/etc/policyd-ui`, so upgrades don't touch it.
- The cbpolicyd database in `/opt/zimbra/data` is preserved.
- Afterwards, check that the schema and modules are unchanged:
  ```bash
  sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check
  su - zimbra -c "grep -A1 -E '^\[(AccessControl|CheckSPF|Quotas)\]' /opt/zimbra/conf/cbpolicyd.conf"
  ```

**Moving to a new server** (e.g. CentOS 7 → Rocky 9):
1. The cbpolicyd database moves with `/opt/zimbra` (rsync/migration).
2. On the new server:
   - enable cbpolicyd and the same modules (`zmprov ms … ` as in Part A),
   - install policyd-ui (Part B),
   - copy `/etc/policyd-ui/policyd-ui.conf` across to keep your users,
   - update `bind` and the firewall if the IP changed.
3. Run `--check` and compare the rule counts on the dashboard.

**Disabling cbpolicyd** (official procedure):

```bash
zmprov ms $(zmhostname) -zimbraServiceEnabled cbpolicyd
```

zmconfigd removes the Postfix hook and stops cbpolicyd within a minute or two. The database is
kept, so re-enabling restores your rules. Stop policyd-ui as well:
`systemctl disable --now policyd-ui`.

---

## Part G: Final checklist

- [ ] `zmcbpolicydctl status` shows **running**. Port 10031 is listening on 127.0.0.1 only.
- [ ] `postconf smtpd_recipient_restrictions` contains `check_policy_service inet:127.0.0.1:10031` **once**.
- [ ] `cbpolicyd.conf` shows `enable=1` exactly for the modules you want.
- [ ] Groups `internal_domains` and `internal_ips` contain your real domains and networks.
- [ ] `policyd_ui.py --check` lists the expected tables and the module switches you expect, and reports `Amavis integration: unavailable`. `systemctl status policyd-ui` is **active**.
- [ ] In the console, only the modules you switched off show *module off*, and Amavis shows *not in use*.
- [ ] policyd-ui is reachable only through the SSH tunnel or VPN. Port 8099 isn't open to the internet.
- [ ] fail2ban jail `policyd-ui` is active.
- [ ] A test with the `nc` query (Step 3) returns `action=…`.
- [ ] The old PHP WebUI is removed, and on new servers `zimbra-spell` isn't installed.
- [ ] The audit log `/opt/zimbra/log/policyd-ui.log` is collected by your log monitoring.

---

## Command cheat sheet

| Task | Command (as `zimbra` unless noted) |
|---|---|
| Enable cbpolicyd | `zmprov ms $(zmhostname) +zimbraServiceEnabled cbpolicyd` |
| Disable cbpolicyd | `zmprov ms $(zmhostname) -zimbraServiceEnabled cbpolicyd` |
| Service status / restart | `zmcbpolicydctl status` / `zmcbpolicydctl restart` |
| List all cbpolicyd settings | `zmprov gs $(zmhostname) \| grep -i cbpolicyd` |
| Module on/off | `zmprov ms $(zmhostname) zimbraCBPolicyd<Module>Enabled TRUE\|FALSE` then `zmcbpolicydctl restart` |
| What's actually running | `grep -A1 '^\[' /opt/zimbra/conf/cbpolicyd.conf` |
| Postfix hook present? | `postconf smtpd_recipient_restrictions` |
| Add Postfix hook (only if missing) | `zmprov mcf +zimbraMtaRestriction "check_policy_service inet:127.0.0.1:10031"` |
| Log | `tail -f /opt/zimbra/log/cbpolicyd.log` |
| Log level | `zmprov ms $(zmhostname) zimbraCBPolicydLogLevel 3\|4` then restart |
| policyd-ui check (root) | `sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check` |
| policyd-ui service (root) | `systemctl status\|restart policyd-ui` |
| policyd-ui audit log | `tail -f /opt/zimbra/log/policyd-ui.log` |
