# Migrating from the PHP WebUI

policyd-ui works on the same database as the PHP "PolicyD Web Administration" WebUI, so
there's no data to migrate. Install it, check it, then remove PHP.

> The PHP WebUI can be configured for MySQL; **policyd-ui works with SQLite only**. If your WebUI's
> `includes/config.php` or `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf` points to MySQL/MariaDB, keep using the PHP WebUI for
> that installation.

## Page mapping

| PHP WebUI menu | PHP page | policyd-ui |
|---|---|---|
| Policies › Main | `policy-main.php` | **Policies › Main** (members are edited on each policy's page) |
| Policies › Groups | `policy-group-main.php` | **Policies › Groups** (members on each group's page) |
| Access Control › Configure | `accesscontrol-main.php` | **Access Control › Configure** |
| HELO/EHLO Checks › Configure | `checkhelo-main.php` | **HELO/EHLO Checks › Configure** |
| HELO/EHLO Checks › Blacklist | `checkhelo-blacklist-main.php` | **HELO/EHLO Checks › Blacklist** |
| HELO/EHLO Checks › Whitelist | `checkhelo-whitelist-main.php` | **HELO/EHLO Checks › Whitelist** |
| SPF Checks › Configure | `checkspf-main.php` | **SPF Checks › Configure** |
| Greylisting › Configure | `greylisting-main.php` | **Greylisting › Configure** |
| Greylisting › Whitelist | `greylisting-whitelist-main.php` | **Greylisting › Whitelist** |
| – | – | **Greylisting › Auto-whitelist / Auto-blacklist** (new) |
| Quotas › Configure | `quotas-main.php` | **Quotas › Configure** (limits on each quota's page) |
| – | – | **Quotas › Usage** (new: live counters + reset) |
| Accounting › Configure | `accounting-main.php` | **Accounting › Configure** |
| – | – | **Accounting › Usage** (new) |
| Amavis Integration › Configure | `amavis-main.php` | **Amavis Integration › Configure** (greyed out and read-only when amavisd doesn't use cbpolicyd, as on Zimbra) |

Unlike the PHP WebUI, policyd-ui also shows which modules are switched off in cbpolicyd (*module off*
tag), so rules that aren't enforced are easy to spot. See
[USER-GUIDE.md › Module status](USER-GUIDE.md#module-status).

Instead of the PHP WebUI's *Action: select action* drop-down, every row has **Edit /
Disable / Delete** buttons, and each list has an **Add** panel underneath.

## Steps

1. **Install policyd-ui** as described in [INSTALL.md](INSTALL.md) (or the Zimbra-specific
   [ZIMBRA-SETUP.md](ZIMBRA-SETUP.md)), including the test against a copy.
2. **Compare.** Open both consoles side by side and check that every page shows the same rows.
3. **Run both for a while** if you like. They edit the same database, so a change in one shows up
   in the other after a page reload.
4. **Retire the PHP WebUI.**
   ```bash
   # where Zimbra's Apache serves it (path may differ in your setup)
   ls -l /opt/zimbra/data/httpd/htdocs/
   sudo rm /opt/zimbra/data/httpd/htdocs/webui        # removes the symlink only
   ```
   Also remove any firewall rule or `.htaccess` you created for port 7780.
5. **Remove PHP entirely (optional, recommended).** Zimbra only runs Apache+PHP for the
   `zimbra-spell` server-side spell checker. Modern browsers spell-check by themselves.
   - **New servers:** answer **N** to `zimbra-spell` in the Zimbra installer.
   - **Existing servers:** the cleanest way is to leave `zimbra-spell` out at the next upgrade or
     migration. If you only want Apache stopped now:
     ```bash
     su - zimbra -c "zmprov ms $(su - zimbra -c zmhostname) -zimbraServiceEnabled spell"
     su - zimbra -c "zmapachectl stop"
     ```

## Rolling back

policyd-ui doesn't change the database schema, so you can go back to the PHP WebUI at any time by
re-creating the symlink. Daily backups are kept in `backup_dir` in case you need to undo a change.

## Moving to a new Zimbra server

The cbpolicyd database moves with Zimbra (`/opt/zimbra/data/cbpolicyd/db`). On the new server:

1. Install policyd-ui, copying `/etc/policyd-ui/policyd-ui.conf` across to keep your users.
2. Run `--check` to confirm the tables.
3. Start the service.

If the new server's IP or private network changed, update `bind` and the firewall rules.
