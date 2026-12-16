# Troubleshooting & FAQ

Start with these two commands. They answer most questions:

```bash
sudo -u zimbra python3 /opt/policyd-ui/policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check
journalctl -u policyd-ui -n 50 --no-pager
```

## Start-up errors

| Message | Cause and fix |
|---|---|
| `Cannot read config file: …` | Wrong path, or the `zimbra` user can't read the file. Fix: `chown root:zimbra` and `chmod 640`. |
| `Config is missing [database] path` | Add the `path =` line under `[database]`. |
| `Config needs at least one admin under [users]` | Add an admin line made with `hash-password`. |
| `User '…': hash must come from 'policyd_ui.py hash-password'` | A plain-text password was pasted. Generate a hash instead. |
| `Invalid user name in [users]` | Use only letters, digits and `. _ @ -` (at most 64 characters). |
| `Database not found: …` | Wrong `path`, cbpolicyd was never initialised, **or cbpolicyd uses MySQL/MariaDB instead of SQLite** (not supported). Check `ls /opt/zimbra/data/cbpolicyd/db/` and `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`. |
| `No '*policies' table found` | The file isn't a cbpolicyd database, or the prefix is unusual. Set `table_prefix` explicitly. |
| `Required table missing: policy_members` | The database is incomplete or uses a different prefix. Check `--check` and `table_prefix`. |
| `OSError: [Errno 98] Address already in use` | Another process uses the port. Change `port` or stop the other process (`ss -ltnp | grep 8099`). |
| `ssl.SSLError` / `PermissionError` on the certificate | The `zimbra` user can't read `tls_cert`/`tls_key`, or they don't match. |
| systemd: `Failed to set up mount namespacing: /opt/zimbra/log/policyd-ui.log: No such file` | The log file must exist before start: `sudo install -o zimbra -g zimbra -m 640 /dev/null /opt/zimbra/log/policyd-ui.log`. |

## Runtime messages

| Message | Cause and fix |
|---|---|
| **Database error: attempt to write a readonly database** | The service user can't write the database **directory** (SQLite needs it for its journal). Fix ownership: `chown -R zimbra:zimbra /opt/zimbra/data/cbpolicyd/db`. Check `ReadWritePaths` in the unit. |
| **Database error: database is locked** | cbpolicyd held a lock for more than 15 s, which is rare. Retry. If it persists, check for stuck processes with `fuser /opt/zimbra/data/cbpolicyd/db/*`. |
| **Invalid or expired form token** | The page was open across a restart or re-login. Reload the page and try again. |
| **Too many failed attempts. Try again later.** | Lockout is active (5 minutes per IP, 15 minutes per user). Wait, or restart the service to clear it. |
| **Your account is read-only.** | You're logged in as a `[viewers]` account. |
| **Policy is still used by: …** | Delete or move the listed rules first, or simply **Disable** the policy. |
| **Group %x is referenced by N policy member(s)** | Edit those policy members first. The group page lists the policies. |
| **Amavis Rules cannot be changed: this feature is not available in the current installation** | amavisd isn't integrated with cbpolicyd, so Amavis rules would have no effect. The banner on the Amavis page lists the reasons found. Normal on Zimbra. If you do run a patched amavisd that includes `amavisd-policyd.pm` from another file, set `amavis = enabled` in `[integration]`. |
| **The X module is switched off in cbpolicyd** (banner) | The module is `enable=0` in `cbpolicyd.conf`. Rules are saved but not enforced until you switch it on with the command shown, as `zimbra`. |
| **Could not confirm that amavisd uses these rules** (note) | `cbpolicyd.conf` or `amavisd.conf` couldn't be read: wrong path in `[integration]`, a non-Zimbra layout, or permissions. `--check` shows which file. Editing stays available. |
| **An entry with that value already exists** | HELO blacklist/whitelist and greylisting whitelist entries, and group names, must be unique. |

## FAQ

**I log in and immediately land back on the login page.**
The browser didn't store the cookie. Usually `cookie_secure = yes` is set while you browse over
plain `http://`. Use `auto`, or enable TLS.

**My change doesn't seem to apply.**
cbpolicyd reads the database as mail flows, so changes normally apply at once. Check that both the
policy and the rule are *active*, that the members match the message, and that a higher-priority
policy with *Stop after this quota* isn't winning. As a last resort, run
`su - zimbra -c "zmcbpolicydctl restart"`.

**I switched a module on, but policyd-ui still shows *module off*.**
policyd-ui reads `/opt/zimbra/conf/cbpolicyd.conf`, which Zimbra regenerates after the `zmprov`
change (zmconfigd, usually within a minute or two, or when cbpolicyd is restarted). Check `grep -A1 '^\[Greylisting\]' /opt/zimbra/conf/cbpolicyd.conf`
(using your module's name): once it shows `enable=1`, reload the page. No restart of policyd-ui is
needed. Run `zmcbpolicydctl restart` so cbpolicyd itself uses the new setting.

**Why is the Amavis page greyed out? Can I enable it?**
Because Zimbra's amavisd doesn't take its settings from cbpolicyd, so saving Amavis rules would
change nothing. Manage spam levels, sender lists and banned files with Zimbra's own settings
instead: see [MODULE-REFERENCE.md › Part 9](MODULE-REFERENCE.md#part-9-amavis-rules-and-why-zimbra-ignores-them).
Switching on `zimbraCBPolicydAmavisEnabled` alone doesn't help: amavisd would also need patching.

**"Est. now" differs from what cbpolicyd enforces.**
It's an estimate based on cbpolicyd's linear decay and the server clock. *Stored* is the exact
database value.

**How do I reset a forgotten admin password?**
Run `hash-password`, replace the line in the config, and `systemctl restart policyd-ui`.

**Can several admins work at once?**
Yes. Writes are serialised and each change is one transaction. The last save wins. Reload before
editing an item someone else may be changing.

**Does policyd-ui have its own database? Does it support MySQL/MariaDB?**
No to both. It edits cbpolicyd's existing **SQLite** database directly; users live in the config file
and sessions in memory. If `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf` shows `DBI:mysql:` or `DBI:Pg:`, policyd-ui can't
manage that installation.

**I changed rules in policyd-ui but cbpolicyd behaves as before, and the DSN shows mysql.**
policyd-ui is editing a leftover SQLite file that cbpolicyd no longer reads. Stop policyd-ui. It
doesn't support that setup.

**Does it work without Zimbra?**
Yes, with any cbpolicyd that uses SQLite. See
[INSTALL.md › Non-Zimbra installations](INSTALL.md#non-zimbra-cbpolicyd-installations).

**Can I put it behind nginx/Apache?**
You can, but there's rarely a reason to. If you do, terminate TLS in the proxy, set
`cookie_secure = yes`, proxy to `127.0.0.1:8099`, and restrict access in the proxy. The login
throttle then sees the proxy's IP, so rely on the per-user limit and proxy-side rate limiting.

**Where are the backups and how do I restore one?**
In `backup_dir`, as `cbpolicyd-YYYYMMDD.sqlitedb`. See
[USER-GUIDE.md › Undo a mistake](USER-GUIDE.md#undo-a-mistake).

**Will a Zimbra upgrade break it?**
It lives outside `/opt/zimbra`, so it isn't overwritten. Run `--check` after a major Zimbra
upgrade in case cbpolicyd's schema changed.
