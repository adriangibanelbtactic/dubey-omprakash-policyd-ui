# Security design

policyd-ui controls who may send mail through your server, so it's built to be hard to misuse.
This document covers the threat model, every security control, and a hardening checklist.

- [Threat model](#threat-model)
- [Controls](#controls)
- [Deployment checklist](#deployment-checklist)
- [Known limitations](#known-limitations)
- [Reporting a vulnerability](#reporting-a-vulnerability)

## Threat model

| Asset | Why it matters |
|---|---|
| cbpolicyd database | An attacker who can edit it can lift sending limits, whitelist themselves past greylisting, or block legitimate mail. |
| Admin credentials | Lead to the above. |
| The mail server itself | policyd-ui runs on it, so a code-execution bug would be serious. |

| Threat | Mitigation |
|---|---|
| Exposure to the internet | Binds to `127.0.0.1` by default. Docs require an SSH tunnel or VPN plus a firewall allow-list. |
| Password guessing | PBKDF2 hashes, per-IP and per-user lockout, fail2ban integration, the same error for unknown user and wrong password. |
| Session theft | Random 256-bit tokens kept server-side, `HttpOnly`, `SameSite=Strict`, `Secure` with TLS, idle and absolute timeouts, logout destroys the session on the server. |
| Cross-site request forgery | Per-session CSRF token checked in constant time on every POST. `SameSite=Strict`. Changes are only accepted via POST. |
| Cross-site scripting | Every value HTML-escaped on output. No JavaScript at all. CSP `default-src 'none'`. |
| Clickjacking | `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`. |
| SQL injection | All values are bound parameters. Table and column names come only from the module registry or from SQLite's own schema, and are checked against `[A-Za-z0-9_]`. |
| Open redirect | Redirect targets must be one of the app's own pages. |
| Privilege misuse by helpdesk | Viewer role: the server refuses every change with HTTP 403. |
| Accidental damage | Confirmation on deletes, referential checks (policies and groups in use can't be deleted), validation, a daily backup before the first change. |
| Compromise of the process | Hardened systemd unit: runs as `zimbra`, read-only filesystem except the cbpolicyd data directory and its log, no capabilities, `NoNewPrivileges`, restricted address families, `MemoryDenyWriteExecute`. |
| Supply-chain attacks | No third-party dependencies at all, only the Python standard library. |

## Controls

### Authentication
- Login form at `/login`. Credentials are sent once by POST and never stored in the browser.
- Passwords are stored as `pbkdf2_sha256$310000$<salt>$<hash>` (16-byte random salt). They are
  verified in constant time. An unknown user name runs a dummy hash so its timing matches a known
  one.
- Lockout: **5 failures per IP in 5 minutes** or **10 failures per user name in 15 minutes**.
  While locked, even the correct password is refused (HTTP 429).
- Every failure is logged as `AUTH FAIL ip=… user=…` for fail2ban.

![Failed login](screenshots/24-login-error.png)

### Sessions
- 256-bit random token from `secrets.token_urlsafe(32)`, held only in server memory.
- Cookie `policydui_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, plus `Secure` when TLS is
  on (`cookie_secure`).
- Idle timeout (default 30 minutes) and maximum lifetime (default 12 hours).
- **Sign out** deletes the session on the server and clears the cookie. A copied cookie is useless
  afterwards.
- A restart invalidates every session.

### Authorisation
- Two roles: **admin** (`[users]`) and **viewer** (`[viewers]`).
- Viewers get pages without forms, and `/action` returns 403 for them regardless of what is
  submitted. Each attempt is logged as `DENIED`.
- When the Amavis integration isn't available, its forms are rendered disabled **and** `/action`
  refuses every change to Amavis rules, so a forged form can't write them either.

### Request handling
- Every change goes through `POST /action` and needs the session's CSRF token.
- Request bodies are limited to 256 KB.
- Input validation: required fields, length limits, integer/number ranges, allowed choices,
  formats (verdicts, track specifications, group names, no spaces in HELO/whitelist entries), and
  rejection of control characters.
- Referenced policies and parent rows must exist.

### Output
- Every value is escaped with `html.escape(..., quote=True)`.
- Response headers:
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`.

### Data safety
- Every change runs in a single SQLite transaction, serialised by a lock.
- A daily backup (SQLite online backup API) is taken before the first change of each day.
- Deleting a policy is refused while any module row references it. Deleting or renaming a group
  is refused while a policy member references it.
- Deleting a quota, limit or accounting rule also removes its child rows and counters, so no
  orphaned rows are left behind.

### Reading the installation
- `cbpolicyd.conf` and `amavisd.conf` are opened **read-only**, at the paths set by the admin in
  `[integration]`, never from request data. At most 2 MB of each is read.
- Only the `enable=` lines and whether an uncommented line mentions `policyd` are used. Nothing else
  from these files (such as a database password in a MySQL DSN) is stored, logged or displayed;
  pages show only the file paths and the module names.

### Audit
- Logins, logouts, failures, lockouts, CSRF failures, denied viewer actions and every change are
  logged with user, IP and submitted data. Passwords and CSRF tokens are never logged.

## Deployment checklist

- [ ] Keep `bind = 127.0.0.1` and use an SSH tunnel, **or** bind to a private IP with TLS and a
      firewall/security-group rule that allows only VPN/office ranges.
- [ ] Never expose the port to `0.0.0.0/0`.
- [ ] Use long, unique passwords (at least 12 characters, enforced by `hash-password`). Give each
      admin their own account.
- [ ] Use `[viewers]` for helpdesk and monitoring staff.
- [ ] Set the config file to `640 root:zimbra`.
- [ ] Install the systemd unit unchanged (it contains the hardening).
- [ ] Enable the fail2ban jail in `contrib/fail2ban`.
- [ ] Keep `backup_dir` set, and ship the audit log to your log server/SIEM.
- [ ] Remove the old PHP WebUI and, on new servers, don't install `zimbra-spell`, so no PHP is
      left (see [MIGRATION.md](MIGRATION.md)).
- [ ] Restart policyd-ui after Zimbra renews its TLS certificate.

## Known limitations

- **SQLite only.** policyd-ui has no database of its own and manages only cbpolicyd SQLite databases.
  Running it against a leftover SQLite file while cbpolicyd uses MySQL would let admins edit rules that
  aren't enforced. Check `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`.
- **No two-factor authentication.** Compensate with SSH/VPN access, which can have its own MFA.
- **Users and passwords live in a file.** There's no LDAP/SSO integration.
- **Sessions are in memory.** A restart signs everyone out (deliberately).
- **Lockout is per IP and per user name, in memory.** A distributed attack across many IPs is
  slowed only by the per-user limit. Keep the console off the internet.
- **Single process.** Designed for a handful of admins, not as a public service.

## Reporting a vulnerability

See [../SECURITY.md](../SECURITY.md).
