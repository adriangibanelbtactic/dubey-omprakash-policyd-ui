# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.2.0] - 2026-12-16
### Added
- **Installation check.** policyd-ui reads cbpolicyd's `cbpolicyd.conf` and amavisd's `amavisd.conf`
  (read-only, re-read when they change) to tell which features are really in use on the server.
- **Amavis pages follow the installation.** When amavisd isn't integrated with cbpolicyd (the normal case on
  Zimbra), the Amavis pages explain why, show the existing rules and every available option greyed out,
  and refuse changes. When the integration is detected, they work as before. If the files can't be read,
  a note says so and editing stays available.
- **Module status.** Modules switched off in cbpolicyd get a *module off* tag in the navigation and on the
  dashboard, and a banner with the `zmprov` command to switch them on. Their rules stay editable, so they
  can be prepared before the module is enabled.
- New `[integration]` config section (`cbpolicyd_conf`, `amavisd_conf`, `amavis = auto|enabled|disabled`).
  The Zimbra paths are the defaults, so existing configs need no change.
- `--check` also reports the cbpolicyd module switches and the Amavis integration state.

### Documentation
- New *Module status* section in the user guide, and the `[integration]` reference in CONFIGURATION.md,
  with screenshots `25-amavis-not-in-use.png` and `26-module-off.png`.
- Updated for the installation check: README, INSTALL (hardening notes, upgrading, non-Zimbra paths),
  ZIMBRA-SETUP (module step, final checklist), MODULE-REFERENCE (module switches, Part 9), MIGRATION,
  TROUBLESHOOTING (new messages and FAQ), SECURITY (file reads, server-side lock), ARCHITECTURE and
  CONTRIBUTING (how to reproduce the new screenshots).

## [2.1.1] - 2026-12-15
### Security
- Redirect targets are now rebuilt only from internal page names, module keys and integers. Nothing from
  the request is copied into the `Location` header, which rules out header injection and open redirects by
  construction. (CodeQL *HTTP Response Splitting*)
- The session cookie value is generated in the request handler and validated before use; it never derives
  from login input. (CodeQL *Construction of a cookie using user-supplied input*)
- Header values containing CR/LF/NUL are refused as a last line of defence. The check is a module-level
  function rather than a static method of the request handler, so static analysis no longer mistakes its
  argument for the incoming request.
- CI workflow runs with a read-only token (`permissions: contents: read`). (CodeQL *Workflow does not contain permissions*)

### Changed
- After an action on a filtered *Quotas › Usage* page, the text filter isn't kept in the redirect.

### Documentation
- New **Zimbra setup guide** (`docs/ZIMBRA-SETUP.md`): enable cbpolicyd with the official procedure, verify the
  Postfix hook, choose modules, install policyd-ui, TLS/firewall, retire the PHP WebUI, multi-server, upgrades.
- New **Module reference** (`docs/MODULE-REFERENCE.md`): every module, field, Zimbra switch and restart
  requirement, with worked examples and safe testing.
- The **SQLite-only** limitation is now stated clearly in every document, with a command to check
  cbpolicyd's database backend.

## [2.1.0] - 2026-12-15
### Added
- A look and feel inspired by admin consoles such as Zimbra's: navy top bar, navigation tree with
  icons, breadcrumbs, panel headers, list views and a new sign-in page.
- `--version` option.
- Repository tooling: reference schema, demo database generator, end-to-end `unittest` suite,
  GitHub Actions CI (Python 3.9–3.13), fail2ban filter/jail, full documentation with screenshots.

### Changed
- The read-only role is shown as a **READ-ONLY** badge in the top bar.
- The delete section on detail pages is now a panel.

## [2.0.0] - 2026-12-15
### Added
- Full coverage of the PHP WebUI modules: Access Control, HELO/EHLO checks (configure, blacklist,
  whitelist), SPF checks, Greylisting (configure, whitelist, auto-whitelist, auto-blacklist),
  Accounting (+ usage), Amavis rules (value + inherit/merge/overwrite mode per setting).
- A login page with server-side sessions, sign-out, idle and absolute timeouts.
- Roles: administrators (`[users]`) and read-only viewers (`[viewers]`).
- Per-user lockout in addition to per-IP lockout.
- Schema-driven forms: extra columns in your cbpolicyd build are picked up automatically.
- Filter by policy on every list. A "Used by" section on policies and a "Referenced by" section on
  groups.

### Changed
- HTTP Basic authentication replaced by form login. The config uses `[users]` and `[viewers]`
  instead of `[auth]`.

## [1.0.0] - 2026-12-15
### Added
- First release: policies, members, groups, quotas and limits, access control, quota usage with
  reset, Basic auth, CSRF protection, audit log, daily backup.
