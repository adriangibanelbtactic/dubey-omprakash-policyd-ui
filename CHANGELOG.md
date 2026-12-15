# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]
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
