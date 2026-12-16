# Contributing

Thanks for helping! policyd-ui runs on production mail servers, so the bar is *small,
readable, tested*.

## Ground rules

1. **Standard library only.** No pip dependencies, ever. That's a core feature.
2. **One file.** The application stays in `policyd_ui.py`.
3. **No JavaScript.** Pages must work with the strict CSP (`default-src 'none'`).
4. **Escape everything.** Any value from the database or the request goes through `esc()`.
5. **Bound parameters only.** Never format a value into SQL. Table and column names come only from
   `MODULE_SPECS` or from SQLite's schema.
6. **Every change needs a test** in `tests/test_policyd_ui.py`.
7. **Python 3.9 compatible.** No `match`, no `X | Y` type unions, no 3.10+ standard-library APIs.

## Development setup

```bash
git clone https://github.com/dubey-omprakash/policyd-ui.git && cd policyd-ui
python3 scripts/make_demo_db.py demo/cbpolicyd.sqlitedb --config demo/policyd-ui.conf
python3 policyd_ui.py --config demo/policyd-ui.conf --verbose
# http://127.0.0.1:8099/   admin / demo-admin-pass
```

`demo/` is git-ignored. Never commit real databases, configs or logs.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The suite builds a throw-away database from `schema/cbpolicyd-sqlite.sql`, starts the real server
on a random port and exercises every page, every action and the security controls. CI runs it on
Python 3.9–3.13.

## Database back-ends

policyd-ui supports **SQLite only**, through the standard-library `sqlite3` module. Contributions adding
MySQL/MariaDB/PostgreSQL are welcome **only as an optional extra**: the driver must be imported lazily,
the SQLite path must keep working with zero dependencies, and CI must still pass without the driver
installed.

## Adding support for another cbpolicyd table

See [docs/ARCHITECTURE.md › Extending policyd-ui](docs/ARCHITECTURE.md#extending-policyd-ui).

## Updating screenshots

Screenshots in `docs/screenshots/` come from the demo database at a 1360×860 viewport. If you
change the UI, regenerate the affected images, for example with Playwright, and keep the same
file names.

Screenshots 01–24 are taken **without** `[integration]` files (so no module tags appear).
`25-amavis-not-in-use.png` (full page) and `26-module-off.png` are taken with a Zimbra-style
`/opt/zimbra/conf/cbpolicyd.conf` where AccessControl, CheckSPF and Quotas are `enable=1` and the
other modules `enable=0`, and an `amavisd.conf` without the cbpolicyd hook. Use the Zimbra paths so
the banners in the screenshots show what an admin will really see.

## Pull request checklist

- [ ] Tests pass locally (`python3 -m unittest discover -s tests`)
- [ ] New behaviour is covered by a test
- [ ] Docs updated (README / docs/*.md / CHANGELOG.md under "Unreleased")
- [ ] No new dependencies, no JavaScript, no external assets
- [ ] No real hostnames, IPs, addresses or credentials in code, tests or screenshots
- [ ] Docs updated: [CHANGELOG.md](CHANGELOG.md) `[Unreleased]`, plus every guide that describes the behaviour you changed
