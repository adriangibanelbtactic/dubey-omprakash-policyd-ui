"""
End-to-end tests for policyd-ui. Run from the repository root:

    python3 -m unittest discover -s tests -v

Each run builds a throw-away cbpolicyd database from schema/cbpolicyd-sqlite.sql (demo data),
starts the real HTTP server in-process on a random port and drives it like a browser.
Standard library only.
"""

import configparser
import logging
import http.client
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import policyd_ui  # noqa: E402
import make_demo_db  # noqa: E402

ADMIN = ("admin", "admin password 123")
VIEWER = ("helpdesk", "viewer password 123")


class Client:
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def req(self, path, data=None):
        headers = {"Cookie": self.cookie} if self.cookie else {}
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST" if body is not None else "GET", path, body, headers)
        r = c.getresponse()
        hdrs = r.getheaders()
        text = r.read().decode()
        for k, v in hdrs:
            if k.lower() == "set-cookie":
                tok = v.split(";")[0]
                self.cookie = "" if tok.endswith("=") else tok
        return r.status, dict(hdrs), text

    def login(self, user, pw):
        return self.req("/login", {"username": user, "password": pw, "next": "/"})

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.req("/")[2]).group(1)

    def act(self, op, back="/", **kw):
        d = {"csrf": self.csrf(), "op": op, "back": back}
        d.update({k: str(v) for k, v in kw.items()})
        st, h, _ = self.req("/action", d)
        loc = h.get("Location", "")
        _, _, page = self.req(loc) if loc else (0, {}, "")
        m = re.search(r'<div class="msg[^"]*">(.*?)</div>', page)
        return loc, (m.group(1) if m else "")


class PolicydUITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.disable(logging.CRITICAL)  # expected AUTH FAIL / CSRF warnings would clutter output
        cls.tmp = tempfile.mkdtemp(prefix="policyd-ui-test-")
        cls.db_path = os.path.join(cls.tmp, "cbpolicyd.sqlitedb")
        make_demo_db.build(cls.db_path)
        cls.cbp_conf = os.path.join(cls.tmp, "cbpolicyd.conf")
        cls.amavisd_conf = os.path.join(cls.tmp, "amavisd.conf")
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.optionxform = str
        cfg.read_dict({
            "database": {"path": cls.db_path, "table_prefix": "auto", "backup_dir": os.path.join(cls.tmp, "bk")},
            "session": {"idle_timeout": "1800", "max_lifetime": "43200"},
            "users": {ADMIN[0]: policyd_ui.hash_password(ADMIN[1], 1000)},
            "viewers": {VIEWER[0]: policyd_ui.hash_password(VIEWER[1], 1000)},
            "integration": {"cbpolicyd_conf": cls.cbp_conf, "amavisd_conf": cls.amavisd_conf},
        })
        cls.app = policyd_ui.App(cfg)
        policyd_ui.Handler.app = cls.app
        cls.httpd = policyd_ui.Server(("127.0.0.1", 0), policyd_ui.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.set_integration(amavis=True, hook=True)
        self.app.integ.amavis_mode = "auto"
        self.app.ip_fails.clear()
        self.app.user_fails.clear()
        self.db = sqlite3.connect(self.db_path)
        self.a = Client(self.port)
        st, _, _ = self.a.login(*ADMIN)
        self.assertEqual(st, 303)

    def tearDown(self):
        self.db.close()

    _stamp = [1_000_000_000]

    def write_conf(self, path, text):
        with open(path, "w") as fh:
            fh.write(text)
        self._stamp[0] += 1  # distinct mtime so the cached copy is refreshed
        os.utime(path, ns=(self._stamp[0] * 10 ** 9, self._stamp[0] * 10 ** 9))

    def set_integration(self, amavis=True, hook=True, spf=True):
        """Write Zimbra-style cbpolicyd.conf / amavisd.conf (None = leave the file missing)."""
        for path in (self.cbp_conf, self.amavisd_conf):
            if os.path.exists(path):
                os.remove(path)
        if amavis is not None:
            self.write_conf(self.cbp_conf, (
                "[server]\nmodules=<<EOT\nCore\nAmavis\nEOT\n\n[database]\nDSN=DBI:SQLite:dbname=x\n\n"
                "[AccessControl]\nenable=1\n\n[Amavis]\nenable={} # Disabled by default\n\n"
                "[CheckSPF]\nenable={}\n\n[Quotas]\nenable=1\n").format(int(amavis), int(spf)))
        if hook is not None:
            line = "include_config_files('/opt/cbp/amavisd-policyd.pm');" if hook else \
                "# include_config_files('/opt/cbp/amavisd-policyd.pm');"
            self.write_conf(self.amavisd_conf, "use strict;\n$max_servers = 10;\n{}\n1;\n".format(line))

    def val(self, sql, *params):
        return self.db.execute(sql, params).fetchone()

    # ------------------------------------------------------------------ authentication
    def test_redirects_to_login(self):
        st, h, _ = Client(self.port).req("/list?m=quotas")
        self.assertEqual(st, 303)
        self.assertTrue(h["Location"].startswith("/login?next="))

    def test_bad_login_same_message(self):
        for user in ("admin", "nobody"):
            st, _, b = Client(self.port).login(user, "wrong password")
            self.assertIn("Invalid username or password", b)

    def test_cookie_flags(self):
        c = Client(self.port)
        st, h, _ = c.login(*ADMIN)
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])

    def test_logout_invalidates_session(self):
        c = Client(self.port)
        c.login(*ADMIN)
        stolen = c.cookie
        st, h, _ = c.req("/logout", {"csrf": c.csrf()})
        self.assertEqual(h["Location"], "/login")
        self.assertIn("Max-Age=0", h["Set-Cookie"])
        thief = Client(self.port)
        thief.cookie = stolen
        self.assertEqual(thief.req("/")[0], 303)

    def test_idle_timeout(self):
        old = self.app.idle_timeout
        try:
            self.app.idle_timeout = 1
            c = Client(self.port)
            c.login(*ADMIN)
            self.assertEqual(c.req("/")[0], 200)
            time.sleep(1.6)
            self.assertEqual(c.req("/")[0], 303)
        finally:
            self.app.idle_timeout = old

    def test_ip_lockout(self):
        c = Client(self.port)
        for _ in range(policyd_ui.IP_FAILS):
            c.login("admin", "nope nope")
        st, _, b = c.login(*ADMIN)
        self.assertEqual(st, 429)
        self.assertIn("Too many", b)

    def test_csrf_required(self):
        st, _, _ = self.a.req("/action", {"csrf": "forged", "op": "create", "m": "policies", "f_Name": "x", "f_Priority": "1"})
        self.assertEqual(st, 403)

    def test_viewer_is_read_only(self):
        v = Client(self.port)
        v.login(*VIEWER)
        st, _, b = v.req("/edit?m=quotas&id=3")
        self.assertEqual(st, 200)
        self.assertIn("READ-ONLY", b)
        self.assertNotIn('value="update"', b)
        st, _, _ = v.req("/action", {"csrf": v.csrf(), "op": "delete", "m": "helo_bl", "id": "1", "confirm": "yes"})
        self.assertEqual(st, 403)
        self.assertEqual(self.val("SELECT COUNT(*) FROM checkhelo_blacklist WHERE ID=1")[0], 1)

    # ------------------------------------------------------------------ pages
    def test_all_pages_render(self):
        pages = ["/", "/usage", "/acct-usage", "/edit?m=policies&id=8", "/edit?m=groups&id=1",
                 "/edit?m=quotas&id=3", "/edit?m=amavis&id=1", "/list?m=quotas&policy=7"]
        pages += ["/list?m=" + k for k in ("policies", "groups", "acl", "helo", "helo_bl", "helo_wl", "spf", "grey",
                                           "grey_wl", "grey_awl", "grey_abl", "quotas", "acct", "amavis")]
        for p in pages:
            with self.subTest(page=p):
                st, h, b = self.a.req(p)
                self.assertEqual(st, 200)
                self.assertNotIn("<h1>Error", b)
                self.assertNotIn("Database error", b)
                self.assertIn("Content-Security-Policy", h)

    def test_security_headers(self):
        _, h, _ = self.a.req("/")
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["Cache-Control"], "no-store")

    def test_output_is_escaped(self):
        self.db.execute("INSERT INTO quotas_tracking VALUES (3, 'Sender:<script>x</script>@e.com', ?, 1)", (int(time.time()),))
        self.db.commit()
        _, _, b = self.a.req("/usage")
        self.assertIn("&lt;script&gt;", b)
        self.assertNotIn("<script>", b)

    def test_policy_filter(self):
        _, _, b = self.a.req("/list?m=quotas&policy=9")
        self.assertIn("Quota on all /24s", b)
        self.assertNotIn("VIP daily limit", b)

    # ------------------------------------------------------------------ policies, members, groups
    def test_policy_lifecycle(self):
        loc, msg = self.a.act("create", m="policies", f_Name="New", f_Priority=60, f_Description="d")
        self.assertIn("added", msg)
        pid = int(re.search(r"id=(\d+)", loc).group(1))
        self.a.act("update", m="policies", id=pid, f_Name="New2", f_Priority=61, f_Description="", disabled=1)
        self.assertEqual(self.val("SELECT Name, Priority, Disabled FROM policies WHERE ID=?", pid), ("New2", 61, 1))
        self.a.act("create", m="members", parent_id=pid, f_Source="@x.example", f_Destination="any", f_Comment="")
        mid = self.val("SELECT MAX(ID) FROM policy_members")[0]
        self.a.act("update", m="members", id=mid, f_Source="@y.example", f_Destination="any", f_Comment="", disabled=0)
        self.assertEqual(self.val("SELECT Source, PolicyID FROM policy_members WHERE ID=?", mid), ("@y.example", pid))
        self.a.act("create", m="acl", policy_id=pid, f_Name="blk", f_Verdict="REJECT", f_Data="no", f_Comment="")
        _, msg = self.a.act("delete", m="policies", id=pid, confirm="yes")
        self.assertIn("still used by", msg)
        aid = self.val("SELECT MAX(ID) FROM access_control")[0]
        self.a.act("delete", m="acl", id=aid, confirm="yes")
        _, msg = self.a.act("delete", m="policies", id=pid, confirm="yes")
        self.assertIn("deleted", msg)
        self.assertEqual(self.val("SELECT COUNT(*) FROM policy_members WHERE PolicyID=?", pid)[0], 0)

    def test_delete_needs_confirmation(self):
        _, msg = self.a.act("delete", m="helo_bl", id=1)
        self.assertIn("sure", msg)

    def test_group_protection_and_cascade(self):
        _, msg = self.a.act("delete", m="groups", id=1, confirm="yes")
        self.assertIn("referenced by", msg)
        _, msg = self.a.act("update", m="groups", id=1, f_Name="renamed", f_Comment="", disabled=0)
        self.assertIn("Cannot rename", msg)
        _, msg = self.a.act("create", m="groups", f_Name="bad name!")
        self.assertIn("invalid format", msg)
        loc, _ = self.a.act("create", m="groups", f_Name="tmpgroup")
        gid = int(re.search(r"id=(\d+)", loc).group(1))
        self.a.act("create", m="gmembers", parent_id=gid, f_Member="a@example.com", f_Comment="")
        _, msg = self.a.act("delete", m="groups", id=gid, confirm="yes")
        self.assertIn("deleted", msg)
        self.assertEqual(self.val("SELECT COUNT(*) FROM policy_group_members WHERE PolicyGroupID=?", gid)[0], 0)

    # ------------------------------------------------------------------ modules
    def test_helo_tristate_and_unique(self):
        _, msg = self.a.act("create", m="helo", policy_id=6, f_Name="t", f_UseBlacklist="1", f_BlacklistPeriod="",
                            f_UseHRP="", f_HRPPeriod="3600", f_HRPLimit="10", f_RejectInvalid="1", f_RejectIP="0",
                            f_RejectUnresolvable="", f_Comment="")
        self.assertIn("added", msg)
        row = self.val("SELECT UseBlacklist, BlacklistPeriod, UseHRP, HRPPeriod, RejectIP, RejectUnresolvable FROM checkhelo "
                       "WHERE Name='t'")
        self.assertEqual(row, (1, None, None, 3600, 0, None))
        _, msg = self.a.act("create", m="helo_bl", f_Helo="localhost", f_Comment="")
        self.assertIn("already exists", msg)
        _, msg = self.a.act("create", m="helo_bl", f_Helo="has space", f_Comment="")
        self.assertIn("invalid format", msg)

    def test_toggle(self):
        before = self.val("SELECT Disabled FROM checkhelo_whitelist WHERE ID=1")[0]
        self.a.act("toggle", m="helo_wl", id=1)
        self.assertNotEqual(self.val("SELECT Disabled FROM checkhelo_whitelist WHERE ID=1")[0], before)
        self.a.act("toggle", m="helo_wl", id=1)

    def test_spf_and_greylisting(self):
        _, msg = self.a.act("create", m="spf", policy_id=6, f_Name="spf2", f_UseSPF="1", f_RejectFailedSPF="1",
                            f_AddSPFHeader="", f_Comment="")
        self.assertIn("added", msg)
        _, msg = self.a.act("create", m="grey", policy_id=6, f_Name="g", f_GreylistPeriod="abc", f_Track="SenderIP:/24")
        self.assertIn("whole number", msg)
        _, msg = self.a.act("create", m="grey_awl", f_TrackKey="x")
        self.assertIn("cannot be added", msg)
        _, msg = self.a.act("delete", m="grey_awl", id=1, confirm="yes")
        self.assertIn("deleted", msg)

    def test_quota_limits_usage_reset(self):
        loc, msg = self.a.act("create", m="quotas", policy_id=7, f_Name="Q", f_Track="SASLUsername", f_Period="3600",
                              f_Verdict="DEFER", f_Data="slow", f_LastQuota="1", f_Comment="")
        self.assertIn("/edit?m=quotas", loc)
        qid = int(re.search(r"id=(\d+)", loc).group(1))
        self.a.act("create", m="limits", parent_id=qid, f_Type="MessageCount", f_CounterLimit="50", f_Comment="")
        lid = self.val("SELECT MAX(ID) FROM quotas_limits")[0]
        self.db.execute("INSERT INTO quotas_tracking VALUES (?, 'SASLUsername:z@example.com', ?, 5)", (lid, int(time.time())))
        self.db.commit()
        self.a.act("update", m="limits", id=lid, f_Type="MessageCount", f_CounterLimit="70", f_Comment="", disabled=0)
        self.assertEqual(self.val("SELECT CounterLimit, QuotasID FROM quotas_limits WHERE ID=?", lid), (70, qid))
        _, msg = self.a.act("delete", m="quotas", id=qid, confirm="yes")
        self.assertIn("deleted", msg)
        self.assertEqual(self.val("SELECT COUNT(*) FROM quotas_tracking WHERE QuotasLimitsID=?", lid)[0], 0)
        _, msg = self.a.act("quota_reset", id=3, trackkey="Sender:alice@example.com", confirm="yes")
        self.assertIn("reset", msg)
        _, msg = self.a.act("create", m="quotas", policy_id=7, f_Name="Q", f_Track="Nonsense", f_Period="1", f_Verdict="REJECT")
        self.assertIn("invalid format", msg)

    def test_accounting(self):
        _, msg = self.a.act("create", m="acct", policy_id=7, f_Name="A", f_Track="Sender:user@domain", f_AccountingPeriod="1",
                            f_MessageCountLimit="1000", f_MessageCumulativeSizeLimit="", f_Verdict="REJECT", f_Data="x",
                            f_LastAccounting="0", f_Comment="")
        self.assertIn("added", msg)
        _, msg = self.a.act("create", m="acct", policy_id=7, f_Name="A", f_Track="Sender:user@domain", f_AccountingPeriod="7")
        self.assertIn("invalid choice", msg)
        row = self.val("SELECT AccountingID, TrackKey, PeriodKey FROM accounting_tracking LIMIT 1")
        _, msg = self.a.act("acct_reset", id=row[0], trackkey=row[1], periodkey=row[2], confirm="yes")
        self.assertIn("reset", msg)

    def test_amavis_modes(self):
        loc, _ = self.a.act("create", m="amavis", policy_id=6, f_Name="inbound amavis")
        amid = int(re.search(r"id=(\d+)", loc).group(1))
        _, _, page = self.a.req("/edit?m=amavis&id={}".format(amid))
        d = {n: "" for n in re.findall(r'name="((?:f|m)_[^"]+)"', page)}
        d.update({"policy_id": 6, "f_Name": "inbound amavis", "disabled": 0, "f_spam_kill_level": "12.5", "m_spam_kill_level": "2",
                  "f_bypass_virus_checks": "0", "m_bypass_virus_checks": "2", "f_banned_files": "exe\nscr", "m_banned_files": "1"})
        _, msg = self.a.act("update", m="amavis", id=amid, **d)
        self.assertIn("saved", msg)
        self.assertEqual(self.val("SELECT spam_kill_level, spam_kill_level_m, bypass_virus_checks, banned_files, banned_files_m, "
                                  "spam_tag_level FROM amavis_rules WHERE ID=?", amid), (12.5, 2, 0, "exe\nscr", 1, None))
        d["m_spam_kill_level"] = "9"
        _, msg = self.a.act("update", m="amavis", id=amid, **d)
        self.assertIn("invalid mode", msg)

    def test_input_validation(self):
        _, msg = self.a.act("create", m="policies", f_Name="", f_Priority=1)
        self.assertIn("required", msg)
        _, msg = self.a.act("create", m="policies", f_Name="a\x01b", f_Priority=1)
        self.assertIn("control characters", msg)
        _, msg = self.a.act("create", m="acl", policy_id=99999, f_Name="x", f_Verdict="REJECT")
        self.assertIn("does not exist", msg)
        _, msg = self.a.act("create", m="quotas", policy_id=7, f_Name="x", f_Track="SASLUsername", f_Period="1", f_Verdict="reject")
        self.assertIn("Verdict", msg)

    def test_no_open_redirect(self):
        loc, _ = self.a.act("create", back="https://evil.example/", m="helo_bl", f_Helo="evil.test", f_Comment="")
        self.assertTrue(loc.startswith("/"))

    def test_no_header_injection_in_redirects(self):
        # CR/LF smuggled into "next" (login) and "back" (actions) must come back percent-encoded
        c = Client(self.port)
        st, h, _ = c.req("/login", {"username": ADMIN[0], "password": ADMIN[1],
                                     "next": "/list?m=quotas&x=%0d%0aSet-Cookie:%20evil=1"})
        self.assertEqual(st, 303)
        self.assertNotIn("\r", h["Location"])
        self.assertNotIn("\n", h["Location"])
        self.assertNotIn("evil=1", h.get("Set-Cookie", ""))
        loc, _ = self.a.act("toggle", back="/list?m=helo_bl&y=a\r\nX-Injected: 1", m="helo_bl", id=3)
        self.a.act("toggle", m="helo_bl", id=3)
        self.assertNotIn("\n", loc)
        self.assertNotIn("\r", loc)
        self.assertRaises(ValueError, policyd_ui.header_value, "a\r\nb")

    def test_redirect_targets_are_rebuilt(self):
        sp = policyd_ui.safe_path
        self.assertEqual(sp("/edit?m=quotas&id=7"), "/edit?m=quotas&id=7")
        self.assertEqual(sp("/list?m=quotas&policy=11"), "/list?m=quotas&policy=11")
        self.assertEqual(sp("/list?m=nope&id=x"), "/list")
        self.assertEqual(sp("/usage?q=alice&quota=3"), "/usage?quota=3")
        self.assertEqual(sp("https://evil.example/"), "/")
        self.assertEqual(sp("//evil.example/list"), "/")
        self.assertEqual(sp("/not-a-page"), "/")
        self.assertEqual(sp("/list?m=quotas&id=1%0d%0aX:%201"), "/list?m=quotas")

    # ------------------------------------------------------------------ installation checks
    def amavis_id(self):
        return self.val("SELECT MIN(ID) FROM amavis_rules")[0]

    def test_amavis_unavailable_is_greyed_and_locked(self):
        self.set_integration(amavis=False, hook=False)
        self.assertEqual(self.app.integ.amavis_status()[0], "unavailable")
        _, _, page = self.a.req("/list?m=amavis")
        self.assertIn("not available in this installation", page)
        self.assertIn('<fieldset disabled class="greyed"', page)
        self.assertNotIn('name="op" value="create"', page)
        self.assertIn("not in use", page)  # nav tag
        rid = self.amavis_id()
        _, _, page = self.a.req("/edit?m=amavis&id={}".format(rid))
        self.assertIn('<fieldset disabled class="greyed"', page)
        self.assertNotIn('name="op" value="update"', page)
        self.assertNotIn("<h2>Delete</h2>", page)
        # the server refuses changes even if a form is forged
        n = self.val("SELECT COUNT(*) FROM amavis_rules")[0]
        for op, kw in (("create", dict(policy_id=6, f_Name="x")), ("toggle", dict(id=rid)),
                       ("delete", dict(id=rid, confirm="yes")), ("update", dict(id=rid, policy_id=6, f_Name="y"))):
            _, msg = self.a.act(op, m="amavis", **kw)
            self.assertIn("not available in the current installation", msg)
        self.assertEqual(self.val("SELECT COUNT(*) FROM amavis_rules")[0], n)

    def test_amavis_needs_both_module_and_hook(self):
        self.set_integration(amavis=True, hook=False)
        state, reasons = self.app.integ.amavis_status()
        self.assertEqual(state, "unavailable")
        self.assertTrue(any("amavisd-policyd.pm" in r for r in reasons))
        self.set_integration(amavis=False, hook=True)
        state, reasons = self.app.integ.amavis_status()
        self.assertEqual(state, "unavailable")
        self.assertTrue(any("enable=0" in r for r in reasons))

    def test_amavis_active_is_editable(self):
        self.set_integration(amavis=True, hook=True)
        self.assertEqual(self.app.integ.amavis_status()[0], "active")
        _, _, page = self.a.req("/list?m=amavis")
        self.assertNotIn("not available in this installation", page)
        self.assertIn('name="op" value="create"', page)
        loc, msg = self.a.act("create", m="amavis", policy_id=6, f_Name="active check")
        self.assertIn("added", msg)
        rid = int(re.search(r"id=(\d+)", loc).group(1))
        _, msg = self.a.act("delete", m="amavis", id=rid, confirm="yes")
        self.assertIn("deleted", msg)

    def test_amavis_unknown_stays_editable(self):
        self.set_integration(amavis=None, hook=None)
        self.assertEqual(self.app.integ.amavis_status()[0], "unknown")
        _, _, page = self.a.req("/list?m=amavis")
        self.assertIn("Could not confirm", page)
        self.assertIn('name="op" value="create"', page)

    def test_amavis_override(self):
        self.set_integration(amavis=None, hook=None)
        self.app.integ.amavis_mode = "disabled"
        self.assertEqual(self.app.integ.amavis_status()[0], "unavailable")
        self.app.integ.amavis_mode = "enabled"
        self.assertEqual(self.app.integ.amavis_status()[0], "active")

    def test_module_off_banner_keeps_editing(self):
        self.set_integration(spf=False)
        _, _, page = self.a.req("/list?m=spf")
        self.assertIn("stored but not enforced", page)
        self.assertIn("zimbraCBPolicydCheckSPFEnabled TRUE", page)
        self.assertIn("module off", page)
        self.assertIn('name="op" value="create"', page)
        _, _, page = self.a.req("/list?m=quotas")
        self.assertFalse("stored but not enforced" in page)

    def test_viewer_sees_amavis_notice(self):
        self.set_integration(amavis=False, hook=False)
        c = Client(self.port)
        c.login(*VIEWER)
        _, _, page = c.req("/list?m=amavis")
        self.assertIn("not available in this installation", page)
        self.assertNotIn("<fieldset", page)

    def test_daily_backup_created(self):
        self.a.act("toggle", m="helo_bl", id=2)
        self.a.act("toggle", m="helo_bl", id=2)
        files = os.listdir(os.path.join(self.tmp, "bk"))
        self.assertTrue(any(f.startswith("cbpolicyd-") for f in files))


if __name__ == "__main__":
    unittest.main()
