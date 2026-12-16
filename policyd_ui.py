#!/usr/bin/env python3
"""
policyd-ui 2 - a dependency-free web UI for cbpolicyd (PolicyD v2 / Cluebringer) as bundled
with Zimbra. A full replacement for the PHP "PolicyD Web Administration" WebUI.

Modules (each appears only if its tables exist in the database):
  Policies (main, members, groups, group members), Access Control,
  HELO/EHLO checks (configure, blacklist, whitelist), SPF checks,
  Greylisting (configure, whitelist, auto-whitelist, auto-blacklist),
  Quotas (+ limits, live usage with reset), Accounting (+ usage with reset),
  Amavis integration (rules with inherit/merge/overwrite per setting).

* Python 3.9+ standard library only. No PHP, no Apache, no pip packages.
* Login page with server-side sessions, logout, idle + absolute timeouts.
* Two roles: admins (read/write) and viewers (read-only), defined in the config file.
* Login throttling per IP and per user, CSRF token per session, strict security headers,
  no JavaScript, audit log, automatic daily database backup before the first change.

Usage:
  policyd_ui.py hash-password                                    # make a password hash
  policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf --check # verify DB and modules
  policyd_ui.py --config /etc/policyd-ui/policyd-ui.conf         # run the server
"""

import argparse
import base64
import configparser
import datetime
import getpass
import hashlib
import hmac
import html
import http.cookies
import http.server
import logging
import os
import re
import secrets
import socketserver
import sqlite3
import ssl
import sys
import threading
import time
import urllib.parse

VERSION = "2.1.1"
MAX_BODY = 256 * 1024
PBKDF2_ITERATIONS = 310000
IP_FAILS, IP_WINDOW = 5, 300          # 5 failures per IP in 5 minutes -> locked for the window
USER_FAILS, USER_WINDOW = 10, 900     # 10 failures per username in 15 minutes
COOKIE = "policydui_session"
USER_RX = r"[A-Za-z0-9._@\-]{1,64}"

log = logging.getLogger("policyd-ui")


# =========================================================================== helpers

def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def hash_password(password, iterations=PBKDF2_ITERATIONS):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password, stored):
    try:
        algo, iterations, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 base64.b64decode(salt_b64), int(iterations))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except Exception:
        return False


DUMMY_HASH = hash_password(secrets.token_hex(8), 1000)


def human_period(seconds):
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return ""
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= size and s % size == 0:
            return "{}{}".format(s // size, unit)
    return "{}s".format(s)


def fmt_ts(ts):
    try:
        return datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OSError):
        return ""


def estimate_counter(counter, last_update, period, limit, now=None):
    """cbpolicyd decays a quota counter linearly by `limit` over `period`."""
    now = now or time.time()
    try:
        counter, period, limit = float(counter or 0), float(period or 0), float(limit or 0)
        elapsed = max(0.0, now - float(last_update or 0))
    except (TypeError, ValueError):
        return 0.0
    if period <= 0:
        return counter
    return max(0.0, counter - (elapsed / period) * limit)


# ======================================================================== validation

class Invalid(ValueError):
    pass


CTRL_SINGLE = re.compile(r"[\x00-\x1f\x7f]")
CTRL_MULTI = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def v_text(f, key, maxlen, required=False, multiline=False, label=None):
    label = label or key
    s = (f.get(key) or "").strip()
    if required and not s:
        raise Invalid("{} is required".format(label))
    if len(s) > maxlen:
        raise Invalid("{} is too long (max {} characters)".format(label, maxlen))
    if (CTRL_MULTI if multiline else CTRL_SINGLE).search(s):
        raise Invalid("{} contains control characters".format(label))
    return s if s else None


def v_int(raw, lo, hi, label):
    raw = (raw or "").strip()
    if not re.fullmatch(r"-?\d{1,18}", raw):
        raise Invalid("{} must be a whole number".format(label))
    n = int(raw)
    if n < lo or n > hi:
        raise Invalid("{} must be between {} and {}".format(label, lo, hi))
    return n


def v_id(f, key="id"):
    return v_int(f.get(key), 1, 2 ** 62, key)


VERDICT_RX = r"[A-Z][A-Z_]{0,31}"
TRACK_RX = r"(Sender|SenderIP|Recipient|SASLUsername|Policy)(:.{0,200})?"
NOSPACE_RX = r"\S{1,512}"
GROUP_RX = r"[A-Za-z0-9_.\-]{1,255}"

QUOTA_VERDICTS = ["REJECT", "DEFER", "HOLD", "DISCARD", "FILTER"]
ACL_VERDICTS = ["REJECT", "DEFER", "HOLD", "DISCARD", "FILTER", "REDIRECT", "OK"]
TRACK_HINTS = ["Sender:user@domain", "Sender:@domain", "SASLUsername", "SenderIP:/32",
               "SenderIP:/24", "Recipient:user@domain", "Recipient:@domain", "Policy"]
LIMIT_TYPES = ["MessageCount", "MessageCumulativeSize"]


# ================================================================== fields & modules

class Field:
    """One editable column. kinds: text textarea int intnull floatnull bool tri select."""

    def __init__(self, name, label=None, kind="text", required=False, maxlen=255, lo=0, hi=10 ** 15,
                 options=None, rx=None, rx_hint="", default=None, datalist=None, help=""):
        self.name, self.label, self.kind = name, label or name, kind
        self.required, self.maxlen, self.lo, self.hi = required, maxlen, lo, hi
        self.options, self.rx, self.rx_hint = options, rx, rx_hint
        self.default, self.datalist, self.help = default, datalist, help
        self.mode_col = None  # amavis-style "<col>_m" companion (0 inherit, 1 merge, 2 overwrite)

    # ---- parsing (form -> db value)
    def parse(self, f):
        key, k, lab = "f_" + self.name, self.kind, self.label
        if k in ("text", "textarea"):
            s = v_text(f, key, self.maxlen, self.required, k == "textarea", lab)
            if s is not None and self.rx and not re.fullmatch(self.rx, s):
                raise Invalid("{} has an invalid format{}".format(lab, (" - " + self.rx_hint) if self.rx_hint else ""))
            return s
        raw = (f.get(key) or "").strip()
        if k == "int":
            return v_int(raw, self.lo, self.hi, lab)
        if k == "intnull":
            return None if raw == "" else v_int(raw, self.lo, self.hi, lab)
        if k == "floatnull":
            if raw == "":
                return None
            try:
                val = float(raw)
            except ValueError:
                raise Invalid("{} must be a number".format(lab))
            if not (-1e9 < val < 1e9):
                raise Invalid("{} is out of range".format(lab))
            return val
        if k == "bool":
            return 1 if raw == "1" else 0
        if k == "tri":
            if raw not in ("", "0", "1"):
                raise Invalid("{}: invalid choice".format(lab))
            return None if raw == "" else int(raw)
        if k == "select":
            for val, _ in self.options:
                if str(val) == raw:
                    return val
            raise Invalid("{}: invalid choice".format(lab))
        raise Invalid("Unsupported field type")

    def parse_mode(self, f):
        raw = (f.get("m_" + self.name) or "0").strip()
        if raw not in ("0", "1", "2"):
            raise Invalid("{}: invalid mode".format(self.label))
        return int(raw)

    # ---- display
    def show(self, value):
        k = self.kind
        if k == "tri":
            return "inherit" if value is None else ("yes" if str(value) not in ("0", "") else "no")
        if k == "bool":
            return "yes" if value not in (None, 0, "0", "") else "no"
        if k == "select":
            for val, txt in self.options:
                if str(val) == str(value):
                    return txt
        return "" if value is None else str(value)

    # ---- form widget
    def widget(self, value, prefix="f_", pair=False):
        name = prefix + self.name
        k = self.kind
        v = "" if value is None else value
        if k == "textarea":
            return '<textarea name="{}" maxlength="{}"{}>{}</textarea>'.format(
                esc(name), self.maxlen, " required" if self.required else "", esc(v))
        if k in ("bool", "tri", "select"):
            if k == "bool":
                opts, cur = [("1", "yes"), ("0", "no")], "1" if v not in ("", 0, "0", None) else "0"
            elif k == "tri":
                opts, cur = [("", "(not set)" if pair else "inherit"), ("1", "yes"), ("0", "no")], "" if value is None else str(int(value))
            else:
                opts, cur = self.options, str(v)
            return '<select name="{}">{}</select>'.format(esc(name), "".join(
                '<option value="{}"{}>{}</option>'.format(esc(o), " selected" if str(o) == cur else "", esc(t))
                for o, t in opts))
        typ = "number" if k == "int" else "text"
        extra = ""
        if k in ("intnull", "floatnull"):
            extra = ' inputmode="decimal" placeholder="inherit / empty"'
        dl = ""
        if self.datalist:
            dl_id = "dl-{}-{}".format(self.name, secrets.token_hex(3))
            extra += ' list="{}"'.format(dl_id)
            dl = '<datalist id="{}">{}</datalist>'.format(
                dl_id, "".join('<option value="{}">'.format(esc(x)) for x in self.datalist))
        return '<input type="{}" name="{}" value="{}" maxlength="{}"{}{}>{}'.format(
            typ, esc(name), esc(v), self.maxlen, " required" if self.required else "", extra, dl)

    def render(self, row, admin=True):
        value = row[self.name] if row is not None and self.name in row.keys() else self.default
        help_html = '<span class="hint">{}</span>'.format(esc(self.help)) if self.help else ""
        if not admin:
            return '<label>{}<span class="ro">{}</span></label>'.format(esc(self.label), esc(self.show(value)))
        if self.mode_col:
            mode = row[self.mode_col] if row is not None and self.mode_col in row.keys() else 0
            sel = '<select name="m_{}" class="mode">{}</select>'.format(esc(self.name), "".join(
                '<option value="{}"{}>{}</option>'.format(o, " selected" if str(o) == str(mode or 0) else "", t)
                for o, t in ((0, "inherit"), (1, "merge"), (2, "overwrite"))))
            return '<label class="pair">{}<span class="pairrow">{}{}</span>{}</label>'.format(
                esc(self.label), sel, self.widget(value, pair=True), help_html)
        return "<label>{}{}{}</label>".format(esc(self.label), self.widget(value), help_html)


def F(*a, **kw):
    return Field(*a, **kw)


COMMENT = F("Comment", kind="textarea", maxlen=1024)


class Module:
    def __init__(self, key, title, table, fields=(), list_cols=(), has_policy=False, parent=None, fk=None,
                 menu=None, editable=True, order="ID", auto_extra=False, help="", ts_cols=(), item="item"):
        self.key, self.title, self.table = key, title, table
        self.decl_fields = list(fields)
        self.list_cols = list(list_cols)
        self.has_policy, self.parent, self.fk = has_policy, parent, fk
        self.menu, self.editable, self.order = menu, editable, order
        self.auto_extra, self.help, self.ts_cols, self.item = auto_extra, help, set(ts_cols), item
        # filled from the live schema
        self.present = False
        self.columns = []
        self.has_disabled = False
        self.fields = []

    def bind(self, cols):
        """cols: list of (name, declared_type) from PRAGMA table_info."""
        self.present = True
        self.columns = [c for c, _ in cols]
        colset = set(self.columns)
        self.has_disabled = "Disabled" in colset
        self.fields = [fd for fd in self.decl_fields if fd.name in colset]
        known = {fd.name for fd in self.fields} | {"ID", "PolicyID", "Disabled"} | ({self.fk} if self.fk else set())
        if self.auto_extra:
            for c, typ in cols:
                if c in known or (c.endswith("_m") and c[:-2] in colset):
                    continue
                t = (typ or "").upper()
                if "INT" in t and c not in ("Comment",):
                    kind = "tri" if "SMALLINT" in t else "intnull"
                elif any(x in t for x in ("FLOAT", "REAL", "DOUBLE", "NUMERIC", "DECIMAL")):
                    kind = "floatnull"
                elif "TEXT" in t:
                    kind = "textarea"
                else:
                    kind = "text"
                fd = Field(c, c.replace("_", " ").capitalize(), kind, maxlen=4096 if kind == "textarea" else 255)
                if c + "_m" in colset:
                    fd.mode_col = c + "_m"
                self.fields.append(fd)
            # keep Comment last
            self.fields.sort(key=lambda fd: fd.name == "Comment")
        for fd in self.fields:
            if fd.name + "_m" in colset and not fd.mode_col and self.auto_extra:
                fd.mode_col = fd.name + "_m"

    def field(self, name):
        for fd in self.fields:
            if fd.name == name:
                return fd
        return None


GREY_INT = dict(kind="intnull", lo=0, hi=10 ** 12)

MODULE_SPECS = [
    Module("policies", "Policies", "policies", item="policy", order="Priority, Name",
           menu=("Policies", "Main"),
           fields=[F("Name", required=True), F("Priority", kind="int", lo=0, hi=65535, default=50,
                                                help="Lower runs first"),
                   F("Description", kind="textarea", maxlen=1024)],
           list_cols=["Name", "Priority", "Description"]),
    Module("members", "Members", "policy_members", parent="policies", fk="PolicyID", item="member",
           fields=[F("Source", kind="textarea", maxlen=4096, default="any",
                     help="any, %group, !%group, @domain, user@domain, IP/CIDR - comma separated"),
                   F("Destination", kind="textarea", maxlen=4096, default="any"), COMMENT],
           list_cols=["Source", "Destination", "Comment"]),
    Module("groups", "Policy Groups", "policy_groups", item="group", order="Name", menu=("Policies", "Groups"),
           fields=[F("Name", required=True, rx=GROUP_RX, rx_hint="letters, digits, _ . - (used as %name)"), COMMENT],
           list_cols=["Name", "Comment"]),
    Module("gmembers", "Group members", "policy_group_members", parent="groups", fk="PolicyGroupID",
           item="group member", order="Member",
           fields=[F("Member", required=True, help="IP/CIDR, @domain or user@domain"), COMMENT],
           list_cols=["Member", "Comment"]),
    Module("acl", "Access Control", "access_control", has_policy=True, item="rule", menu=("Access Control", "Configure"),
           fields=[F("Name", required=True), F("Verdict", required=True, rx=VERDICT_RX, rx_hint="uppercase, e.g. REJECT",
                                               default="REJECT", datalist=ACL_VERDICTS),
                   F("Data", kind="textarea", maxlen=1024, help="Message returned / data for the verdict"), COMMENT],
           list_cols=["Name", "Verdict", "Data"]),
    Module("helo", "HELO/EHLO Checks", "checkhelo", has_policy=True, item="HELO check", menu=("HELO/EHLO Checks", "Configure"),
           fields=[F("Name", required=True),
                   F("UseBlacklist", "Use blacklist", "tri"), F("BlacklistPeriod", "Blacklist period (s)", **GREY_INT),
                   F("UseHRP", "Use HELO randomization prevention", "tri"), F("HRPPeriod", "HRP period (s)", **GREY_INT),
                   F("HRPLimit", "HRP limit", **GREY_INT),
                   F("RejectInvalid", "Reject invalid HELO", "tri"), F("RejectIP", "Reject IP as HELO", "tri"),
                   F("RejectUnresolvable", "Reject unresolvable HELO", "tri"), COMMENT],
           list_cols=["Name"], auto_extra=True),
    Module("helo_bl", "HELO/EHLO Blacklist", "checkhelo_blacklist", item="entry", order="Helo",
           menu=("HELO/EHLO Checks", "Blacklist"),
           fields=[F("Helo", "HELO/EHLO", required=True, rx=NOSPACE_RX, rx_hint="no spaces"), COMMENT],
           list_cols=["Helo", "Comment"]),
    Module("helo_wl", "HELO/EHLO Whitelist", "checkhelo_whitelist", item="entry", order="Source",
           menu=("HELO/EHLO Checks", "Whitelist"),
           fields=[F("Source", required=True, rx=NOSPACE_RX, rx_hint="e.g. SenderIP:192.0.2.10 or SenderIP:192.0.2.0/24",
                     default="SenderIP:"), COMMENT],
           list_cols=["Source", "Comment"]),
    Module("spf", "SPF Checks", "checkspf", has_policy=True, item="SPF check", menu=("SPF Checks", "Configure"),
           fields=[F("Name", required=True), F("UseSPF", "Use SPF", "tri"),
                   F("RejectFailedSPF", "Reject failed SPF", "tri"), F("AddSPFHeader", "Add SPF header", "tri"), COMMENT],
           list_cols=["Name", "UseSPF", "RejectFailedSPF"], auto_extra=True),
    Module("grey", "Greylisting", "greylisting", has_policy=True, item="greylisting check",
           menu=("Greylisting", "Configure"),
           fields=[F("Name", required=True), F("UseGreylisting", "Use greylisting", "tri"),
                   F("GreylistPeriod", "Greylist period (s)", **GREY_INT),
                   F("Track", required=True, rx=TRACK_RX, rx_hint="e.g. SenderIP:/24", default="SenderIP:/24",
                     datalist=["SenderIP:/24", "SenderIP:/32"]),
                   F("GreylistAuthValidity", "Auth validity (s)", **GREY_INT),
                   F("GreylistUnAuthValidity", "Unauth validity (s)", **GREY_INT),
                   F("UseAutoWhitelist", "Use auto-whitelist", "tri"), F("AutoWhitelistPeriod", "AWL period (s)", **GREY_INT),
                   F("AutoWhitelistCount", "AWL count", **GREY_INT), F("AutoWhitelistPercentage", "AWL %", **GREY_INT),
                   F("UseAutoBlacklist", "Use auto-blacklist", "tri"), F("AutoBlacklistPeriod", "ABL period (s)", **GREY_INT),
                   F("AutoBlacklistCount", "ABL count", **GREY_INT), F("AutoBlacklistPercentage", "ABL %", **GREY_INT),
                   COMMENT],
           list_cols=["Name", "UseGreylisting", "Track"], auto_extra=True),
    Module("grey_wl", "Greylisting Whitelist", "greylisting_whitelist", item="entry", order="Source",
           menu=("Greylisting", "Whitelist"),
           fields=[F("Source", required=True, rx=NOSPACE_RX, rx_hint="no spaces, e.g. SenderIP:192.0.2.10",
                     default="SenderIP:"), COMMENT],
           list_cols=["Source", "Comment"]),
    Module("grey_awl", "Greylisting Auto-Whitelist", "greylisting_autowhitelist", item="entry", editable=False,
           order="LastSeen DESC", menu=("Greylisting", "Auto-whitelist"), ts_cols=("Added", "LastSeen"),
           list_cols=["TrackKey", "Added", "LastSeen", "Comment"],
           help="Entries learned automatically. Delete one to make that sender go through greylisting again."),
    Module("grey_abl", "Greylisting Auto-Blacklist", "greylisting_autoblacklist", item="entry", editable=False,
           order="Added DESC", menu=("Greylisting", "Auto-blacklist"), ts_cols=("Added", "LastSeen"),
           list_cols=["TrackKey", "Added", "Comment"],
           help="Entries learned automatically. Delete one to unblock that sender."),
    Module("quotas", "Quotas", "quotas", has_policy=True, item="quota", menu=("Quotas", "Configure"),
           fields=[F("Name", required=True),
                   F("Track", required=True, rx=TRACK_RX, rx_hint="e.g. Sender:user@domain, SASLUsername, SenderIP:/24",
                     default="Sender:user@domain", datalist=TRACK_HINTS),
                   F("Period", "Period (s)", "int", lo=1, hi=10 ** 9, default=86400),
                   F("Verdict", required=True, rx=VERDICT_RX, rx_hint="uppercase, e.g. REJECT", default="REJECT",
                     datalist=QUOTA_VERDICTS),
                   F("Data", "Message", kind="textarea", maxlen=1024,
                     default="Sorry, Your outgoing sending limit has exceeded."),
                   F("LastQuota", "Stop after this quota", "bool", default=0), COMMENT],
           list_cols=["Name", "Track", "Period", "Verdict", "Data"]),
    Module("limits", "Limits", "quotas_limits", parent="quotas", fk="QuotasID", item="limit",
           fields=[F("Type", required=True, rx=r"[A-Za-z][A-Za-z0-9]{0,63}", default="MessageCount", datalist=LIMIT_TYPES),
                   F("CounterLimit", "Limit", "int", lo=0, hi=10 ** 15, default=100,
                     help="Messages, or bytes for MessageCumulativeSize"), COMMENT],
           list_cols=["Type", "CounterLimit", "Comment"]),
    Module("acct", "Accounting", "accounting", has_policy=True, item="accounting rule", menu=("Accounting", "Configure"),
           fields=[F("Name", required=True),
                   F("Track", required=True, rx=TRACK_RX, rx_hint="e.g. Sender:user@domain", default="Sender:user@domain",
                     datalist=TRACK_HINTS),
                   F("AccountingPeriod", "Period", "select", options=[(0, "Daily"), (1, "Weekly"), (2, "Monthly")], default=0),
                   F("MessageCountLimit", "Count limit", **GREY_INT),
                   F("MessageCumulativeSizeLimit", "Cumulative size limit (KB)", **GREY_INT),
                   F("Verdict", rx=VERDICT_RX, rx_hint="uppercase, e.g. REJECT", datalist=QUOTA_VERDICTS),
                   F("Data", kind="textarea", maxlen=1024),
                   F("LastAccounting", "Stop after this rule", "bool", default=0), COMMENT],
           list_cols=["Name", "Track", "AccountingPeriod", "MessageCountLimit", "MessageCumulativeSizeLimit", "Verdict", "Data"],
           auto_extra=True),
    Module("amavis", "Amavis Rules", "amavis_rules", has_policy=True, item="Amavis rule",
           menu=("Amavis Integration", "Configure"), fields=[F("Name", required=True)],
           list_cols=["Name"], auto_extra=True,
           help="Each setting has a mode: inherit (use the value from a lower-priority policy), "
                "merge (lists only) or overwrite (use the value given here)."),
]

USAGE_PAGES = [("Quotas", "Usage", "/usage"), ("Accounting", "Usage", "/acct-usage")]


# ===================================================================== integration

# policyd-ui module key -> cbpolicyd module section ([Name] in cbpolicyd.conf, zimbraCBPolicyd<Name>Enabled in Zimbra)
MODULE_SECTIONS = {
    "acl": "AccessControl", "helo": "CheckHelo", "helo_bl": "CheckHelo", "helo_wl": "CheckHelo",
    "spf": "CheckSPF", "grey": "Greylisting", "grey_wl": "Greylisting", "grey_awl": "Greylisting",
    "grey_abl": "Greylisting", "quotas": "Quotas", "limits": "Quotas", "acct": "Accounting", "amavis": "Amavis",
}


class Integration:
    """Reads cbpolicyd.conf and amavisd.conf (read-only) to tell which modules are really in use.

    Every answer is True, False or None (None = could not check, e.g. not a Zimbra server)."""

    def __init__(self, cfg):
        sec = "integration"
        self.cbp_path = cfg.get(sec, "cbpolicyd_conf", fallback="/opt/zimbra/conf/cbpolicyd.conf").strip()
        self.amavisd_path = cfg.get(sec, "amavisd_conf", fallback="/opt/zimbra/conf/amavisd.conf").strip()
        self.amavis_mode = cfg.get(sec, "amavis", fallback="auto").strip().lower()
        if self.amavis_mode not in ("auto", "enabled", "disabled"):
            raise SystemExit("[integration] amavis must be auto, enabled or disabled")
        self._cache = {}
        self._lock = threading.Lock()

    def _read(self, path):
        """File text, re-read only when it changes; None if unset or unreadable."""
        if not path:
            return None
        try:
            st = os.stat(path)
            with self._lock:
                hit = self._cache.get(path)
                if hit and hit[0] == (st.st_mtime_ns, st.st_size):
                    return hit[1]
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(2 * 1024 * 1024)
            with self._lock:
                self._cache[path] = ((st.st_mtime_ns, st.st_size), text)
            return text
        except OSError:
            return None

    def module_switches(self):
        """{section: True/False} from the 'enable=' lines of cbpolicyd.conf, or {} if unreadable."""
        text = self._read(self.cbp_path)
        out, section = {}, None
        for line in (text or "").splitlines():
            m = re.match(r"\s*\[([A-Za-z]+)\]", line)
            if m:
                section = m.group(1)
                continue
            m = re.match(r"\s*enable\s*=\s*([01])\b", line)
            if m and section:
                out[section] = m.group(1) == "1"
        return out

    def module_enabled(self, key):
        section = MODULE_SECTIONS.get(key)
        return self.module_switches().get(section) if section else None

    def amavis_hooked(self):
        """True if amavisd.conf (outside comments) includes cbpolicyd's amavisd-policyd.pm hook."""
        text = self._read(self.amavisd_path)
        if text is None:
            return None
        return any("policyd" in line.split("#", 1)[0].lower() for line in text.splitlines())

    def amavis_status(self):
        """(state, reasons): state is 'active', 'unavailable' or 'unknown'."""
        if self.amavis_mode == "enabled":
            return "active", ["Forced on with 'amavis = enabled' in policyd-ui.conf."]
        if self.amavis_mode == "disabled":
            return "unavailable", ["Turned off with 'amavis = disabled' in policyd-ui.conf."]
        mod, hook, reasons = self.module_enabled("amavis"), self.amavis_hooked(), []
        if mod is False:
            reasons.append("The Amavis module is switched off in cbpolicyd ({}: [Amavis] enable=0).".format(self.cbp_path))
        if hook is False:
            reasons.append("amavisd is not set up to ask cbpolicyd for its settings ({} does not include "
                           "amavisd-policyd.pm).".format(self.amavisd_path))
        if reasons:
            return "unavailable", reasons
        if mod and hook:
            return "active", ["cbpolicyd has the Amavis module on and amavisd includes the cbpolicyd hook."]
        if mod is None:
            reasons.append("Could not read {}.".format(self.cbp_path or "cbpolicyd.conf (path not set)"))
        if hook is None:
            reasons.append("Could not read {}.".format(self.amavisd_path or "amavisd.conf (path not set)"))
        return "unknown", reasons


# ============================================================================= app

class Session:
    __slots__ = ("token", "user", "role", "csrf", "created", "last", "flash")

    def __init__(self, user, role, token):
        self.token = token
        self.user, self.role = user, role
        self.csrf = secrets.token_urlsafe(32)
        self.created = self.last = time.time()
        self.flash = ""


class App:
    def __init__(self, cfg):
        self.db_path = cfg.get("database", "path")
        self.prefix_cfg = cfg.get("database", "table_prefix", fallback="auto").strip()
        self.backup_dir = cfg.get("database", "backup_dir", fallback="").strip()
        self.backup_keep = cfg.getint("database", "backup_keep", fallback=14)
        self.idle_timeout = cfg.getint("session", "idle_timeout", fallback=1800)
        self.max_lifetime = cfg.getint("session", "max_lifetime", fallback=43200)
        self.users = {}  # name -> (hash, role)
        for section, role in (("users", "admin"), ("viewers", "viewer")):
            if cfg.has_section(section):
                for name, h in cfg.items(section):
                    if not re.fullmatch(USER_RX, name):
                        raise SystemExit("Invalid user name in [{}]: {!r}".format(section, name))
                    if not h.startswith("pbkdf2_sha256$"):
                        raise SystemExit("User {!r}: hash must come from 'policyd_ui.py hash-password'".format(name))
                    self.users[name] = (h, role)
        if not any(r == "admin" for _, r in self.users.values()):
            raise SystemExit("Config needs at least one admin under [users]")
        self.write_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.sessions = {}
        self.ip_fails, self.user_fails = {}, {}
        self.last_backup_day = None
        self.modules = {m.key: m for m in MODULE_SPECS}
        self.integ = Integration(cfg)
        self.prefix = ""
        self.tables = set()
        self.load_schema()

    # ------------------------------------------------------------------ database
    def connect(self):
        con = sqlite3.connect(self.db_path, timeout=15)
        con.row_factory = sqlite3.Row
        return con

    def load_schema(self):
        if not os.path.exists(self.db_path):
            raise SystemExit("Database not found: {}".format(self.db_path))
        con = self.connect()
        try:
            names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            if self.prefix_cfg.lower() == "auto":
                cands = [n for n in names if n.endswith("policies")]
                if not cands:
                    raise SystemExit("No '*policies' table found - is this a cbpolicyd database?")
                prefix = min(cands, key=len)[: -len("policies")]
            else:
                prefix = self.prefix_cfg
            if not re.fullmatch(r"[A-Za-z0-9_]*", prefix):
                raise SystemExit("Unsafe table prefix: {!r}".format(prefix))
            self.prefix = prefix
            self.tables = {n for n in names if re.fullmatch(r"[A-Za-z0-9_]+", n)}
            for m in self.modules.values():
                tbl = self.t(m.table)
                if tbl in self.tables:
                    cols = [(r[1], r[2]) for r in con.execute('PRAGMA table_info("{}")'.format(tbl))]
                    m.bind(cols)
        finally:
            con.close()
        for core in ("policies", "policy_members", "policy_groups", "policy_group_members"):
            if not self.modules[{"policies": "policies", "policy_members": "members", "policy_groups": "groups",
                                 "policy_group_members": "gmembers"}[core]].present:
                raise SystemExit("Required table missing: {}".format(self.t(core)))

    def t(self, name):
        return self.prefix + name

    def has(self, name):
        return self.t(name) in self.tables

    def locked(self, m):
        """True when a module's rules must not be edited here because they cannot take effect.
        Only Amavis is locked: the other modules can be switched on later with one zmprov command."""
        return m.key == "amavis" and self.integ.amavis_status()[0] == "unavailable"

    def mod(self, key):
        m = self.modules.get(key or "")
        if not m or not m.present:
            raise Invalid("Unknown or unavailable module")
        return m

    def query(self, sql, params=()):
        con = self.connect()
        try:
            return con.execute(sql, params).fetchall()
        finally:
            con.close()

    def one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def write(self, statements):
        con = self.connect()
        try:
            with con:
                last = None
                for sql, params in statements:
                    last = con.execute(sql, params).lastrowid
                return last
        finally:
            con.close()

    def maybe_backup(self):
        if not self.backup_dir:
            return
        today = datetime.date.today().strftime("%Y%m%d")
        if self.last_backup_day == today:
            return
        os.makedirs(self.backup_dir, mode=0o750, exist_ok=True)
        dest = os.path.join(self.backup_dir, "cbpolicyd-{}.sqlitedb".format(today))
        if not os.path.exists(dest):
            src, dst = self.connect(), sqlite3.connect(dest)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
            os.chmod(dest, 0o640)
            log.info("BACKUP created %s", dest)
        backups = sorted(f for f in os.listdir(self.backup_dir) if re.fullmatch(r"cbpolicyd-\d{8}\.sqlitedb", f))
        if self.backup_keep > 0:
            for old in backups[:-self.backup_keep]:
                os.remove(os.path.join(self.backup_dir, old))
        self.last_backup_day = today

    def policies(self):
        return self.query("SELECT ID, Name, Disabled FROM {} ORDER BY Priority, Name".format(self.t("policies")))

    def policy_names(self):
        return {r["ID"]: r["Name"] for r in self.policies()}

    def policy_users(self, pid):
        """[(module, row)] of everything except members that references this policy."""
        out = []
        for m in self.modules.values():
            if m.present and m.has_policy and "PolicyID" in m.columns:
                name_col = "Name" if "Name" in m.columns else "ID"
                for r in self.query('SELECT ID, "{}" AS label FROM "{}" WHERE PolicyID=?'.format(name_col, self.t(m.table)), (pid,)):
                    out.append((m, r))
        known = {self.t(m.table) for m in self.modules.values()}
        for tbl in sorted(self.tables - known):
            cols = [r[1] for r in self.query('PRAGMA table_info("{}")'.format(tbl))]
            if "PolicyID" in cols:
                n = self.one('SELECT COUNT(*) AS n FROM "{}" WHERE PolicyID=?'.format(tbl), (pid,))["n"]
                if n:
                    out.append((None, {"ID": 0, "label": "{} row(s) in {}".format(n, tbl)}))
        return out

    def group_references(self, name):
        rx = re.compile(r"(^|[,\s!])%" + re.escape(name) + r"($|[,\s])")
        rows = self.query("SELECT PolicyID, Source, Destination FROM {}".format(self.t("policy_members")))
        return [r["PolicyID"] for r in rows if rx.search(r["Source"] or "") or rx.search(r["Destination"] or "")]

    # ------------------------------------------------------------------ sessions & login
    def _throttled(self, table, key, limit, window):
        rec = table.get(key)
        if not rec:
            return False
        if time.time() - rec[1] > window:
            del table[key]
            return False
        return rec[0] >= limit

    def login_blocked(self, ip, user):
        with self.state_lock:
            return self._throttled(self.ip_fails, ip, IP_FAILS, IP_WINDOW) or \
                (user and self._throttled(self.user_fails, user, USER_FAILS, USER_WINDOW))

    def login(self, ip, user, password, token):
        if self.login_blocked(ip, user):
            log.warning("LOGIN BLOCKED ip=%s user=%s", ip, user[:64])
            return None, "Too many failed attempts. Try again later."
        entry = self.users.get(user)
        ok = verify_password(password, entry[0] if entry else DUMMY_HASH) and entry is not None
        if not ok:
            with self.state_lock:
                for table, key in ((self.ip_fails, ip), (self.user_fails, user)):
                    rec = table.setdefault(key, [0, time.time()])
                    rec[0] += 1
            log.warning("AUTH FAIL ip=%s user=%s", ip, user[:64])
            return None, "Invalid username or password."
        s = Session(user, entry[1], token)
        with self.state_lock:
            self.ip_fails.pop(ip, None)
            self.user_fails.pop(user, None)
            self.sessions[s.token] = s
        log.info("LOGIN user=%s role=%s ip=%s", user, s.role, ip)
        return s, ""

    def session(self, token):
        if not token:
            return None
        now = time.time()
        with self.state_lock:
            for k in [k for k, v in self.sessions.items()
                      if now - v.last > self.idle_timeout or now - v.created > self.max_lifetime]:
                del self.sessions[k]
            s = self.sessions.get(token)
            if s:
                s.last = now
            return s

    def logout(self, token):
        with self.state_lock:
            return self.sessions.pop(token, None)


# ============================================================================ HTML

CSS = """
:root{--navy:#0b3a63;--navy2:#13548f;--blue:#1a6fb8;--blue-d:#135a97;--sel:#d6e8f8;--hover:#eaf3fc;--line:#c9d4df;
--line2:#e3e9ef;--bg:#e9eef3;--panel:#fff;--txt:#1f2a36;--mut:#6a7787;--ok:#2d7a3a;--bad:#a83232;--warn:#c98a12}
*{box-sizing:border-box}
body{font:13px/1.45 "Helvetica Neue",Helvetica,Arial,sans-serif;margin:0;color:var(--txt);background:var(--bg)}
a{color:var(--blue)}a:hover{color:var(--blue-d)}
/* top bar */
.topbar{height:44px;display:flex;align-items:center;gap:14px;padding:0 16px;color:#fff;
 background:linear-gradient(180deg,var(--navy2) 0%,var(--navy) 100%);border-bottom:1px solid #072a49;box-shadow:0 1px 3px rgba(0,0,0,.25)}
.brand{display:flex;align-items:center;gap:9px;font-size:15px;font-weight:600;letter-spacing:.2px;color:#fff;text-decoration:none}
.brand .logo{width:26px;height:26px;border-radius:5px;background:#fff;color:var(--navy);display:grid;place-items:center;font-weight:800;font-size:13px}
.brand small{font-weight:400;color:#a9c4de;font-size:12px}
.topbar .sp{margin-left:auto;display:flex;gap:10px;align-items:center;font-size:12px;color:#cfe0f1}
.user{display:flex;align-items:center;gap:6px}.user .av{width:24px;height:24px;border-radius:50%;background:#2f78bb;display:grid;place-items:center;font-weight:700;color:#fff;font-size:11px;text-transform:uppercase}
.role{background:#f3c74f;color:#3b2a00;border-radius:3px;padding:0 6px;font-size:11px;font-weight:700}
.topbar button{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.35);color:#fff;padding:3px 11px;font-size:12px}
.topbar button:hover{background:rgba(255,255,255,.18)}
/* toolbar / breadcrumb */
.toolbar{height:34px;display:flex;align-items:center;padding:0 16px;background:linear-gradient(#fbfcfd,#eef2f6);border-bottom:1px solid var(--line);font-size:12px;color:var(--mut)}
.toolbar a{color:var(--blue);text-decoration:none}.toolbar .sep{margin:0 7px;color:#9aa8b6}.toolbar b{color:var(--txt);font-weight:600}
.wrap{display:flex;min-height:calc(100vh - 78px)}
/* navigation tree */
nav{width:228px;flex:none;background:#f5f8fb;border-right:1px solid var(--line);padding:8px 0 30px;font-size:13px}
nav .navhead{font-size:11px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.06em;padding:8px 14px 4px}
nav .grp{display:flex;align-items:center;gap:7px;padding:7px 14px 3px;font-weight:700;color:#1d3c5c}
nav .grp svg,nav a.home svg{flex:none;color:var(--blue)}
nav a{display:flex;align-items:center;gap:7px;padding:4px 14px 4px 37px;color:#2b4561;text-decoration:none;border-left:3px solid transparent}
nav a.home{padding-left:14px;font-weight:700;color:#1d3c5c}
nav a:hover{background:var(--hover)}
nav a.cur{background:var(--sel);border-left-color:var(--blue);color:#0d3a63;font-weight:600}
/* content */
main{flex:1;min-width:0;padding:16px 20px 50px}
.pagehead{display:flex;align-items:center;gap:12px;margin:0 0 12px}
h1{font-size:19px;font-weight:600;margin:0;color:#0d2c4b}
h2{font-size:13px;font-weight:700;margin:18px 0 0;padding:7px 10px;color:#1d3c5c;background:linear-gradient(#f7f9fb,#e9eef3);
 border:1px solid var(--line);border-bottom:none;border-radius:3px 3px 0 0}
h2+table,h2+.card,h2+ul,h2+p{margin-top:0;border-top-left-radius:0;border-top-right-radius:0}
h2+p,h2+ul{background:#fff;border:1px solid var(--line);padding:10px 12px;margin-bottom:10px}
h2+ul{padding-left:30px}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);margin:6px 0 12px;border-radius:3px}
th,td{padding:6px 9px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line2)}
th{background:linear-gradient(#fafbfc,#edf1f5);font-weight:600;font-size:12px;color:#36506b;border-bottom:1px solid var(--line);white-space:nowrap}
tr:nth-child(even) td{background:#f9fbfd}tr:hover td{background:var(--hover)}
td.num{text-align:right;font-variant-numeric:tabular-nums}td.act{white-space:nowrap;text-align:right;width:1%}
tr.off td{color:#8995a3}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700;letter-spacing:.02em}
.on-b{background:#e1f2e4;color:var(--ok);border:1px solid #b9dfc0}.off-b{background:#f6e4e4;color:var(--bad);border:1px solid #e5bcbc}
.card{background:var(--panel);border:1px solid var(--line);padding:12px 14px;margin:8px 0 12px;border-radius:3px}
form.inline{display:inline;margin:0}form.inline button{margin:0 2px}
form.grid,.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px 14px;align-items:end}
.grid label{display:flex;flex-direction:column;font-size:12px;color:#44586d;gap:3px;font-weight:600}
.grid label .hint{font-weight:400}
.grid label.pair .pairrow{display:flex;gap:4px}.grid label.pair select.mode{width:100px;flex:none;background:#f2f6fa}
.ro{font-size:13px;color:var(--txt);padding:4px 0;font-weight:400}
input,select,textarea{font:inherit;padding:5px 7px;border:1px solid #b8c4d0;border-radius:3px;background:#fff;width:100%;color:var(--txt)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 2px rgba(26,111,184,.18)}
textarea{min-height:32px;resize:vertical}
button,.btn{font:inherit;font-size:12px;padding:4px 12px;border:1px solid var(--blue-d);border-radius:3px;cursor:pointer;
 text-decoration:none;display:inline-block;color:#fff;background:linear-gradient(#2a82cc,#1a6fb8);line-height:1.6}
button:hover,.btn:hover{background:linear-gradient(#1f76c0,#155f9e)}
button.sec,.btn.sec{color:#23405e;border-color:#aebccb;background:linear-gradient(#fff,#e9eef3)}
button.sec:hover,.btn.sec:hover{background:linear-gradient(#f6f9fc,#dde6ef)}
button.danger{border-color:#8f2c2c;background:linear-gradient(#c24848,#a83232)}
.msg{padding:8px 12px;margin:0 0 12px;border:1px solid #a9cbe9;border-left:4px solid var(--blue);background:#eaf4fd;border-radius:3px}
.msg.err{border-color:#e2b4b4;border-left-color:var(--bad);background:#fbeeee}
.msg.warn{border-color:#ecd39b;border-left-color:var(--warn);background:#fdf6e6}
.msg ul{margin:6px 0 4px;padding-left:20px}.msg p{margin:6px 0 0}
fieldset{border:0;padding:0;margin:0;min-width:0}
fieldset.greyed{opacity:.55;cursor:not-allowed}fieldset.greyed *{cursor:not-allowed}
.tag{display:inline-block;margin-left:auto;white-space:nowrap;flex:none;padding:0 6px;border-radius:8px;font-size:10px;font-weight:700;
 background:#eef1f4;color:#7a8794;border:1px solid #d5dce3;text-transform:uppercase;letter-spacing:.03em}
nav a.dim{color:#8995a3}
details{margin:4px 0}summary{cursor:pointer;color:var(--blue);font-size:12px}
details[open]>summary{margin-bottom:6px}
.hint{color:var(--mut);font-size:12px;font-weight:400}.muted{color:#8995a3}
.bar{height:8px;background:#e3e8ee;border-radius:4px;overflow:hidden;min-width:90px}.bar i{display:block;height:100%;background:#3a9a56}
.bar i.warn{background:var(--warn)}.bar i.full{background:#c23b3b}
label.chk{display:inline-flex;gap:3px;align-items:center;font-size:11px;color:var(--bad);font-weight:600}label.chk input{width:auto;margin:0}
code{background:#eef2f6;border:1px solid #dde5ed;padding:0 4px;border-radius:3px;font-size:12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px;margin-bottom:6px}
.tile{background:#fff;border:1px solid var(--line);border-top:3px solid var(--blue);padding:10px 12px;text-decoration:none;color:inherit;border-radius:3px}
.tile b{display:block;font-size:24px;color:#0d2c4b;font-weight:600}.tile:hover{background:var(--hover)}
.footer{margin-top:36px;color:var(--mut);font-size:11px}
/* login */
body.login{background:radial-gradient(ellipse at 30% 20%,#2a75b8 0%,#13548f 35%,#0b3a63 75%,#072a49 100%);min-height:100vh}
.loginbox{width:360px;margin:12vh auto 0;background:#fff;border-radius:6px;box-shadow:0 12px 40px rgba(0,0,0,.35);overflow:hidden}
.loginbox .lh{background:linear-gradient(180deg,var(--navy2),var(--navy));color:#fff;padding:18px 24px;display:flex;gap:11px;align-items:center}
.loginbox .lh .logo{width:34px;height:34px;border-radius:6px;background:#fff;color:var(--navy);display:grid;place-items:center;font-weight:800;font-size:16px}
.loginbox .lh b{display:block;font-size:16px}.loginbox .lh small{color:#a9c4de}
.loginbox form{padding:20px 24px 24px}.loginbox label{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:600;color:#44586d;margin:0 0 13px}
.loginbox input{padding:8px 9px}.loginbox button{width:100%;padding:7px;font-size:13px}
.loginbox .msg{margin:0 0 14px}
.loginfoot{text-align:center;color:#a9c4de;font-size:11px;margin-top:14px}
"""

ICONS = {
    "Home": '<path d="M2 8l6-5 6 5"/><path d="M4 7v6h8V7"/>',
    "Policies": '<path d="M8 1.5l5.5 2v4c0 3.3-2.4 5.9-5.5 7-3.1-1.1-5.5-3.7-5.5-7v-4z"/>',
    "Access Control": '<rect x="3" y="7" width="10" height="7" rx="1"/><path d="M5 7V5a3 3 0 016 0v2"/>',
    "HELO/EHLO Checks": '<path d="M2 3h12v8H6l-3 3v-3H2z"/>',
    "SPF Checks": '<circle cx="8" cy="8" r="6"/><path d="M5 8.2l2 2 4-4"/>',
    "Greylisting": '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>',
    "Quotas": '<path d="M2.5 11a5.5 5.5 0 1111 0"/><path d="M8 11l3-4"/>',
    "Accounting": '<path d="M2 14h12"/><rect x="3" y="8" width="2.5" height="5"/><rect x="6.8" y="5" width="2.5" height="8"/><rect x="10.6" y="2" width="2.5" height="11"/>',
    "Amavis Integration": '<circle cx="8" cy="9" r="3.5"/><path d="M8 5.5V2M4.5 9H1.5M14.5 9h-3M5.5 6.5L3.5 4.5M10.5 6.5l2-2M5.5 11.5l-2 2M10.5 11.5l2 2"/>',
}


def icon(name):
    return ('<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{}</svg>').format(ICONS.get(name, ""))


FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' "
           "fill='%230b3a63'/%3E%3Ctext x='16' y='23' font-size='19' font-family='Arial' font-weight='700' fill='white' "
           "text-anchor='middle'%3EP%3C/text%3E%3C/svg%3E")

SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class View:
    """HTML helpers bound to the current request (session, path)."""

    def __init__(self, app, sess, path):
        self.app, self.sess, self.path = app, sess, path
        self.crumbs = []  # [(label, url_or_None)]

    @property
    def admin(self):
        return self.sess is not None and self.sess.role == "admin"

    def nav(self):
        groups, order = {}, []
        for m in self.app.modules.values():
            if m.present and m.menu:
                g, label = m.menu
                if g not in groups:
                    groups[g] = []
                    order.append(g)
                groups[g].append((label, "/list?m=" + m.key, self.module_tag(m)))
        for g, label, url in USAGE_PAGES:
            if g in groups and ((url == "/usage" and self.app.has("quotas_tracking"))
                                or (url == "/acct-usage" and self.app.has("accounting_tracking"))):
                groups[g].append((label, url, ""))
        cur = self.path
        out = ['<div class="navhead">Configure</div>',
               '<a href="/" class="home {}">{} Home</a>'.format("cur" if cur == "/" else "", icon("Home"))]
        for g in order:
            out.append('<div class="grp">{} {}</div>'.format(icon(g), esc(g)))
            for label, url, tag in groups[g]:
                is_cur = cur == url or cur.startswith(url + "&")
                cls = ("cur " if is_cur else "") + ("dim" if tag else "")
                out.append('<a href="{}" class="{}">{}{}</a>'.format(esc(url), cls.strip(), esc(label), tag))
        return "".join(out)

    def module_tag(self, m):
        """Small nav/tile tag for a module that is not in use on this server ('' when in use or unknown)."""
        if self.app.locked(m):
            return '<span class="tag" title="Not available in this installation">not in use</span>'
        if self.app.integ.module_enabled(m.key) is False:
            return '<span class="tag" title="Module switched off in cbpolicyd">module off</span>'
        return ""

    def writable(self, m):
        return self.admin and not self.app.locked(m)

    def greyed(self, m, row, submit):
        """The edit form with every control disabled: shows what can be set, changes nothing."""
        return ('<fieldset disabled class="greyed" title="Not available in this installation"><div class="grid">{}'
                '<button type="button" disabled>{}</button></div></fieldset>').format(
            self.edit_fields(m, row, widgets=True), esc(submit))

    def layout(self, title, body, nav_path=None):
        if nav_path:
            self.path = nav_path
        flash = ""
        if self.sess and self.sess.flash:
            msg = self.sess.flash
            self.sess.flash = ""
            cls = "msg err" if msg.lower().startswith(("error", "database error")) else "msg"
            flash = '<div class="{}">{}</div>'.format(cls, esc(msg))
        role = "" if self.admin else '<span class="role">READ-ONLY</span>'
        logout = self.form("logout", "", "Sign out", cls="inline", action="/logout")
        crumbs = ['<a href="/">Home</a>'] + [
            ('<a href="{}">{}</a>'.format(esc(u), esc(l)) if u else "<b>{}</b>".format(esc(l))) for l, u in self.crumbs]
        if not self.crumbs:
            crumbs = ["<b>Home</b>"]
        return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>{t} - PolicyD Admin</title><link rel='icon' href='{fav}'><style>{css}</style></head><body>"
                "<div class='topbar'><a class='brand' href='/'><span class='logo'>P</span>PolicyD Admin <small>cbpolicyd web console</small></a>"
                "<span class='sp'>{r}<span class='user'><span class='av'>{ini}</span>{u}</span>{lo}</span></div>"
                "<div class='toolbar'>{crumbs}</div>"
                "<div class='wrap'><nav>{nav}</nav><main>{flash}<div class='pagehead'><h1>{t}</h1></div>{body}"
                "<div class='footer'>policyd-ui {v} &middot; database {db} &middot; table prefix <code>{p}</code></div>"
                "</main></div></body></html>").format(
            t=esc(title), css=CSS, fav=FAVICON, u=esc(self.sess.user), ini=esc(self.sess.user[:1]), r=role, lo=logout,
            crumbs='<span class="sep">&rsaquo;</span>'.join(crumbs), nav=self.nav(), flash=flash, body=body,
            v=VERSION, db=esc(os.path.basename(self.app.db_path)), p=esc(self.app.prefix or "(none)"))

    def form(self, op, inner, submit, cls="grid", btn_cls="", extra=None, action="/action"):
        hidden = {"csrf": self.sess.csrf, "op": op, "back": self.path}
        hidden.update(extra or {})
        h = "".join('<input type="hidden" name="{}" value="{}">'.format(esc(k), esc(v)) for k, v in hidden.items())
        return '<form method="post" action="{}" class="{}">{}{}<button type="submit" class="{}">{}</button></form>'.format(
            action, cls, h, inner, btn_cls, esc(submit))

    def btn(self, op, extra, label, cls="sec", confirm=False):
        inner = '<label class="chk"><input type="checkbox" name="confirm" value="yes" required>sure</label>' if confirm else ""
        return self.form(op, inner, label, cls="inline", btn_cls=cls, extra=extra)

    @staticmethod
    def status(disabled):
        return '<span class="badge off-b">disabled</span>' if disabled else '<span class="badge on-b">active</span>'

    @staticmethod
    def bar(pct):
        pct = max(0.0, min(100.0, pct))
        cls = "full" if pct >= 100 else ("warn" if pct >= 75 else "")
        return '<div class="bar"><i class="{}" style="width:{:.0f}%"></i></div>'.format(cls, pct)

    def policy_select(self, current):
        opts = "".join('<option value="{}"{}>{}{}</option>'.format(
            r["ID"], " selected" if str(r["ID"]) == str(current) else "", esc(r["Name"]),
            " (disabled)" if r["Disabled"] else "") for r in self.app.policies())
        return '<label>Policy<select name="policy_id" required>{}</select></label>'.format(opts)

    def status_select(self, current):
        return '<label>Status<select name="disabled"><option value="0"{}>active</option><option value="1"{}>disabled</option></select></label>'.format(
            "" if current else " selected", " selected" if current else "")

    def cell(self, m, row, col, pnames=None):
        if col == "PolicyID":
            return esc((pnames or {}).get(row["PolicyID"], "#{}".format(row["PolicyID"])))
        val = row[col] if col in row.keys() else None
        if col in m.ts_cols:
            return esc(fmt_ts(val))
        if col == "Period":
            return "{} <span class='hint'>{}</span>".format(esc(val), esc(human_period(val)))
        fd = m.field(col)
        return esc(fd.show(val) if fd else ("" if val is None else val))

    def edit_fields(self, m, row, widgets=None):
        show = self.admin if widgets is None else widgets
        inner = ""
        if m.has_policy:
            inner += self.policy_select(row["PolicyID"] if row is not None else "") if show else \
                '<label>Policy<span class="ro">{}</span></label>'.format(
                    esc(self.app.policy_names().get(row["PolicyID"], "")) if row is not None else "")
        inner += "".join(fd.render(row, show) for fd in m.fields)
        if row is not None and m.has_disabled:
            inner += self.status_select(row["Disabled"]) if show else \
                '<label>Status<span class="ro">{}</span></label>'.format("disabled" if row["Disabled"] else "active")
        return inner


# =========================================================================== pages

def rows_for(app, m, where="", params=()):
    return app.query('SELECT * FROM "{}"{} ORDER BY {}'.format(app.t(m.table), where, m.order), params)


def row_actions(v, m, r, edit_link=True):
    if not v.writable(m):
        return '<a href="/edit?m={}&id={}">View</a>'.format(m.key, r["ID"]) if (edit_link and m.editable) else ""
    out = ""
    if edit_link and m.editable:
        out += '<a class="btn sec" href="/edit?m={}&id={}">Edit</a> '.format(m.key, r["ID"])
    if m.has_disabled and m.editable:
        out += v.btn("toggle", {"m": m.key, "id": r["ID"]}, "Enable" if r["Disabled"] else "Disable")
    out += v.btn("delete", {"m": m.key, "id": r["ID"]}, "Delete", "danger", True)
    return out


def list_table(v, m, rows, pnames=None, edit_link=True, inline_edit=False):
    cols = (["PolicyID"] if m.has_policy else []) + [c for c in m.list_cols if c in m.columns or c == "PolicyID"]
    head = "".join("<th>{}</th>".format(esc("Policy" if c == "PolicyID" else (m.field(c).label if m.field(c) else c)))
                   for c in cols)
    if m.has_disabled:
        head += "<th>Status</th>"
    trs = []
    link_i = 1 if (m.has_policy and len(cols) > 1) else 0
    for r in rows:
        tds = "".join("<td>{}</td>".format(
            ('<a href="/edit?m={}&id={}">{}</a>'.format(m.key, r["ID"], v.cell(m, r, c, pnames) or "(unnamed)")
             if (i == link_i and edit_link and m.editable) else v.cell(m, r, c, pnames))) for i, c in enumerate(cols))
        if m.has_disabled:
            tds += "<td>{}</td>".format(v.status(r["Disabled"]))
        act = row_actions(v, m, r, edit_link)
        if inline_edit and m.editable:
            act += "<details><summary>{}</summary>{}</details>".format(
                "Edit" if v.writable(m) else "Details",
                v.form("update", "<div class='grid'>{}</div>".format(v.edit_fields(m, r)), "Save", cls="",
                       extra={"m": m.key, "id": r["ID"]}) if v.writable(m) else
                "<div class='grid'>{}</div>".format(v.edit_fields(m, r, widgets=False)))
        tds += '<td class="act">{}</td>'.format(act)
        trs.append('<tr class="{}">{}</tr>'.format("off" if (m.has_disabled and r["Disabled"]) else "", tds))
    ncol = len(cols) + (2 if m.has_disabled else 1)
    return "<table><tr>{}<th></th></tr>{}</table>".format(
        head, "".join(trs) or '<tr><td colspan="{}" class="muted">None</td></tr>'.format(ncol))


def add_form(v, m, extra=None, title=None):
    if v.admin and m.editable and v.app.locked(m):
        return "<h2>{}</h2><div class='card'>{}</div>".format(
            esc(title or "Add {}".format(m.item)), v.greyed(m, None, "Add {}".format(m.item)))
    if not (v.admin and m.editable):
        return ""
    return "<h2>{}</h2><div class='card'>{}</div>".format(
        esc(title or "Add {}".format(m.item)),
        v.form("create", v.edit_fields(m, None), "Add {}".format(m.item), extra=dict({"m": m.key}, **(extra or {}))))


ZIMBRA_ATTR = "zimbraCBPolicyd{}Enabled"


def module_banner(app, m):
    """Explain, at the top of a module's pages, when its rules are not (or may not be) in effect."""
    if m.key == "amavis":
        state, reasons = app.integ.amavis_status()
        items = "".join("<li>{}</li>".format(esc(r)) for r in reasons)
        if state == "unavailable":
            return ('<div class="msg warn"><b>Amavis integration is not available in this installation.</b>'
                    '<ul>{}</ul><p>Rules below are shown for reference and cannot be changed here. For them to take '
                    'effect, amavisd must be patched and configured to include cbpolicyd\'s <code>amavisd-policyd.pm</code>, '
                    'and the Amavis module switched on in cbpolicyd. Zimbra\'s bundled amavisd does not support this; '
                    'on Zimbra, set spam levels, sender white/blacklists and blocked attachments with Zimbra\'s own '
                    'settings instead (see docs/MODULE-REFERENCE.md, Part 9).</p></div>').format(items)
        if state == "unknown":
            return ('<div class="msg"><b>Could not confirm that amavisd uses these rules.</b><ul>{}</ul>'
                    '<p>Rules can be edited, but they only take effect if amavisd is integrated with cbpolicyd. '
                    'Set the paths in the <code>[integration]</code> section of policyd-ui.conf to check '
                    'automatically.</p></div>').format(items)
        return ""
    if app.integ.module_enabled(m.key) is False:
        sec = MODULE_SECTIONS[m.key]
        return ('<div class="msg warn"><b>The {sec} module is switched off in cbpolicyd</b>, so these rules are '
                'stored but not enforced. You can still prepare them here. To switch it on in Zimbra:'
                '<p><code>zmprov ms $(zmhostname) {attr} TRUE &amp;&amp; zmcbpolicydctl restart</code></p></div>').format(
            sec=esc(sec), attr=esc(ZIMBRA_ATTR.format(sec)))
    return ""


def page_home(app, v, qs):
    tiles = []
    for m in app.modules.values():
        if not (m.present and m.menu):
            continue
        tbl = app.t(m.table)
        total = app.one('SELECT COUNT(*) AS n FROM "{}"'.format(tbl))["n"]
        active = app.one('SELECT COUNT(*) AS n FROM "{}" WHERE Disabled=0'.format(tbl))["n"] if m.has_disabled else total
        tiles.append('<a class="tile" href="/list?m={}"><span class="hint">{} &rsaquo; {}</span><b>{}</b>'
                     '<span class="hint">{} active</span> {}</a>'.format(m.key, esc(m.menu[0]), esc(m.menu[1]), total,
                                                                         active, v.module_tag(m)))
    body = "<div class='tiles'>{}</div>".format("".join(tiles))
    if app.has("quotas_tracking") and app.modules["quotas"].present and app.modules["limits"].present:
        body += "<h2>Top quota usage</h2>" + usage_table(app, v, "", 10) + '<p><a href="/usage">All tracked senders &rarr;</a></p>'
    return "Dashboard", body


def page_list(app, v, qs):
    m = app.mod(qs.get("m", [""])[0])
    if m.parent:
        raise Invalid("This module is managed from its parent page")
    pnames = app.policy_names() if m.has_policy else None
    where, params = "", ()
    pol = qs.get("policy", [""])[0]
    if m.has_policy and re.fullmatch(r"\d{1,18}", pol or ""):
        where, params = " WHERE PolicyID=?", (int(pol),)
    body = module_banner(app, m)
    body += "<p class='hint'>{}</p>".format(esc(m.help)) if m.help else ""
    if m.has_policy:
        opts = '<option value="">All policies</option>' + "".join(
            '<option value="{}"{}>{}</option>'.format(k, " selected" if str(k) == pol else "", esc(n))
            for k, n in pnames.items())
        body += ('<form method="get" action="/list" class="grid" style="max-width:520px"><input type="hidden" name="m" value="{}">'
                 '<label>Filter by policy<select name="policy">{}</select></label><button type="submit" class="sec">Filter</button></form>').format(
            esc(m.key), opts)
    body += list_table(v, m, rows_for(app, m, where, params), pnames)
    if m.key == "amavis" and v.writable(m):
        body += "<p class='hint'>Amavis rules have many settings - add one with a name and policy, then edit it.</p>"
    body += add_form(v, m)
    v.crumbs = [(m.menu[0], None), (m.menu[1], None)] if m.menu else [(m.title, None)]
    return m.title, body


def page_edit(app, v, qs):
    m = app.mod(qs.get("m", [""])[0])
    if m.parent or not m.editable:
        raise Invalid("This item cannot be edited on its own page")
    try:
        rid = int(qs.get("id", ["0"])[0])
    except ValueError:
        raise Invalid("Bad id")
    row = app.one('SELECT * FROM "{}" WHERE ID=?'.format(app.t(m.table)), (rid,))
    if not row:
        return "Not found", "<p>Item not found. <a href='/list?m={}'>Back</a></p>".format(m.key)
    label = row["Name"] if "Name" in row.keys() else (row["Helo"] if "Helo" in row.keys() else
                                                       (row["Source"] if "Source" in row.keys() else rid))
    body = module_banner(app, m)
    body += '<p><a href="/list?m={}">&larr; {}</a> &nbsp; {}</p>'.format(
        m.key, esc(m.title), v.status(row["Disabled"]) if m.has_disabled else "")
    if m.help:
        body += "<p class='hint'>{}</p>".format(esc(m.help))
    if v.admin and app.locked(m):
        body += "<div class='card'>{}</div>".format(v.greyed(m, row, "Save"))
    elif v.admin:
        body += "<div class='card'>{}</div>".format(v.form("update", v.edit_fields(m, row), "Save", extra={"m": m.key, "id": rid}))
    else:
        fields = v.edit_fields(m, row)
        body += "<div class='card grid'>{}</div>".format(fields)

    # children
    for c in app.modules.values():
        if c.present and c.parent == m.key:
            rows = rows_for(app, c, " WHERE {}=?".format(c.fk), (rid,))
            body += "<h2>{}</h2>".format(esc(c.title))
            if c.key == "members":
                body += "<p class='hint'>Source/Destination: <code>any</code>, <code>%internal_ips</code>, <code>!%internal_domains</code>, <code>@example.com</code>, <code>user@example.com</code>, <code>192.168.0.0/24</code>, comma separated.</p>"
            body += list_table(v, c, rows, edit_link=False, inline_edit=True)
            if v.writable(c):
                body += "<details><summary>Add {}</summary><div class='card'>{}</div></details>".format(
                    esc(c.item), v.form("create", v.edit_fields(c, None), "Add {}".format(c.item),
                                        extra={"m": c.key, "parent_id": rid}))
            if c.key == "limits" and app.has("quotas_tracking"):
                body += '<p><a href="/usage?quota={}">Current usage for this quota &rarr;</a></p>'.format(rid)

    if m.key == "policies":
        users = app.policy_users(rid)
        body += "<h2>Used by</h2>"
        if users:
            body += "<ul>{}</ul>".format("".join(
                '<li>{}: <a href="/edit?m={}&id={}">{}</a></li>'.format(esc(mm.title), mm.key, r["ID"], esc(r["label"]))
                if mm and mm.editable else "<li>{}</li>".format(esc(r["label"])) for mm, r in users))
        else:
            body += "<p class='muted'>No module rules reference this policy.</p>"
    if m.key == "groups":
        refs = app.group_references(row["Name"])
        pn = app.policy_names()
        body += "<h2>Referenced by policies</h2>"
        body += "<ul>{}</ul>".format("".join('<li><a href="/edit?m=policies&id={}">{}</a></li>'.format(p, esc(pn.get(p, p)))
                                             for p in sorted(set(refs)))) if refs else "<p class='muted'>Not referenced by any policy member.</p>"
    if v.writable(m):
        body += "<h2>Delete</h2><div class='card'>"
        if m.key == "policies":
            body += "<p class='hint' style='margin-top:0'>Only possible when nothing above references it. Members are deleted with it. Prefer disabling.</p>"
        body += v.btn("delete", {"m": m.key, "id": rid, "back": "/list?m=" + m.key}, "Delete {}".format(m.item), "danger", True)
        body += "</div>"
    v.crumbs = [(m.menu[0], None), (m.menu[1], "/list?m=" + m.key), (str(label), None)] if m.menu else [(m.title, None)]
    return "{}: {}".format(m.title, label), body


def usage_rows(app, text, quota_id, limit):
    t = app.t
    sql = ("SELECT tr.QuotasLimitsID, tr.TrackKey, tr.LastUpdate, tr.Counter, l.Type, l.CounterLimit, "
           "q.ID AS QID, q.Name AS QName, q.Period, p.Name AS PName FROM {tr} tr "
           "JOIN {l} l ON l.ID=tr.QuotasLimitsID JOIN {q} q ON q.ID=l.QuotasID LEFT JOIN {p} p ON p.ID=q.PolicyID").format(
        tr=t("quotas_tracking"), l=t("quotas_limits"), q=t("quotas"), p=t("policies"))
    conds, params = [], []
    if text:
        conds.append("tr.TrackKey LIKE ? ESCAPE '\\'")
        params.append("%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if quota_id:
        conds.append("q.ID=?")
        params.append(quota_id)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    now = time.time()
    out = []
    for r in app.query(sql, params):
        est = estimate_counter(r["Counter"], r["LastUpdate"], r["Period"], r["CounterLimit"], now)
        lim = float(r["CounterLimit"] or 0)
        out.append((est / lim * 100 if lim else 0.0, est, r))
    out.sort(key=lambda x: (-x[0], -x[1]))
    return out[:limit] if limit else out


def usage_table(app, v, text, limit, quota_id=None):
    trs = "".join(
        '<tr><td>{}</td><td><a href="/edit?m=quotas&id={}">{}</a></td><td><code>{}</code></td><td>{}</td><td class="num">{}</td>'
        '<td class="num">{:.1f}</td><td class="num">{:.1f}</td><td>{}<span class="hint">{:.0f}%</span></td><td>{}</td><td class="act">{}</td></tr>'.format(
            esc(r["PName"]), r["QID"], esc(r["QName"]), esc(r["TrackKey"]), esc(r["Type"]), esc(r["CounterLimit"]),
            float(r["Counter"] or 0), est, v.bar(pct), pct, fmt_ts(r["LastUpdate"]),
            v.btn("quota_reset", {"id": r["QuotasLimitsID"], "trackkey": r["TrackKey"]}, "Reset", "sec", True) if v.admin else "")
        for pct, est, r in usage_rows(app, text, quota_id, limit))
    return ("<table><tr><th>Policy</th><th>Quota</th><th>Track key</th><th>Type</th><th>Limit</th><th>Stored</th>"
            "<th>Est. now</th><th>Usage</th><th>Last update</th><th></th></tr>{}</table>").format(
        trs or '<tr><td colspan="10" class="muted">Nothing tracked</td></tr>')


def page_usage(app, v, qs):
    if not app.has("quotas_tracking"):
        raise Invalid("Quota tracking table not present")
    text = (qs.get("q", [""])[0] or "")[:200]
    qid = qs.get("quota", [""])[0]
    qid = int(qid) if re.fullmatch(r"\d{1,18}", qid or "") else None
    body = ('<form method="get" action="/usage" class="grid" style="max-width:520px"><label>Filter track key (e.g. user@domain)'
            '<input type="text" name="q" value="{}" maxlength="200"></label><button type="submit" class="sec">Filter</button></form>').format(esc(text))
    body += ("<p class='hint'><b>Est. now</b> applies cbpolicyd's linear decay (the counter falls by the limit over one period). "
             "<b>Reset</b> deletes the tracking row and unblocks that sender for that limit immediately.</p>")
    body += usage_table(app, v, text, 1000, qid)
    v.crumbs = [("Quotas", None), ("Usage", None)]
    return "Quota usage", body


def page_acct_usage(app, v, qs):
    if not (app.has("accounting_tracking") and app.modules["acct"].present):
        raise Invalid("Accounting tables not present")
    t = app.t
    text = (qs.get("q", [""])[0] or "")[:200]
    sql = ("SELECT tr.AccountingID, tr.TrackKey, tr.PeriodKey, tr.MessageCount, tr.MessageCumulativeSize, "
           "a.Name AS AName, a.MessageCountLimit, a.MessageCumulativeSizeLimit, p.Name AS PName "
           "FROM {tr} tr JOIN {a} a ON a.ID=tr.AccountingID LEFT JOIN {p} p ON p.ID=a.PolicyID").format(
        tr=t("accounting_tracking"), a=t("accounting"), p=t("policies"))
    params = ()
    if text:
        sql += " WHERE tr.TrackKey LIKE ? ESCAPE '\\'"
        params = ("%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",)
    sql += " ORDER BY tr.PeriodKey DESC, tr.MessageCount DESC LIMIT 1000"
    rows = app.query(sql, params)

    def pct(val, lim):
        try:
            return float(val or 0) / float(lim) * 100 if lim else None
        except (TypeError, ValueError):
            return None
    trs = ""
    for r in rows:
        p = pct(r["MessageCount"], r["MessageCountLimit"])
        trs += ('<tr><td>{}</td><td><a href="/edit?m=acct&id={}">{}</a></td><td><code>{}</code></td><td>{}</td>'
                '<td class="num">{}</td><td class="num">{}</td><td>{}</td><td class="num">{}</td><td class="num">{}</td><td class="act">{}</td></tr>').format(
            esc(r["PName"]), r["AccountingID"], esc(r["AName"]), esc(r["TrackKey"]), esc(r["PeriodKey"]),
            esc(r["MessageCount"]), esc(r["MessageCountLimit"]), (v.bar(p) if p is not None else ""),
            esc(r["MessageCumulativeSize"]), esc(r["MessageCumulativeSizeLimit"]),
            v.btn("acct_reset", {"id": r["AccountingID"], "trackkey": r["TrackKey"], "periodkey": r["PeriodKey"]},
                  "Reset", "sec", True) if v.admin else "")
    body = ('<form method="get" action="/acct-usage" class="grid" style="max-width:520px"><label>Filter track key'
            '<input type="text" name="q" value="{}" maxlength="200"></label><button type="submit" class="sec">Filter</button></form>').format(esc(text))
    body += ("<table><tr><th>Policy</th><th>Rule</th><th>Track key</th><th>Period</th><th>Messages</th><th>Count limit</th>"
             "<th>Usage</th><th>Size</th><th>Size limit (KB)</th><th></th></tr>{}</table>").format(
        trs or '<tr><td colspan="10" class="muted">Nothing tracked</td></tr>')
    v.crumbs = [("Accounting", None), ("Usage", None)]
    return "Accounting usage", body


PAGES = {"/": page_home, "/list": page_list, "/edit": page_edit, "/usage": page_usage, "/acct-usage": page_acct_usage}


# ========================================================================= actions

def get_row(app, m, rid):
    row = app.one('SELECT * FROM "{}" WHERE ID=?'.format(app.t(m.table)), (rid,))
    if not row:
        raise Invalid("Item no longer exists")
    return row


def collect(app, m, f, creating):
    cols, vals = [], []
    if m.has_policy:
        pid = v_id(f, "policy_id")
        if not app.one("SELECT ID FROM {} WHERE ID=?".format(app.t("policies")), (pid,)):
            raise Invalid("Selected policy does not exist")
        cols.append("PolicyID")
        vals.append(pid)
    if m.parent and creating:
        parent = app.modules[m.parent]
        pid = v_id(f, "parent_id")
        get_row(app, parent, pid)
        cols.append(m.fk)
        vals.append(pid)
    for fd in m.fields:
        cols.append(fd.name)
        vals.append(fd.parse(f))
        if fd.mode_col:
            cols.append(fd.mode_col)
            vals.append(fd.parse_mode(f))
    if m.has_disabled:
        cols.append("Disabled")
        vals.append(0 if creating else (1 if f.get("disabled") == "1" else 0))
    return cols, vals


def check_group_rename(app, m, rid, cols, vals):
    if m.key != "groups":
        return
    old = get_row(app, m, rid)["Name"]
    new = vals[cols.index("Name")]
    if new != old and app.group_references(old):
        raise Invalid("Cannot rename: policy members still reference %{}".format(old))


def cascade(app, m, row):
    t, rid = app.t, row["ID"]
    if m.key == "policies":
        users = app.policy_users(rid)
        if users:
            raise Invalid("Policy is still used by: {}. Remove or move those first, or disable the policy.".format(
                ", ".join("{} '{}'".format(mm.title, r["label"]) if mm else r["label"] for mm, r in users)))
        return [("DELETE FROM {} WHERE PolicyID=?".format(t("policy_members")), (rid,))]
    if m.key == "groups":
        refs = app.group_references(row["Name"])
        if refs:
            raise Invalid("Group %{} is referenced by {} policy member(s); remove those first".format(row["Name"], len(refs)))
        return [("DELETE FROM {} WHERE PolicyGroupID=?".format(t("policy_group_members")), (rid,))]
    if m.key == "quotas":
        out = []
        if app.has("quotas_tracking"):
            out.append(("DELETE FROM {} WHERE QuotasLimitsID IN (SELECT ID FROM {} WHERE QuotasID=?)".format(
                t("quotas_tracking"), t("quotas_limits")), (rid,)))
        if app.has("quotas_limits"):
            out.append(("DELETE FROM {} WHERE QuotasID=?".format(t("quotas_limits")), (rid,)))
        return out
    if m.key == "limits" and app.has("quotas_tracking"):
        return [("DELETE FROM {} WHERE QuotasLimitsID=?".format(t("quotas_tracking")), (rid,))]
    if m.key == "acct" and app.has("accounting_tracking"):
        return [("DELETE FROM {} WHERE AccountingID=?".format(t("accounting_tracking")), (rid,))]
    return []


def check_unlocked(app, f):
    """Refuse changes to a module whose rules cannot take effect in this installation."""
    m = app.modules.get(f.get("m") or "")
    if m is not None and app.locked(m):
        raise Invalid("{} cannot be changed: this feature is not available in the current installation".format(m.title))


def friendly_integrity(e):
    s = str(e)
    if "UNIQUE" in s.upper():
        return "An entry with that value already exists"
    if "NOT NULL" in s.upper():
        return "A required value is missing ({})".format(s.split(":")[-1].strip())
    return s


def op_create(app, f):
    m = app.mod(f.get("m"))
    if not m.editable:
        raise Invalid("This list cannot be added to")
    cols, vals = collect(app, m, f, True)
    try:
        rid = app.write([('INSERT INTO "{}" ({}) VALUES ({})'.format(
            app.t(m.table), ", ".join('"{}"'.format(c) for c in cols), ", ".join("?" * len(cols))), vals)])
    except sqlite3.IntegrityError as e:
        raise Invalid(friendly_integrity(e))
    has_children = any(c.present and c.parent == m.key for c in app.modules.values())
    dest = "/edit?m={}&id={}".format(m.key, rid) if (has_children or m.key == "amavis") and not m.parent else None
    return "{} added".format(m.item.capitalize()), dest


def op_update(app, f):
    m = app.mod(f.get("m"))
    if not m.editable:
        raise Invalid("This item cannot be edited")
    rid = v_id(f)
    get_row(app, m, rid)
    cols, vals = collect(app, m, f, False)
    check_group_rename(app, m, rid, cols, vals)
    try:
        app.write([('UPDATE "{}" SET {} WHERE ID=?'.format(
            app.t(m.table), ", ".join('"{}"=?'.format(c) for c in cols)), vals + [rid])])
    except sqlite3.IntegrityError as e:
        raise Invalid(friendly_integrity(e))
    return "{} saved".format(m.item.capitalize()), None


def op_toggle(app, f):
    m = app.mod(f.get("m"))
    if not m.has_disabled:
        raise Invalid("This item has no status")
    rid = v_id(f)
    get_row(app, m, rid)
    app.write([('UPDATE "{}" SET Disabled = CASE WHEN Disabled=0 THEN 1 ELSE 0 END WHERE ID=?'.format(app.t(m.table)), (rid,))])
    return "Status changed", None


def op_delete(app, f):
    m = app.mod(f.get("m"))
    if f.get("confirm") != "yes":
        raise Invalid("Tick the 'sure' box to delete")
    rid = v_id(f)
    row = get_row(app, m, rid)
    stmts = cascade(app, m, row) + [('DELETE FROM "{}" WHERE ID=?'.format(app.t(m.table)), (rid,))]
    app.write(stmts)
    return "{} deleted".format(m.item.capitalize()), None


def op_quota_reset(app, f):
    if f.get("confirm") != "yes":
        raise Invalid("Tick the 'sure' box to reset")
    if not app.has("quotas_tracking"):
        raise Invalid("Quota tracking table not present")
    rid = v_id(f)
    key = v_text(f, "trackkey", 1024, True, label="Track key")
    n = app.one("SELECT COUNT(*) AS n FROM {} WHERE QuotasLimitsID=? AND TrackKey=?".format(app.t("quotas_tracking")), (rid, key))["n"]
    if not n:
        raise Invalid("Nothing to reset (counter already gone)")
    app.write([("DELETE FROM {} WHERE QuotasLimitsID=? AND TrackKey=?".format(app.t("quotas_tracking")), (rid, key))])
    return "Quota counter reset for {}".format(key), None


def op_acct_reset(app, f):
    if f.get("confirm") != "yes":
        raise Invalid("Tick the 'sure' box to reset")
    if not app.has("accounting_tracking"):
        raise Invalid("Accounting tracking table not present")
    rid = v_id(f)
    key = v_text(f, "trackkey", 1024, True, label="Track key")
    pk = v_text(f, "periodkey", 255, True, label="Period key")
    app.write([("DELETE FROM {} WHERE AccountingID=? AND TrackKey=? AND PeriodKey=?".format(app.t("accounting_tracking")),
                (rid, key, pk))])
    return "Accounting counter reset for {}".format(key), None


OPS = {"create": op_create, "update": op_update, "toggle": op_toggle, "delete": op_delete,
       "quota_reset": op_quota_reset, "acct_reset": op_acct_reset}


# ============================================================================ HTTP

MODULE_KEYS = tuple(m.key for m in MODULE_SPECS)
REDIRECT_INT_PARAMS = ("id", "policy", "quota")


def safe_path(path, default="/"):
    """Return an internal redirect target rebuilt ONLY from constants and integers.

    The page path is taken from our own PAGES table, the module key from MODULE_KEYS and the
    numeric parameters are converted with int(). Nothing from the request is copied into the
    result, so a Location header can never carry attacker-controlled text (no open redirect,
    no CR/LF header injection). Unknown parameters (e.g. the usage filter text) are dropped."""
    parts = urllib.parse.urlsplit(path or "")
    if parts.scheme or parts.netloc:
        return default
    page = next((p for p in PAGES if p == parts.path), None)
    if page is None:
        return default
    query = dict(urllib.parse.parse_qsl(parts.query))
    out = []
    module = next((k for k in MODULE_KEYS if k == query.get("m")), None)
    if module is not None:
        out.append("m=" + module)
    for name in REDIRECT_INT_PARAMS:
        raw = query.get(name, "")
        if re.fullmatch(r"\d{1,18}", raw):
            out.append("{}={:d}".format(name, int(raw)))
    return page + ("?" + "&".join(out) if out else "")


def login_page(error="", nxt="/"):
    err = '<div class="msg err">{}</div>'.format(esc(error)) if error else ""
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Sign in - PolicyD Admin</title><link rel='icon' href='{fav}'><style>{css}</style></head><body class='login'>"
            "<div class='loginbox'><div class='lh'><span class='logo'>P</span><span><b>PolicyD Admin</b>"
            "<small>cbpolicyd web console</small></span></div><form method='post' action='/login'>{err}"
            "<input type='hidden' name='next' value='{nxt}'>"
            "<label>Username<input type='text' name='username' autocomplete='username' required maxlength='64' autofocus></label>"
            "<label>Password<input type='password' name='password' autocomplete='current-password' required maxlength='256'></label>"
            "<button type='submit'>Sign in</button></form></div>"
            "<div class='loginfoot'>policyd-ui {v}</div></body></html>").format(
        css=CSS, fav=FAVICON, err=err, nxt=esc(nxt), v=VERSION)


def header_value(value):
    """Defence in depth against HTTP response splitting: header values must never contain
    CR/LF/NUL. Callers already only pass server-built values (redirects go through
    safe_path(), session tokens come from secrets), so this should never trigger.
    Kept at module level, not inside Handler, so it is plainly a pure string check."""
    value = str(value)
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError("illegal character in HTTP header value")
    return value


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "policyd-ui"
    sys_version = ""
    app = None
    secure_cookie = False

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.client_address[0], fmt % args)

    def send(self, status, body, ctype="text/html; charset=utf-8", headers=None, cookies=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        for k, v in SEC_HEADERS.items():
            self.send_header(k, v)
        for k, v in (headers or {}).items():
            self.send_header(k, header_value(v))
        for c in cookies:
            self.send_header("Set-Cookie", header_value(c))
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def redirect(self, location, cookies=()):
        self.send(303, "", headers={"Location": location}, cookies=cookies)

    def cookie(self, value, max_age=None):
        if value and not re.fullmatch(r"[A-Za-z0-9_\-]{20,128}", value):
            raise ValueError("invalid session token")
        c = "{}={}; Path=/; HttpOnly; SameSite=Strict".format(COOKIE, value)
        if max_age is not None:
            c += "; Max-Age={}".format(max_age)
        if self.secure_cookie:
            c += "; Secure"
        return c

    def token(self):
        raw = self.headers.get("Cookie", "")
        try:
            jar = http.cookies.SimpleCookie(raw)
        except http.cookies.CookieError:
            return ""
        return jar[COOKIE].value if COOKIE in jar else ""

    def read_form(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return None
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    # ---------------------------------------------------------------- GET
    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        if parts.path == "/login":
            nxt = safe_path(urllib.parse.parse_qs(parts.query).get("next", ["/"])[0])
            if self.app.session(self.token()):
                return self.redirect(nxt)
            return self.send(200, login_page("", nxt))
        if parts.path == "/favicon.ico":
            return self.send(404, "", "text/plain")
        sess = self.app.session(self.token())
        if not sess:
            return self.redirect("/login?" + urllib.parse.urlencode({"next": safe_path(self.path)}))
        fn = PAGES.get(parts.path)
        if not fn:
            return self.send(404, "Not found", "text/plain; charset=utf-8")
        qs = urllib.parse.parse_qs(parts.query)
        path = self.path if len(self.path) < 512 else parts.path
        v = View(self.app, sess, path)
        try:
            title, body = fn(self.app, v, qs)
        except Invalid as e:
            title, body = "Error", "<p>{}</p>".format(esc(e))
        except sqlite3.Error as e:
            log.exception("page error")
            title, body = "Database error", "<p>{}</p>".format(esc(e))
        nav_path = None
        if parts.path == "/edit":
            nav_path = "/list?m=" + qs.get("m", [""])[0]
        self.send(200, v.layout(title, body, nav_path))

    do_HEAD = do_GET

    # ---------------------------------------------------------------- POST
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        f = self.read_form()
        if f is None:
            return self.send(413, "Request too large", "text/plain; charset=utf-8")
        ip = self.client_address[0]

        if path == "/login":
            user = (f.get("username") or "").strip()[:64]
            nxt = safe_path(f.get("next", "/"))
            if not re.fullmatch(USER_RX, user):
                log.warning("AUTH FAIL ip=%s user=%s", ip, user)
                return self.send(200, login_page("Invalid username or password.", nxt))
            token = secrets.token_urlsafe(32)   # cookie value: server-generated only
            sess, err = self.app.login(ip, user, (f.get("password") or "")[:256], token)
            if not sess:
                return self.send(429 if "Too many" in err else 200, login_page(err, nxt))
            return self.redirect(nxt, [self.cookie(token)])

        sess = self.app.session(self.token())
        if not sess:
            return self.redirect("/login")
        if not hmac.compare_digest((f.get("csrf") or "").encode(), sess.csrf.encode()):
            log.warning("CSRF FAIL ip=%s user=%s", ip, sess.user)
            return self.send(403, "Invalid or expired form token. Reload the page and try again.", "text/plain; charset=utf-8")

        if path == "/logout":
            self.app.logout(sess.token)
            log.info("LOGOUT user=%s ip=%s", sess.user, ip)
            return self.redirect("/login", [self.cookie("", 0)])

        if path != "/action":
            return self.send(404, "Not found", "text/plain; charset=utf-8")
        if sess.role != "admin":
            log.warning("DENIED read-only user=%s ip=%s op=%s", sess.user, ip, f.get("op"))
            return self.send(403, "Your account is read-only.", "text/plain; charset=utf-8")
        op = f.get("op", "")
        back = safe_path(f.get("back", "/"))
        fn = OPS.get(op)
        dest = None
        if not fn:
            msg = "Error: unknown action"
        else:
            try:
                check_unlocked(self.app, f)
                with self.app.write_lock:
                    self.app.maybe_backup()
                    msg, dest = fn(self.app, f)
                audit = {k: v for k, v in f.items() if k not in ("csrf", "back")}
                log.info("CHANGE user=%s ip=%s op=%s data=%s", sess.user, ip, op, repr(audit)[:2000])
            except Invalid as e:
                msg = "Error: {}".format(e)
            except sqlite3.Error as e:
                log.exception("database error on %s", op)
                msg = "Database error: {}".format(e)
        sess.flash = msg[:500]
        self.redirect(safe_path(dest, back) if dest else back)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ============================================================================ main

def load_config(path):
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str  # keep user name case
    if not cfg.read(path):
        raise SystemExit("Cannot read config file: {}".format(path))
    if not cfg.get("database", "path", fallback="").strip():
        raise SystemExit("Config is missing [database] path")
    return cfg


def setup_logging(cfg, verbose):
    handlers = [logging.StreamHandler(sys.stderr)]
    path = cfg.get("log", "audit_log", fallback="").strip()
    if path:
        handlers.append(logging.FileHandler(path))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Web UI for cbpolicyd (no PHP).")
    ap.add_argument("command", nargs="?", choices=["run", "hash-password"], default="run")
    ap.add_argument("--config", default="/etc/policyd-ui/policyd-ui.conf")
    ap.add_argument("--check", action="store_true", help="validate config and database, then exit")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--version", action="version", version="policyd-ui " + VERSION)
    args = ap.parse_args(argv)

    if args.command == "hash-password":
        pw = getpass.getpass("New password: ")
        if len(pw) < 12:
            raise SystemExit("Use at least 12 characters.")
        if pw != getpass.getpass("Repeat: "):
            raise SystemExit("Passwords do not match.")
        print(hash_password(pw))
        return

    cfg = load_config(args.config)
    setup_logging(cfg, args.verbose)
    app = App(cfg)
    if args.check:
        print("Database : {}".format(app.db_path))
        print("Prefix   : {!r}".format(app.prefix))
        print("Users    : {}".format(", ".join("{} ({})".format(u, r) for u, (_, r) in sorted(app.users.items()))))
        for m in app.modules.values():
            print("  {:<30} {:<28} {}".format(m.title, app.t(m.table),
                                              "OK ({} fields)".format(len(m.fields)) if m.present else "not present"))
        for tbl in ("quotas_tracking", "accounting_tracking"):
            print("  {:<30} {:<28} {}".format("(usage)", app.t(tbl), "OK" if app.has(tbl) else "not present"))
        sw = app.integ.module_switches()
        print("cbpolicyd modules ({}): {}".format(app.integ.cbp_path or "path not set", ", ".join(
            "{}={}".format(k, "on" if v else "off") for k, v in sorted(sw.items())) or "could not read"))
        state, reasons = app.integ.amavis_status()
        print("Amavis integration: {}".format(state))
        for r in reasons:
            print("  - {}".format(r))
        return

    bind = cfg.get("server", "bind", fallback="127.0.0.1")
    port = cfg.getint("server", "port", fallback=8099)
    cert = cfg.get("server", "tls_cert", fallback="").strip()
    key = cfg.get("server", "tls_key", fallback="").strip()
    secure = cfg.get("server", "cookie_secure", fallback="auto").strip().lower()
    Handler.app = app
    Handler.secure_cookie = (secure == "yes") or (secure == "auto" and bool(cert and key))
    httpd = Server((bind, port), Handler)
    scheme = "http"
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    elif bind not in ("127.0.0.1", "::1", "localhost"):
        log.warning("Listening on %s without TLS - passwords travel in clear text. Configure tls_cert/tls_key.", bind)
    log.info("policyd-ui %s listening on %s://%s:%s (db=%s, prefix=%r)", VERSION, scheme, bind, port, app.db_path, app.prefix)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
