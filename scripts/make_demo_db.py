#!/usr/bin/env python3
"""
Create a demo cbpolicyd SQLite database (and optionally a matching config file) so you can try
policyd-ui without touching a real mail server.

    python3 scripts/make_demo_db.py demo/cbpolicyd.sqlitedb --config demo/policyd-ui.conf
    python3 policyd_ui.py --config demo/policyd-ui.conf
    # open http://127.0.0.1:8099/  -  admin / demo-admin-pass   or   helpdesk / demo-viewer-pass

All data is fictitious (example.com / documentation IP ranges).
"""

import argparse
import os
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMA = os.path.join(ROOT, "schema", "cbpolicyd-sqlite.sql")

DEMO_ADMIN = ("admin", "demo-admin-pass")
DEMO_VIEWER = ("helpdesk", "demo-viewer-pass")


def build(path):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    with open(SCHEMA) as fh:
        con.executescript(fh.read())
    now = int(time.time())
    x = con.execute

    policies = [
        (1, "Default Internal", 4, "Mail between internal users and hosts", 0),
        (2, "Default", 5, "Default system policy (Amavis defaults)", 0),
        (3, "VIP senders", 6, "Executives and service accounts - high daily limit", 0),
        (4, "Bulk senders", 8, "Newsletters / marketing - medium daily limit", 0),
        (5, "Default Outbound", 10, "Everything leaving the organisation", 0),
        (6, "Default Inbound", 10, "Everything arriving from the internet", 0),
        (7, "Standard user rate limit", 20, "Daily outbound limit for normal users", 0),
        (8, "Local delivery only", 30, "Users who may only mail internal domains", 0),
        (9, "Test", 50, "Scratch policy for testing", 1),
    ]
    con.executemany("INSERT INTO policies VALUES (?,?,?,?,?)", policies)

    groups = [(1, "internal_domains", "All domains hosted here"), (2, "internal_ips", "Office, VPN and server networks"),
              (3, "vip_senders", "High-volume trusted senders"), (4, "bulk_senders", "Marketing tools"),
              (5, "local_only_users", "Interns / kiosks - no external mail")]
    for gid, name, comment in groups:
        x("INSERT INTO policy_groups (ID, Name, Comment, Disabled) VALUES (?,?,?,0)", (gid, name, comment))
    gmembers = [(1, "@example.com", None), (1, "@example.org", None), (2, "192.0.2.0/24", "Office LAN"),
                (2, "198.51.100.0/24", "VPN pool"), (2, "127.0.0.1", "Local MTA"), (3, "ceo@example.com", None),
                (3, "noreply@example.com", "Application notifications"), (4, "news@example.com", None),
                (5, "intern1@example.com", None), (5, "kiosk@example.org", None)]
    for gid, member, comment in gmembers:
        x("INSERT INTO policy_group_members (PolicyGroupID, Member, Comment, Disabled) VALUES (?,?,?,0)", (gid, member, comment))

    members = [(1, "%internal_ips,%internal_domains", "%internal_domains", None),
               (2, None, None, "Matches everything"),
               (3, "%vip_senders", "!%internal_domains", None),
               (4, "%bulk_senders", "!%internal_domains", None),
               (5, "%internal_ips,%internal_domains", "!%internal_domains", None),
               (6, "!%internal_ips,!%internal_domains", "%internal_domains", None),
               (7, "%internal_domains", "!%internal_domains", "All other internal senders"),
               (8, "%local_only_users", "!%internal_domains", None)]
    for pid, src, dst, comment in members:
        x("INSERT INTO policy_members (PolicyID, Source, Destination, Comment, Disabled) VALUES (?,?,?,?,0)", (pid, src, dst, comment))

    x("INSERT INTO access_control (PolicyID, Name, Verdict, Data, Comment, Disabled) VALUES "
      "(8, 'Block external mail', 'REJECT', 'Sorry, you are not allowed to send email to external domains', NULL, 0)")

    x("INSERT INTO checkhelo (PolicyID, Name, UseBlacklist, BlacklistPeriod, UseHRP, HRPPeriod, HRPLimit, RejectInvalid, "
      "RejectIP, RejectUnresolvable, Comment, Disabled) VALUES (6, 'Inbound HELO checks', 1, 86400, 1, 3600, 5, 1, 0, NULL, NULL, 1)")
    for h in ["127.0.0.1", "[127.0.0.1]", "localhost", "localhost.localdomain"]:
        x("INSERT INTO checkhelo_blacklist (Helo, Comment, Disabled) VALUES (?, 'Nobody external legitimately uses this', 0)", (h,))
    for src, comment in [("SenderIP:203.0.113.10", "Partner relay"), ("SenderIP:203.0.113.20", "Monitoring service")]:
        x("INSERT INTO checkhelo_whitelist (Source, Comment, Disabled) VALUES (?,?,0)", (src, comment))
        x("INSERT INTO greylisting_whitelist (Source, Comment, Disabled) VALUES (?,?,0)", (src, comment))

    x("INSERT INTO checkspf (PolicyID, Name, UseSPF, RejectFailedSPF, AddSPFHeader, Comment, Disabled) "
      "VALUES (6, 'Inbound SPF', 1, 0, 1, 'Tag, do not reject', 1)")
    x("INSERT INTO greylisting (PolicyID, Name, UseGreylisting, GreylistPeriod, Track, GreylistAuthValidity, GreylistUnAuthValidity, "
      "UseAutoWhitelist, AutoWhitelistPeriod, AutoWhitelistCount, AutoWhitelistPercentage, UseAutoBlacklist, AutoBlacklistPeriod, "
      "AutoBlacklistCount, AutoBlacklistPercentage, Comment, Disabled) VALUES "
      "(6, 'Inbound greylisting', 1, 240, 'SenderIP:/24', 604800, 86400, 1, 604800, 100, 90, 1, 604800, 100, 50, NULL, 1)")
    x("INSERT INTO greylisting_autowhitelist (TrackKey, Added, LastSeen, Comment) VALUES ('SenderIP:198.51.100.0/24', ?, ?, NULL)",
      (now - 5 * 86400, now - 3600))
    x("INSERT INTO greylisting_autoblacklist (TrackKey, Added, Comment) VALUES ('SenderIP:192.0.2.128/25', ?, NULL)", (now - 86400,))

    quotas = [(3, "VIP daily limit", "Sender:user@domain", 86400, "REJECT", "Sorry, your outgoing sending limit has been exceeded.", 5000),
              (4, "Bulk daily limit", "Sender:user@domain", 86400, "REJECT", "Sorry, your outgoing sending limit has been exceeded.", 2000),
              (7, "Standard daily limit", "Sender:user@domain", 86400, "REJECT", "Sorry, your outgoing sending limit has been exceeded.", 300),
              (7, "Standard hourly burst", "SASLUsername", 3600, "DEFER", "Too many messages this hour, please try later.", 100),
              (9, "Quota on all /24s", "SenderIP:/24", 3600, "REJECT", None, 500)]
    for pid, name, track, period, verdict, data, limit in quotas:
        qid = x("INSERT INTO quotas (PolicyID, Name, Track, Period, Verdict, Data, LastQuota, Disabled) VALUES (?,?,?,?,?,?,0,0)",
                (pid, name, track, period, verdict, data)).lastrowid
        x("INSERT INTO quotas_limits (QuotasID, Type, CounterLimit, Comment, Disabled) VALUES (?, 'MessageCount', ?, NULL, 0)", (qid, limit))
    tracking = [(3, "Sender:alice@example.com", now - 600, 294), (3, "Sender:bob@example.com", now - 7200, 210),
                (3, "Sender:carol@example.com", now - 40000, 150), (1, "Sender:ceo@example.com", now - 300, 1260),
                (4, "SASLUsername:alice@example.com", now - 120, 96), (2, "Sender:news@example.com", now - 900, 1900)]
    con.executemany("INSERT INTO quotas_tracking VALUES (?,?,?,?)", tracking)

    aid = x("INSERT INTO accounting (PolicyID, Name, Track, AccountingPeriod, MessageCountLimit, MessageCumulativeSizeLimit, "
            "Verdict, Data, LastAccounting, Comment, Disabled) VALUES (7, 'Monthly per sender', 'Sender:user@domain', 2, 6000, 2097152, "
            "'REJECT', 'Monthly sending allowance used up', 0, NULL, 0)").lastrowid
    month = time.strftime("%Y/%m")
    con.executemany("INSERT INTO accounting_tracking VALUES (?,?,?,?,?)",
                    [(aid, "Sender:alice@example.com", month, 4120, 812000), (aid, "Sender:bob@example.com", month, 950, 120400)])

    x("INSERT INTO amavis_rules (PolicyID, Name, bypass_spam_checks, bypass_spam_checks_m, spam_tag_level, spam_tag_level_m, "
      "spam_tag2_level, spam_tag2_level_m, spam_kill_level, spam_kill_level_m, spam_modifies_subject, spam_modifies_subject_m, "
      "spam_tag2_subject, spam_tag2_subject_m, max_message_size, max_message_size_m, Comment, Disabled) VALUES "
      "(2, 'Default system amavis policy', 0, 2, -999, 2, 6.0, 2, 12.0, 2, 1, 2, '[SPAM]', 2, 51200, 2, NULL, 0)")
    con.commit()
    con.close()


def write_config(path, db_path, port):
    sys.path.insert(0, ROOT)
    import policyd_ui  # noqa: E402
    d = os.path.dirname(os.path.abspath(path))
    with open(path, "w") as fh:
        fh.write("""# Demo configuration generated by scripts/make_demo_db.py - NOT for production.
[server]
bind = 127.0.0.1
port = {port}

[session]
idle_timeout = 3600
max_lifetime = 43200

[database]
path = {db}
table_prefix = auto
backup_dir = {d}/backups
backup_keep = 3

[users]
{au} = {ah}

[viewers]
{vu} = {vh}

[log]
audit_log = {d}/policyd-ui.log
""".format(port=port, db=os.path.abspath(db_path), d=d,
           au=DEMO_ADMIN[0], ah=policyd_ui.hash_password(DEMO_ADMIN[1], 100000),
           vu=DEMO_VIEWER[0], vh=policyd_ui.hash_password(DEMO_VIEWER[1], 100000)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("database", help="path of the demo SQLite file to create (overwritten)")
    ap.add_argument("--config", help="also write a matching demo config file here")
    ap.add_argument("--port", type=int, default=8099)
    a = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.database)), exist_ok=True)
    build(a.database)
    print("Demo database: {}".format(a.database))
    if a.config:
        write_config(a.config, a.database, a.port)
        print("Demo config  : {}".format(a.config))
        print("Run          : python3 policyd_ui.py --config {}".format(a.config))
        print("Open         : http://127.0.0.1:{}/".format(a.port))
        print("Logins       : {} / {}   (admin)".format(*DEMO_ADMIN))
        print("               {} / {}   (read-only)".format(*DEMO_VIEWER))


if __name__ == "__main__":
    main()
