-- cbpolicyd (PolicyD v2.0/2.1) SQLite schema used by policyd-ui's tests and demo database.
--
-- This is a reference copy of the standard cbpolicyd table layout (no table prefix), as shipped
-- with Zimbra's bundled cbpolicyd. Use it to build a disposable demo/test database.
-- Do NOT run it against your production database: cbpolicyd and Zimbra create their own tables.

CREATE TABLE policies (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, Name VARCHAR(255) NOT NULL, Priority SMALLINT NOT NULL,
    Description TEXT, Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE policy_members (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Source TEXT, Destination TEXT,
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE policy_groups (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, Name VARCHAR(255) NOT NULL, Disabled SMALLINT NOT NULL DEFAULT '0',
    Comment VARCHAR(1024), UNIQUE (Name));
CREATE TABLE policy_group_members (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyGroupID INTEGER, Member VARCHAR(255) NOT NULL,
    Disabled SMALLINT NOT NULL DEFAULT '0', Comment VARCHAR(1024));

CREATE TABLE access_control (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL, Verdict VARCHAR(255),
    Data TEXT, Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');

CREATE TABLE checkhelo (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL,
    UseBlacklist SMALLINT, BlacklistPeriod BIGINT, UseHRP SMALLINT, HRPPeriod BIGINT, HRPLimit BIGINT,
    RejectInvalid SMALLINT, RejectIP SMALLINT, RejectUnresolvable SMALLINT,
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE checkhelo_blacklist (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, Helo VARCHAR(255) NOT NULL, Comment VARCHAR(1024),
    Disabled SMALLINT NOT NULL DEFAULT '0', UNIQUE (Helo));
CREATE TABLE checkhelo_whitelist (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, Source VARCHAR(512) NOT NULL, Comment VARCHAR(1024),
    Disabled SMALLINT NOT NULL DEFAULT '0', UNIQUE (Source));
CREATE TABLE checkhelo_tracking (
    Address VARCHAR(64) NOT NULL, Helo VARCHAR(255) NOT NULL, LastUpdate BIGINT NOT NULL, UNIQUE (Address, Helo));

CREATE TABLE checkspf (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL,
    UseSPF SMALLINT, RejectFailedSPF SMALLINT, AddSPFHeader SMALLINT,
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');

CREATE TABLE greylisting (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL,
    UseGreylisting SMALLINT, GreylistPeriod BIGINT, Track VARCHAR(255) NOT NULL,
    GreylistAuthValidity BIGINT, GreylistUnAuthValidity BIGINT,
    UseAutoWhitelist SMALLINT, AutoWhitelistPeriod BIGINT, AutoWhitelistCount BIGINT, AutoWhitelistPercentage BIGINT,
    UseAutoBlacklist SMALLINT, AutoBlacklistPeriod BIGINT, AutoBlacklistCount BIGINT, AutoBlacklistPercentage BIGINT,
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE greylisting_whitelist (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, Source VARCHAR(255) NOT NULL, Comment VARCHAR(1024),
    Disabled SMALLINT NOT NULL DEFAULT '0', UNIQUE (Source));
CREATE TABLE greylisting_autowhitelist (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, TrackKey VARCHAR(512) NOT NULL, Added BIGINT NOT NULL,
    LastSeen BIGINT NOT NULL, Comment VARCHAR(1024), UNIQUE (TrackKey));
CREATE TABLE greylisting_autoblacklist (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, TrackKey VARCHAR(512) NOT NULL, Added BIGINT NOT NULL,
    Comment VARCHAR(1024), UNIQUE (TrackKey));
CREATE TABLE greylisting_tracking (
    TrackKey VARCHAR(512) NOT NULL, Sender VARCHAR(255) NOT NULL, Recipient VARCHAR(255) NOT NULL,
    FirstSeen BIGINT NOT NULL, LastUpdate BIGINT NOT NULL, Tries BIGINT NOT NULL, Count BIGINT NOT NULL,
    UNIQUE (TrackKey, Sender, Recipient));

CREATE TABLE quotas (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL, Track VARCHAR(255) NOT NULL,
    Period BIGINT, Verdict VARCHAR(255), Data TEXT, LastQuota SMALLINT NOT NULL DEFAULT '0',
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE quotas_limits (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, QuotasID INTEGER, Type VARCHAR(255), CounterLimit BIGINT,
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE quotas_tracking (
    QuotasLimitsID INTEGER, TrackKey VARCHAR(512), LastUpdate BIGINT, Counter NUMERIC(10,4),
    UNIQUE (QuotasLimitsID, TrackKey));

CREATE TABLE accounting (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL, Track VARCHAR(512) NOT NULL,
    AccountingPeriod SMALLINT NOT NULL, MessageCountLimit BIGINT, MessageCumulativeSizeLimit BIGINT,
    Verdict VARCHAR(255), Data TEXT, LastAccounting SMALLINT NOT NULL DEFAULT '0',
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
CREATE TABLE accounting_tracking (
    AccountingID INTEGER, TrackKey VARCHAR(512), PeriodKey VARCHAR(255) NOT NULL,
    MessageCount BIGINT, MessageCumulativeSize BIGINT, UNIQUE (AccountingID, TrackKey, PeriodKey));

CREATE TABLE amavis_rules (
    ID INTEGER PRIMARY KEY AUTOINCREMENT, PolicyID INTEGER, Name VARCHAR(255) NOT NULL,
    bypass_virus_checks SMALLINT, bypass_virus_checks_m SMALLINT NOT NULL DEFAULT '0',
    bypass_banned_checks SMALLINT, bypass_banned_checks_m SMALLINT NOT NULL DEFAULT '0',
    bypass_spam_checks SMALLINT, bypass_spam_checks_m SMALLINT NOT NULL DEFAULT '0',
    bypass_header_checks SMALLINT, bypass_header_checks_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag_level FLOAT, spam_tag_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag2_level FLOAT, spam_tag2_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag3_level FLOAT, spam_tag3_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_kill_level FLOAT, spam_kill_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_dsn_cutoff_level FLOAT, spam_dsn_cutoff_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_quarantine_cutoff_level FLOAT, spam_quarantine_cutoff_level_m SMALLINT NOT NULL DEFAULT '0',
    spam_modifies_subject SMALLINT, spam_modifies_subject_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag_subject VARCHAR(255), spam_tag_subject_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag2_subject VARCHAR(255), spam_tag2_subject_m SMALLINT NOT NULL DEFAULT '0',
    spam_tag3_subject VARCHAR(255), spam_tag3_subject_m SMALLINT NOT NULL DEFAULT '0',
    max_message_size BIGINT, max_message_size_m SMALLINT NOT NULL DEFAULT '0',
    banned_files TEXT, banned_files_m SMALLINT NOT NULL DEFAULT '0',
    sender_whitelist TEXT, sender_whitelist_m SMALLINT NOT NULL DEFAULT '0',
    sender_blacklist TEXT, sender_blacklist_m SMALLINT NOT NULL DEFAULT '0',
    notify_admin_newvirus VARCHAR(255), notify_admin_newvirus_m SMALLINT NOT NULL DEFAULT '0',
    notify_admin_virus VARCHAR(255), notify_admin_virus_m SMALLINT NOT NULL DEFAULT '0',
    notify_admin_spam VARCHAR(255), notify_admin_spam_m SMALLINT NOT NULL DEFAULT '0',
    notify_admin_banned_file VARCHAR(255), notify_admin_banned_file_m SMALLINT NOT NULL DEFAULT '0',
    notify_admin_bad_header VARCHAR(255), notify_admin_bad_header_m SMALLINT NOT NULL DEFAULT '0',
    quarantine_virus VARCHAR(255), quarantine_virus_m SMALLINT NOT NULL DEFAULT '0',
    quarantine_banned_file VARCHAR(255), quarantine_banned_file_m SMALLINT NOT NULL DEFAULT '0',
    quarantine_bad_header VARCHAR(255), quarantine_bad_header_m SMALLINT NOT NULL DEFAULT '0',
    quarantine_spam VARCHAR(255), quarantine_spam_m SMALLINT NOT NULL DEFAULT '0',
    bcc_to VARCHAR(255), bcc_to_m SMALLINT NOT NULL DEFAULT '0',
    Comment VARCHAR(1024), Disabled SMALLINT NOT NULL DEFAULT '0');
