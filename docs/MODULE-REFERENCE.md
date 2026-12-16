# Module reference: everything policyd-ui can control

This is the complete reference for every cbpolicyd feature you can manage with policyd-ui,
**including modules that are currently switched off on your server**. For each module you get:

- **what it does** and when to use it,
- **how to switch it on or off in Zimbra** (and whether a restart is needed),
- **every field**, explained,
- **worked examples** you can copy,
- **how to test it safely** before it affects real mail.

> **Database support: SQLite only.** policyd-ui has **no database of its own**. It reads and writes
> the SQLite database that cbpolicyd already uses (Zimbra default:
> `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb`), with Python's built-in `sqlite3` module. If your
> cbpolicyd runs on **MySQL/MariaDB or PostgreSQL**, for example one shared database for several MTAs,
> policyd-ui **can't manage it**. Check your backend with `grep -i '^DSN' /opt/zimbra/conf/cbpolicyd.conf`:
> `DBI:SQLite:…` is supported, while `DBI:mysql:…` or `DBI:Pg:…` is not.
>
> The rules you edit in policyd-ui take effect **immediately**; no restart is needed. Switching a
> whole **module** on or off is a Zimbra setting, and that does need a cbpolicyd restart.
> See [Part 1](#part-1-how-it-fits-together).

## Contents

- [Part 1: How it fits together](#part-1-how-it-fits-together)
  - [1.1 Mail flow and where cbpolicyd sits](#11-mail-flow-and-where-cbpolicyd-sits)
  - [1.2 Module switches in Zimbra](#12-module-switches-in-zimbra)
  - [1.3 Other cbpolicyd service settings](#13-other-cbpolicyd-service-settings)
  - [1.4 What needs a restart](#14-what-needs-a-restart)
  - [1.5 Testing safely](#15-testing-safely)
- [Part 2: Policies, members and groups](#part-2-policies-members-and-groups)
- [Part 3: Access Control](#part-3-access-control)
- [Part 4: Quotas (rate limits)](#part-4-quotas-rate-limits)
- [Part 5: Accounting](#part-5-accounting)
- [Part 6: SPF checks](#part-6-spf-checks)
- [Part 7: HELO/EHLO checks](#part-7-heloehlo-checks)
- [Part 8: Greylisting](#part-8-greylisting)
- [Part 9: Amavis rules (and why Zimbra ignores them)](#part-9-amavis-rules-and-why-zimbra-ignores-them)
- [Part 10: A complete layered setup](#part-10-a-complete-layered-setup)
- [Part 11: Quick reference tables](#part-11-quick-reference-tables)

All examples use `example.com` and the documentation IP ranges `192.0.2.0/24`,
`198.51.100.0/24` and `203.0.113.0/24`. Replace them with your own values.

---

## Part 1: How it fits together

### 1.1 Mail flow and where cbpolicyd sits

```
 Sending server / user
        │  SMTP
        ▼
 Postfix (Zimbra MTA)
   ├─ connection checks: postscreen, RBLs ............ Zimbra MTA settings (not cbpolicyd)
   ├─ check_policy_service inet:127.0.0.1:10031 ──►  cbpolicyd
   │        decides: allow / reject / defer / hold      ├─ Access Control
   │        based on the rules you edit in policyd-ui   ├─ Quotas, Accounting
   │                                                    ├─ SPF, HELO checks, Greylisting
   │                                                    └─ (Amavis rules: not used by Zimbra)
   └─ content filter ──► Amavis (SpamAssassin + ClamAV)  Zimbra spam/virus settings (not cbpolicyd)
        ▼
 Mailbox delivery
```

cbpolicyd looks at the **envelope**: sender, recipient, client IP, HELO name and SASL login. It
never reads message content. Spam scoring, virus scanning and RBLs are separate Zimbra components.

### 1.2 Module switches in Zimbra

Each cbpolicyd module has an on/off switch stored as a **server attribute** in Zimbra. Check yours
(as the `zimbra` user):

```bash
zmprov gs $(zmhostname) | grep -i cbpolicyd
grep -A1 -E '^\[(AccessControl|CheckHelo|CheckSPF|Greylisting|Quotas|Accounting|Amavis)\]' /opt/zimbra/conf/cbpolicyd.conf
```

The second command shows what cbpolicyd is **actually running with** (`enable=1` means on), so
treat it as authoritative. policyd-ui reads the same file: modules that are off are tagged
**module off** in its navigation, and their pages show the command to switch them on
([CONFIGURATION.md › \[integration\]](CONFIGURATION.md#integration)).

| UI menu | Module | Zimbra attribute | Config section |
|---|---|---|---|
| Access Control | AccessControl | `zimbraCBPolicydAccessControlEnabled` | `[AccessControl]` |
| Quotas | Quotas | `zimbraCBPolicydQuotasEnabled` | `[Quotas]` |
| Accounting | Accounting | `zimbraCBPolicydAccountingEnabled` | `[Accounting]` |
| SPF Checks | CheckSPF | `zimbraCBPolicydCheckSPFEnabled` | `[CheckSPF]` |
| HELO/EHLO Checks | CheckHelo | `zimbraCBPolicydCheckHeloEnabled` | `[CheckHelo]` |
| Greylisting | Greylisting | `zimbraCBPolicydGreylistingEnabled` | `[Greylisting]` |
| Amavis Integration | Amavis | `zimbraCBPolicydAmavisEnabled` | `[Amavis]` |

**Switch a module on** (example: greylisting):

```bash
zmprov ms $(zmhostname) zimbraCBPolicydGreylistingEnabled TRUE
zmcbpolicydctl restart
grep -A1 '^\[Greylisting\]' /opt/zimbra/conf/cbpolicyd.conf     # expect: enable=1
```

**Switch it off:** same command with `FALSE`, then restart.

> **A rule only works when its module is on.** You can create greylisting rules while greylisting
> is off. They're saved and show as *active* in the UI, but cbpolicyd ignores them until the
> module is enabled. That's useful for preparing a rollout in advance.

**If cbpolicyd itself isn't enabled yet** (fresh server), use the official one-line procedure.
zmconfigd creates the database and starts the service within 1–2 minutes:

```bash
zmprov ms $(zmhostname) +zimbraServiceEnabled cbpolicyd
```

The [Zimbra setup guide](ZIMBRA-SETUP.md) walks through enabling, verifying the Postfix hook, the
sample policies to review first, and installing policyd-ui.

### 1.3 Other cbpolicyd service settings

These are also Zimbra server attributes (`zmprov ms $(zmhostname) <attribute> <value>`, then
`zmcbpolicydctl restart`). policyd-ui doesn't change them, but you should know what they do:

| Attribute | Typical value | Meaning |
|---|---|---|
| `zimbraCBPolicydBindPort` | `10031` | Port Postfix uses to reach cbpolicyd. Must match the `check_policy_service` restriction. |
| `zimbraCBPolicydBypassMode` | `tempfail` | What Postfix does if cbpolicyd fails or is too slow. `tempfail` = defer the mail (senders retry); it's safe because limits are never skipped. `pass` = accept unchecked, so mail keeps flowing but limits are bypassed during the outage. |
| `zimbraCBPolicydBypassTimeout` | `30` | Seconds to wait for cbpolicyd before applying the bypass mode. |
| `zimbraCBPolicydLogLevel` | `3` | Log detail in `/opt/zimbra/log/cbpolicyd.log`. Use `4` temporarily when testing new rules, then go back to `3`. |
| `zimbraCBPolicydMinServers` / `MaxServers` | `4` / `25` | Worker processes. Raise `MaxServers` only on very busy MTAs. |
| `zimbraCBPolicydMinSpareServers` / `MaxSpareServers` | `4` / `12` | Idle workers kept ready. |
| `zimbraCBPolicydMaxRequests` | `1000` | Requests a worker handles before it is recycled. |
| `zimbraCBPolicydTimeoutBusy` / `TimeoutIdle` | `120` / `1020` | Worker time-outs in seconds. |
| `zimbraCBPolicydGreylistingDeferMsg` | *"Greylisting in effect, please come back later"* | Text sent with a greylisting deferral. |
| `zimbraCBPolicydGreylistingBlacklistMsg` | *"Greylisting in effect, sending server blacklisted"* | Text sent to auto-blacklisted senders. |
| `zimbraCBPolicydGreylistingTrainingEnabled` | `FALSE` | **Training mode:** greylisting records what it *would* do without deferring any mail. Turn it on for a trial period before enabling real greylisting (see [Part 8](#part-8-greylisting)). |

### 1.4 What needs a restart

| You change… | Where | Takes effect | Restart |
|---|---|---|---|
| Policies, members, groups, any module rule, any whitelist/blacklist entry, counter resets | **policyd-ui** | immediately | **none** |
| A module on/off, log level, bypass mode, worker settings, greylisting messages, training mode | `zmprov ms …` | after cbpolicyd restarts | `zmcbpolicydctl restart` |
| Enabling or disabling cbpolicyd itself | `zmprov ms $(zmhostname) +/-zimbraServiceEnabled cbpolicyd` | 1–2 minutes (zmconfigd creates the DB, starts/stops it, updates Postfix) | none needed; see [Zimbra setup guide](ZIMBRA-SETUP.md) |
| RBLs, postscreen, spam/virus thresholds (not cbpolicyd) | Zimbra MTA settings | ~1 minute (zmconfigd) | `zmmtactl reload` / `zmamavisdctl restart` |

Restarting cbpolicyd takes a few seconds. With `BypassMode tempfail`, mail arriving during that
moment is deferred and retried, not lost.

### 1.5 Testing safely

**A. Watch the log.** Every cbpolicyd decision is logged:

```bash
tail -f /opt/zimbra/log/cbpolicyd.log
```

To see which policies matched and why, raise the detail temporarily:

```bash
zmprov ms $(zmhostname) zimbraCBPolicydLogLevel 4 && zmcbpolicydctl restart
# ... test ...
zmprov ms $(zmhostname) zimbraCBPolicydLogLevel 3 && zmcbpolicydctl restart
```

**B. Ask cbpolicyd directly, without sending mail.** cbpolicyd speaks Postfix's simple policy
protocol on port 10031. Send it the same attributes Postfix would and read its answer:

```bash
printf 'request=smtpd_access_policy\nprotocol_state=RCPT\nprotocol_name=ESMTP\nclient_address=203.0.113.50\nclient_name=mail.partner.example\nhelo_name=mail.partner.example\nsender=alice@partner.example\nrecipient=bob@example.com\nsasl_username=\nsize=12345\ninstance=test.1\n\n' \
  | nc 127.0.0.1 10031
# answer, e.g.:  action=DUNNO   (no objection)   or   action=REJECT Sorry, ...
```

Change `sender`, `recipient`, `client_address` and `sasl_username` (the login of an
authenticated user) to simulate different cases. `nc` comes from the `nmap-ncat` package on
Rocky/RHEL and `netcat-openbsd` on Ubuntu.

> **Test queries count.** A test request is treated like real mail, so it can increase quota
> counters and create greylisting entries. Use test addresses, and clean up afterwards in
> **Quotas › Usage** (Reset) or the greylisting lists.

**C. Send a real test message** with [swaks](https://github.com/jetmore/swaks), from a machine
outside your network:

```bash
swaks --server mail.example.com --from test@partner.example --to you@example.com
# authenticated submission, to test outbound quotas:
swaks --server mail.example.com:587 --tls --auth-user user@example.com --auth-password '***' \
      --from user@example.com --to someone@gmail.com
```

**D. Roll back** with **Disable** on the rule in policyd-ui (instant), or switch the module off
(restart). policyd-ui also keeps a daily database backup (see the
[User Guide](USER-GUIDE.md#undo-a-mistake)).

---

## Part 2: Policies, members and groups

Every module rule belongs to a **policy**. The policy decides **which messages** the rule applies
to.

### 2.1 Policies

![Policies](screenshots/03-policies.png)

| Field | Values | Meaning |
|---|---|---|
| Name | text | label for humans |
| Priority | `0`–`65535` | evaluation order, **lowest number first** |
| Description | text | free text |
| Status | active / disabled | disabled policies are ignored completely |

**How priority works in practice:**
- **Quotas, Accounting:** every matching rule is checked, in priority order. A rule with *Stop
  after this quota* (`LastQuota`) or *Stop after this rule* (`LastAccounting`) ends checking for
  that module. That's how a **special group with a higher limit** (low priority number) avoids also
  hitting the **standard limit** (higher number).
- **SPF, HELO, Greylisting:** settings left at **inherit** are filled in from other matching
  policies, so define broad defaults once and override single settings in specific policies.
- **Access Control:** a matching rule applies its verdict.

> At log level 4, `cbpolicyd.log` shows the matched policies in evaluation order. Use it to confirm
> the order on your version before relying on precedence.

**Suggested numbering**, leaving gaps for later:

| Range | Use |
|---|---|
| 0–9 | system defaults (Default, Default Internal) |
| 10–19 | broad direction policies (Default Inbound / Outbound) |
| 20–49 | special groups (VIP, bulk senders, restricted users) |
| 50–99 | general rules (standard user rate limit) |
| 100+ | test / temporary policies (keep disabled when unused) |

### 2.2 Members (Source / Destination)

![Policy members](screenshots/04-policy-detail.png)

A policy matches a message when **any** of its member lines matches. A line matches when **both**
Source and Destination match.

| Syntax | Matches | Source | Destination |
|---|---|---|---|
| `any` or empty | everything | ✅ | ✅ |
| `user@example.com` | that address | ✅ sender | ✅ recipient |
| `@example.com` | any address in the domain | ✅ | ✅ |
| `%groupname` | any member of the group | ✅ | ✅ |
| `192.0.2.10`, `192.0.2.0/24` | client IP / network | ✅ | – |
| `$user@example.com` | that SASL-authenticated login | ✅ | – |
| `$*` | any authenticated client | ✅ | – |
| `$-` | unauthenticated clients | ✅ | – |
| `!` prefix | negation, e.g. `!%internal_domains` | ✅ | ✅ |
| comma-separated | any of the items | ✅ | ✅ |

> The `$…` forms are cbpolicyd 2.x syntax. Test them with the method in
> [1.5 B](#15-testing-safely) before relying on them.

**Common patterns**

| Purpose | Source | Destination |
|---|---|---|
| Everything | `any` | `any` |
| Inbound (internet → us) | `!%internal_ips,!%internal_domains` | `%internal_domains` |
| Outbound (us → internet) | `%internal_ips,%internal_domains` | `!%internal_domains` |
| Internal (us → us) | `%internal_ips,%internal_domains` | `%internal_domains` |
| Authenticated users sending out | `$*` | `!%internal_domains` |
| One user, any destination | `alice@example.com` | `any` |
| A group of users, outbound only | `%vip_senders` | `!%internal_domains` |

### 2.3 Groups

![Groups](screenshots/05-groups.png)

A group is a reusable list, referenced as `%name`. Members are one per line: `@domain`,
`user@domain` or an IP/CIDR.

**Example groups:**

| Group | Members | Used in |
|---|---|---|
| `internal_domains` | `@example.com`, `@example.org` | almost every policy |
| `internal_ips` | `127.0.0.1`, `192.0.2.0/24` (office), `198.51.100.0/24` (VPN) | outbound / internal policies |
| `vip_senders` | `ceo@example.com`, `noreply@example.com` | VIP rate-limit policy |
| `local_only_users` | `intern1@example.com`, `kiosk@example.org` | "local delivery only" policy |

> policyd-ui won't let you rename or delete a group while a policy member still references it,
> because that would silently change what the policy matches.

---

## Part 3: Access Control

**Module:** AccessControl. **Zimbra switch:** `zimbraCBPolicydAccessControlEnabled`.

Gives a fixed verdict to every message matching a policy: allow, reject, hold, discard and so on.
Use it for hard rules that don't depend on counting.

![Access control](screenshots/07-access-control.png)

### Fields

| Field | Values | Meaning |
|---|---|---|
| Policy | a policy | which messages the rule applies to |
| Name | text | label |
| Verdict | `REJECT`, `DEFER`, `HOLD`, `DISCARD`, `FILTER`, `REDIRECT`, `OK` | what happens (table below) |
| Data | text | message to the sender, or the target for FILTER/REDIRECT |
| Comment | text | notes |

| Verdict | Result for the sender | Use for |
|---|---|---|
| `REJECT` | permanent error (5xx) with the *Data* text | forbidden traffic |
| `DEFER` | temporary error (4xx), the sender retries | temporary blocks, maintenance |
| `HOLD` | accepted, kept in Postfix's hold queue | review before delivery |
| `DISCARD` | accepted and silently dropped | known junk (use sparingly) |
| `FILTER` | handed to the Postfix transport in *Data* | special processing |
| `REDIRECT` | delivered to the address in *Data* | redirect a mailbox |
| `OK` | explicitly allowed | exceptions |

### Examples

**Example 3.1: Some users may only mail internal addresses**

1. Group `local_only_users`: `intern1@example.com`, `kiosk@example.org`
2. Policy *Local delivery only*, priority `30`. Member: Source `%local_only_users`, Destination
   `!%internal_domains`
3. Access Control rule:

| Field | Value |
|---|---|
| Policy | Local delivery only |
| Name | Block external mail |
| Verdict | `REJECT` |
| Data | `Sorry, you are not allowed to send email to external domains` |

**Example 3.2: Hold all outbound mail of a suspected compromised account for review**

Policy *Suspect account*, priority `25`, Source `bob@example.com`, Destination `!%internal_domains`.
Access rule: Verdict `HOLD`, Data `Held for security review`. Release or delete the held mail in
Zimbra's mail queue, then **Disable** the rule.

**Example 3.3: Block a former partner domain**

Policy *Blocked senders*, Source `@badpartner.example`, Destination `%internal_domains`.
Verdict `REJECT`, Data `Mail from your domain is not accepted`.

**Example 3.4: Temporarily defer mail to a mailbox being migrated**

Policy *Migration*, Source `any`, Destination `sales@example.com`. Verdict `DEFER`, Data
`Mailbox under maintenance, please retry later`. Senders retry automatically. Disable the rule
when you're done.

---

## Part 4: Quotas (rate limits)

**Module:** Quotas. **Zimbra switch:** `zimbraCBPolicydQuotasEnabled`.

Limits how many messages (or how many bytes) someone may send within a sliding time window. It's
the most important defence against a **compromised account** being used for spam.

![Quotas](screenshots/15-quotas.png)

### Quota fields

| Field | Values | Meaning |
|---|---|---|
| Policy | a policy | whose mail is counted |
| Name | text | label |
| Track | see below | **who** gets their own counter |
| Period (s) | seconds | length of the sliding window: `3600` = 1 hour, `86400` = 1 day |
| Verdict | `REJECT`, `DEFER`, `HOLD`, `DISCARD`, `FILTER` | what happens when the limit is exceeded |
| Message (Data) | text | text returned to the sender |
| Stop after this quota | yes / no | don't check lower-priority quotas after this one |

**Track: who is counted**

| Track | One counter per… | Typical use |
|---|---|---|
| `Sender:user@domain` | sender address | per-user outbound limit (most common) |
| `Sender:@domain` | sender domain | per-domain limit, e.g. for hosted customer domains |
| `SASLUsername` | authenticated login | per-login limit, catches sender-address spoofing by authenticated users |
| `SenderIP:/32` | client IP | per-host limit, e.g. for internal application servers |
| `SenderIP:/24` | /24 network | per-network limit |
| `Recipient:user@domain` | recipient address | protect a mailbox from floods |
| `Recipient:@domain` | recipient domain | limit what you send to one external domain |
| `Policy` | whole policy (one shared counter) | global cap for all senders in a policy |

### Limits

![Quota limits](screenshots/16-quota-detail.png)

A quota needs **at least one limit**:

| Limit type | Counts | Example |
|---|---|---|
| `MessageCount` | messages | `300` |
| `MessageCumulativeSize` | bytes | `524288000` (500 MB) |

> **Size limits:** cbpolicyd can only count size if Postfix passes it a message size. At the
> recipient stage, that's the size the client *declared* (it may be 0). Check that your MTA calls
> cbpolicyd at the end-of-data stage too before relying on `MessageCumulativeSize`, and test with
> [1.5 C](#15-testing-safely).

### How counting works (decay)

Counters **drain continuously**: over one *Period*, a counter loses its *Limit*. With 300 per
day, a user who sent 300 messages may send again gradually: about 12 more per hour, or the full
300 a day later. There's no midnight reset. **Quotas › Usage** shows the stored value and an
estimate of the current one, and **Reset** clears a counter at once.

![Quota usage](screenshots/17-quota-usage.png)

### Examples

**Example 4.1: Standard outbound limit for everybody (300/day)**

| Object | Values |
|---|---|
| Policy | *Standard user rate limit*, priority `50`. Member: Source `%internal_domains`, Destination `!%internal_domains` |
| Quota | Track `Sender:user@domain`, Period `86400`, Verdict `REJECT`, Message `Sorry, your daily sending limit has been reached.` |
| Limit | `MessageCount` = `300` |

**Example 4.2: Burst protection (100/hour) on top of the daily limit**

Add a **second quota** to the same policy: Track `SASLUsername`, Period `3600`, Verdict `DEFER`,
Message `Too many messages this hour, please try later.`, Limit `MessageCount` = `100`.
`DEFER` means the user's mail client retries automatically, so a legitimate user just sees a
delay, while a spam run is slowed down at once.

**Example 4.3: Higher limit for selected users (VIP 5000/day)**

| Object | Values |
|---|---|
| Group | `vip_senders`: `ceo@example.com`, `noreply@example.com` |
| Policy | *VIP senders*, priority `20` (*before* the standard policy). Member: Source `%vip_senders`, Destination `!%internal_domains` |
| Quota | Track `Sender:user@domain`, Period `86400`, Verdict `REJECT`, **Stop after this quota = yes** |
| Limit | `MessageCount` = `5000` |

Without *Stop after this quota*, VIP users would **also** hit the standard 300/day limit.

**Example 4.4: Per-domain cap for a hosted customer domain (10,000/day)**

Policy *Customer domain*, Source `@customer.example`, Destination `any`. Quota Track
`Sender:@domain`, Period `86400`, Limit `MessageCount` = `10000`. All users of that domain share
the cap.

**Example 4.5: Limit an internal application server by IP (2,000/hour)**

Policy *App server*, Source `192.0.2.50`, Destination `any`. Quota Track `SenderIP:/32`, Period
`3600`, Verdict `DEFER`, Limit `MessageCount` = `2000`.

**Example 4.6: Protect a mailbox from floods (200 messages/hour inbound)**

Policy *Protect support mailbox*, Source `!%internal_domains`, Destination `support@example.com`.
Quota Track `Recipient:user@domain`, Period `3600`, Verdict `DEFER`, Limit `MessageCount` = `200`.

**Example 4.7: Outbound volume cap of 500 MB/day per user**

Same policy as 4.1, extra quota Track `Sender:user@domain`, Period `86400`, Limit
`MessageCumulativeSize` = `524288000`. Read the size-limit note above first.

### Everyday operations

| Task | How |
|---|---|
| A user is blocked but legitimate | **Quotas › Usage**: filter by address, tick *sure*, **Reset** |
| Raise one user's limit | add them to the VIP group (Example 4.3) |
| Spot a compromised account | **Dashboard › Top quota usage**: an account suddenly near 100% at odd hours. Reset its password in Zimbra first, then reset the counter. |
| Pause a limit | **Disable** the quota or the limit |

---

## Part 5: Accounting

**Module:** Accounting. **Zimbra switch:** `zimbraCBPolicydAccountingEnabled` (off by default).

Like quotas, but counted per **calendar period** (day, week or month) instead of a sliding
window. Use it for **allowances** such as "6,000 messages per month per user", or simply for
**reporting** (set no limits and just read the counters).

![Accounting](screenshots/18-accounting.png)

### Fields

| Field | Values | Meaning |
|---|---|---|
| Policy | a policy | whose mail is counted |
| Name | text | label |
| Track | as in quotas, e.g. `Sender:user@domain` | who gets their own counter |
| Period | Daily / Weekly / Monthly | calendar period; counters start fresh each period |
| Count limit | number or empty | messages per period (empty = no count limit) |
| Cumulative size limit | number or empty | size per period (the cbpolicyd 2.1 schema documents this in **KB**) |
| Verdict / Data | as in quotas | what happens when a limit is exceeded |
| Stop after this rule | yes / no | don't evaluate lower-priority accounting rules |

### Examples

**Example 5.1: Monthly allowance of 6,000 messages per user**

Policy as in Example 4.1. Accounting: Track `Sender:user@domain`, Period **Monthly**, Count limit
`6000`, Verdict `REJECT`, Data `Monthly sending allowance used up`.

**Example 5.2: Reporting only (who sends how much per week)**

Accounting with Period **Weekly** and **no limits**. Read **Accounting › Usage** at the end of
each week. Nothing is ever blocked.

![Accounting usage](screenshots/19-accounting-usage.png)

### Enabling it

```bash
zmprov ms $(zmhostname) zimbraCBPolicydAccountingEnabled TRUE
zmcbpolicydctl restart
```

**Quotas or Accounting?** Use **Quotas** for abuse protection, because they react within minutes.
Use **Accounting** for business allowances and statistics. Both can run together.

---

## Part 6: SPF checks

**Module:** CheckSPF. **Zimbra switch:** `zimbraCBPolicydCheckSPFEnabled`.

Checks the sender domain's SPF record: *is this server allowed to send mail for that domain?*
It can **add a header** for later filters, or **reject** failures outright.

![SPF](screenshots/11-spf.png)

### Fields

| Field | Values | Meaning |
|---|---|---|
| Policy | a policy | **use an inbound policy only** |
| Name | text | label |
| Use SPF | inherit / yes / no | perform the SPF lookup |
| Reject failed SPF | inherit / yes / no | reject when the result is a hard fail (`-all`) |
| Add SPF header | inherit / yes / no | add a `Received-SPF:` header with the result |

### Examples

**Example 6.1: Observe mode (recommended first step)**

| Field | Value |
|---|---|
| Policy | Default Inbound |
| Name | Inbound SPF - observe |
| Use SPF | yes |
| Reject failed SPF | **no** |
| Add SPF header | yes |

Incoming mail gets a `Received-SPF: pass/fail/softfail/neutral/none` header, and nothing is
blocked. Zimbra's SpamAssassin also scores SPF results, so failures already count towards the
spam score.

**Example 6.2: Enforcing mode (after 1–2 weeks of observation)**

Same rule with **Reject failed SPF = yes**. Before switching, look for legitimate mail with
`Received-SPF: fail`. **Forwarded mail and some mailing lists legitimately fail SPF**, which is
why many sites stay in observe mode for good.

**Example 6.3: Exempt a partner with a broken SPF record**

Policy *Partner exceptions*, Source `@partner.example`, Destination `%internal_domains`, with a
**higher priority number** than Default Inbound. SPF rule: Use SPF `no`. Check the order in the
log at level 4 (see [1.5 A](#15-testing-safely)).

> **Don't attach SPF to outbound or internal policies.** Your own users' submissions don't need
> SPF checks, and authenticated clients from home networks would fail them.

When the module is already enabled, an SPF rule **takes effect the moment you save it**.

---

## Part 7: HELO/EHLO checks

**Module:** CheckHelo. **Zimbra switch:** `zimbraCBPolicydCheckHeloEnabled`.

Checks the name a client announces in its `HELO`/`EHLO` command. Spam bots often forge it,
randomise it, or use your own server's name.

### Configure

![HELO check](screenshots/08-helo-check.png)

| Field | Values | Meaning |
|---|---|---|
| Use blacklist | inherit / yes / no | reject clients whose HELO is in the **HELO blacklist** |
| Blacklist period (s) | seconds or empty | how long an offending client stays blocked; empty = only the current connection |
| Use HELO randomization prevention (HRP) | inherit / yes / no | detect clients that keep changing their HELO name |
| HRP period (s) | seconds | the window for counting different HELO names |
| HRP limit | number | more than this many different HELOs from one client within the period means reject |
| Reject invalid HELO | inherit / yes / no | reject syntactically invalid names |
| Reject IP as HELO | inherit / yes / no | reject a bare IP instead of a hostname (RFC requires `[192.0.2.1]` form) |
| Reject unresolvable HELO | inherit / yes / no | reject names that don't resolve in DNS |

### Blacklist and whitelist

| List | Entry format | Purpose |
|---|---|---|
| **Blacklist** | a HELO name, e.g. `localhost`, `mail.example.com` | names no external server may legitimately use |
| **Whitelist** | `SenderIP:203.0.113.10` or `SenderIP:203.0.113.0/24` | clients exempt from all HELO checks |

![HELO blacklist](screenshots/09-helo-blacklist.png)

### Examples

**Example 7.1: Block servers impersonating you (safe, high value)**

1. **Blacklist:** add `localhost`, `localhost.localdomain`, `127.0.0.1`, `[127.0.0.1]`, plus
   **your own MX names** (`mail.example.com`, `mail1.example.com`) and **your public IP** in
   brackets.
2. Rule on **Default Inbound**: Use blacklist `yes`, Blacklist period `86400`, everything else
   `inherit`.

No legitimate external server says HELO with *your* name, so this catches a lot of forged mail
with almost no false positives.

**Example 7.2: Stop HELO-randomising bots**

Same rule: Use HRP `yes`, HRP period `3600`, HRP limit `5`.

**Example 7.3: RFC compliance (careful)**

Reject invalid `yes`, Reject IP `yes`, Reject unresolvable **`no`**. Many legitimate but badly
configured servers announce unresolvable names, so enable that one only after observation, if at
all.

**Example 7.4: Exempt a partner's badly configured server**

Whitelist: `SenderIP:203.0.113.10`, comment `Partner relay - announces 'localhost'`.

> **Never attach HELO checks to policies your own users or internal servers match.** Mail clients
> on laptops announce odd names. Inbound only.

---

## Part 8: Greylisting

**Module:** Greylisting. **Zimbra switch:** `zimbraCBPolicydGreylistingEnabled`.

The first message from an unknown combination of *sending network + sender + recipient* gets a
temporary error. Real mail servers retry after a few minutes and get through, while many spam bots
never retry. It's very effective, at the cost of **a delay on first contact**.

![Greylisting](screenshots/12-greylisting.png)

### Fields

| Field | Values | Meaning |
|---|---|---|
| Use greylisting | inherit / yes / no | turn greylisting on for this policy |
| Greylist period (s) | e.g. `240` | how long a new combination is deferred |
| Track | e.g. `SenderIP:/24` | how to group sending hosts (`/24` copes with providers that retry from a different IP in the same network) |
| Auth validity (s) | e.g. `604800` | how long a combination that passed stays trusted |
| Unauth validity (s) | e.g. `86400` | how long an unconfirmed combination is remembered |
| Use auto-whitelist | inherit / yes / no | automatically trust sources that reliably retry |
| AWL period / count / % | e.g. `604800` / `100` / `90` | look back *period* seconds; after *count* triplets with ≥ *%* passing, whitelist the source |
| Use auto-blacklist | inherit / yes / no | automatically block sources that mostly fail |
| ABL period / count / % | e.g. `604800` / `100` / `50` | look back *period*; after *count* triplets with < *%* passing, blacklist the source |

### Lists

| List | Managed by | Use |
|---|---|---|
| **Whitelist** | you: `SenderIP:203.0.113.10`, `SenderIP:203.0.113.0/24` | big providers, partners, monitoring, anything time-critical |
| **Auto-whitelist** | cbpolicyd (you can delete entries) | delete to make a source go through greylisting again |
| **Auto-blacklist** | cbpolicyd (you can delete entries) | delete to **unblock** a sender |

![Greylisting whitelist](screenshots/13-greylisting-whitelist.png)

### Recommended rollout

1. **Whitelist first:** partners, payment/booking providers, monitoring, your own other sites.
2. **Create the rule** on **Default Inbound** (Example 8.1). While the module is off it has no
   effect.
3. **Training mode:** run greylisting in record-only mode for a week:
   ```bash
   zmprov ms $(zmhostname) zimbraCBPolicydGreylistingTrainingEnabled TRUE zimbraCBPolicydGreylistingEnabled TRUE
   zmcbpolicydctl restart
   ```
   The auto-whitelist fills up with your regular correspondents, without any mail being delayed.
4. **Go live:**
   ```bash
   zmprov ms $(zmhostname) zimbraCBPolicydGreylistingTrainingEnabled FALSE
   zmcbpolicydctl restart
   ```
5. **Tell users** that a first message from a brand-new sender may arrive a few minutes late.

### Examples

**Example 8.1: Standard inbound greylisting**

| Field | Value |
|---|---|
| Policy | Default Inbound |
| Use greylisting | yes |
| Greylist period | `240` |
| Track | `SenderIP:/24` |
| Auth validity | `604800` (7 days) |
| Unauth validity | `86400` (1 day) |
| Use auto-whitelist | yes, period `604800`, count `100`, percentage `90` |
| Use auto-blacklist | no (enable later, once you trust the data) |

**Example 8.2: Never greylist one important mailbox**

Policy *No greylisting for support*, Source `any`, Destination `support@example.com`, with a
higher priority number than Default Inbound. Greylisting rule: Use greylisting `no`.

---

## Part 9: Amavis rules (and why Zimbra ignores them)

**Module:** Amavis. **Zimbra switch:** `zimbraCBPolicydAmavisEnabled` (off by default).

cbpolicyd can hold per-policy Amavis settings (spam levels, subject tags, bypass options,
quarantine, banned files and more), each with a **mode**:

| Mode | Effect |
|---|---|
| inherit | use the value from another matching policy |
| merge | lists only: combine with the inherited list |
| overwrite | use the value given here |

![Amavis](screenshots/20-amavis.png)

**In Zimbra these rules have no effect.** They only work if amavisd is set up to ask cbpolicyd for
its settings, and Zimbra's Amavis isn't. Check it on your server:

```bash
grep -il policyd /opt/zimbra/conf/amavisd.conf*    # no output = Amavis doesn't use cbpolicyd
```

policyd-ui runs this check for you. It reads `amavisd.conf` and `cbpolicyd.conf`, and when the
integration isn't there it shows the Amavis pages **greyed out** with the reasons, and refuses
changes. If you do run a patched amavisd with cbpolicyd's `amavisd-policyd.pm`, the pages are
editable as normal.

![Amavis not in use](screenshots/25-amavis-not-in-use.png)

Rows such as *"Default system amavis policy"* are usually sample data created when cbpolicyd was
set up. Leave the module off, and manage Amavis through **Zimbra's own settings**, which its Amavis
actually reads:

| Goal | Zimbra setting | Example | Apply |
|---|---|---|---|
| Spam "tag" threshold | `zimbraSpamTagPercent` | `zmprov mcf zimbraSpamTagPercent 20` | `zmamavisdctl restart` |
| Spam "kill" threshold | `zimbraSpamKillPercent` | `zmprov mcf zimbraSpamKillPercent 75` | `zmamavisdctl restart` |
| Subject tag | `zimbraSpamSubjectTag` | `zmprov mcf zimbraSpamSubjectTag "[SPAM]"` | `zmamavisdctl restart` |
| Always accept a sender | `amavisWhitelistSender` (domain/account) | `zmprov md example.com +amavisWhitelistSender partner@good.example` | `zmamavisdctl restart` |
| Always junk a sender | `amavisBlacklistSender` | `zmprov md example.com +amavisBlacklistSender @spammy.example` | `zmamavisdctl restart` |
| Block attachment types | `zimbraMtaBlockedExtension` | `zmprov mcf +zimbraMtaBlockedExtension exe` | `zmamavisdctl restart` |
| Your own SpamAssassin rules | `/opt/zimbra/data/spamassassin/localrules/sauser.cf` | add rules or scores | `zmamavisdctl restart` |

> zmconfigd usually applies LDAP changes within a minute or so. The restart commands make it
> immediate. Verify the exact attribute names on your Zimbra version with `zmprov desc -a <name>`.

---

## Part 10: A complete layered setup

A typical Zimbra deployment combining the modules (priorities in brackets):

| # | Policy (priority) | Members (Source → Destination) | Rules |
|---|---|---|---|
| 1 | Default (5) | any → any | (holder for global defaults) |
| 2 | Default Inbound (10) | `!%internal_ips,!%internal_domains` → `%internal_domains` | SPF observe (6.1), HELO blacklist (7.1), greylisting (8.1, after training) |
| 3 | Default Outbound (10) | `%internal_ips,%internal_domains` → `!%internal_domains` | – |
| 4 | VIP senders (20) | `%vip_senders` → `!%internal_domains` | Quota 5000/day, **Stop after this quota** |
| 5 | Bulk senders (25) | `%bulk_senders` → `!%internal_domains` | Quota 2000/day, **Stop after this quota** |
| 6 | Local delivery only (30) | `%local_only_users` → `!%internal_domains` | Access Control REJECT |
| 7 | Standard user rate limit (50) | `%internal_domains` → `!%internal_domains` | Quota 300/day + 100/hour burst; optional monthly accounting |

**Results:**
- **Every external message** is SPF-tagged, HELO-checked and, once enabled, greylisted.
- **Every internal user** is capped at 300/day and 100/hour, **unless** they're in a VIP or bulk
  group, which have their own higher caps.
- **Restricted users** can't mail outside at all.

---

## Part 11: Quick reference tables

### Module switches (Zimbra server attributes)

```bash
zmprov ms $(zmhostname) zimbraCBPolicydAccessControlEnabled TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydQuotasEnabled        TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydAccountingEnabled    TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydCheckSPFEnabled      TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydCheckHeloEnabled     TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydGreylistingEnabled   TRUE|FALSE
zmprov ms $(zmhostname) zimbraCBPolicydGreylistingTrainingEnabled TRUE|FALSE
zmcbpolicydctl restart
```

### Verdicts

| Verdict | Quotas | Accounting | Access Control | Sender sees |
|---|---|---|---|---|
| `REJECT` | ✅ | ✅ | ✅ | permanent error + message |
| `DEFER` | ✅ | ✅ | ✅ | temporary error, retries |
| `HOLD` | ✅ | ✅ | ✅ | accepted (held for review) |
| `DISCARD` | ✅ | ✅ | ✅ | accepted (silently dropped) |
| `FILTER` | ✅ | ✅ | ✅ | accepted (special transport) |
| `REDIRECT` | – | – | ✅ | accepted (delivered elsewhere) |
| `OK` | – | – | ✅ | accepted |

### Track values

| Track | Quotas | Accounting | Greylisting |
|---|---|---|---|
| `Sender:user@domain` | ✅ | ✅ | – |
| `Sender:@domain` | ✅ | ✅ | – |
| `SASLUsername` | ✅ | ✅ | – |
| `SenderIP:/32`, `SenderIP:/24` | ✅ | ✅ | ✅ |
| `Recipient:user@domain`, `Recipient:@domain` | ✅ | ✅ | – |
| `Policy` | ✅ | ✅ | – |

### Where things live

| Item | Location |
|---|---|
| cbpolicyd database | `/opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb` |
| Generated cbpolicyd config | `/opt/zimbra/conf/cbpolicyd.conf` (don't edit; regenerated from Zimbra settings) |
| cbpolicyd log | `/opt/zimbra/log/cbpolicyd.log` |
| cbpolicyd control | `zmcbpolicydctl start | stop | restart | status` |
| policyd-ui audit log | `/opt/zimbra/log/policyd-ui.log` |
| policyd-ui daily backups | `/opt/zimbra/data/cbpolicyd/ui-backups/` |
