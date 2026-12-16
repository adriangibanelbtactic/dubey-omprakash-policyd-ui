# User guide

This guide explains how cbpolicyd thinks and walks through every page of policyd-ui, with the
everyday tasks mail admins actually do.

- [Concepts: how cbpolicyd works](#concepts-how-cbpolicyd-works)
- [The interface](#the-interface)
- [Dashboard](#dashboard)
- [Policies › Main](#policies--main)
- [Policies › Groups](#policies--groups)
- [Access Control](#access-control)
- [HELO/EHLO Checks](#heloehlo-checks)
- [SPF Checks](#spf-checks)
- [Greylisting](#greylisting)
- [Quotas](#quotas)
- [Accounting](#accounting)
- [Amavis Integration](#amavis-integration)
- [Read-only accounts](#read-only-accounts)
- [Common tasks (recipes)](#common-tasks-recipes)

> policyd-ui edits cbpolicyd's **SQLite** database directly; MySQL/MariaDB/PostgreSQL back-ends aren't
> supported (see [ARCHITECTURE.md › Limitations](ARCHITECTURE.md#limitations)).
>
> The screenshots use the fictitious demo database from `scripts/make_demo_db.py`.
>
> For every field of every module, the Zimbra commands to enable modules, and worked examples, see the
> **[Module reference](MODULE-REFERENCE.md)**.

---

## Concepts: how cbpolicyd works

For every message, Postfix asks cbpolicyd *"may this go through?"*. cbpolicyd answers using
four building blocks:

1. **Policies.** A policy is a named rule with a **priority**. cbpolicyd evaluates the policies
   that match a message in priority order, **lowest number first**.
2. **Members** decide **which messages a policy matches**, using a **Source** (sender side) and a
   **Destination** (recipient side). A policy can have several member lines; a message matches if
   any line matches.
3. **Groups** are reusable lists (of domains, addresses or IP ranges) referenced in members as
   `%groupname`.
4. **Modules** attach behaviour to a policy: Access Control, HELO/EHLO checks, SPF checks,
   Greylisting, Quotas, Accounting and Amavis rules. A module row always belongs to one policy.

### Member syntax

Source and Destination accept a comma-separated list of the following. Prefix any item with `!`
to negate it.

| Item | Matches |
|---|---|
| `any` (or empty) | everything |
| `%internal_domains` | any member of the group `internal_domains` |
| `@example.com` | any address in that domain |
| `user@example.com` | that exact address |
| `192.0.2.10`, `192.0.2.0/24` | that client IP or network (Source only) |
| `$user@example.com`, `$*` | that SASL-authenticated user / any authenticated user (Source only; cbpolicyd 2.x syntax) |

**Example:** Source `%internal_ips,%internal_domains`, Destination `!%internal_domains` means
"mail sent by us to anybody outside": an outbound policy.

### How modules combine

A message usually matches several policies, for example *Default*, *Default Outbound* and a
special group. Each module combines them in its own way:

- **Quotas and Accounting:** every matching rule is counted and checked. A rule marked
  *Stop after this quota* (`LastQuota`) or *Stop after this rule* (`LastAccounting`) stops
  cbpolicyd from evaluating lower-priority rules of that module.
- **HELO, SPF, Greylisting, Amavis:** settings use **inherit**. A value left as *inherit* is taken
  from another matching policy, so you can define defaults once in a broad policy and override
  single settings in specific ones.
- **Access Control:** a matching rule applies its verdict to the message.

> These rules summarise cbpolicyd's behaviour. For edge cases, check the documentation shipped with
> your cbpolicyd version, and test changes on one policy first.

Changes take effect straight away. cbpolicyd reads its database as mail flows, so there's no
reload. If your build caches rules, restart it with `zmcbpolicydctl restart`.

### Verdicts

| Verdict | Effect |
|---|---|
| `REJECT` | permanent refusal (5xx). The *Data/Message* text is returned to the sender. |
| `DEFER` | temporary refusal (4xx). The sender retries later. |
| `HOLD` | accept, but put the message in Postfix's hold queue for review |
| `DISCARD` | accept and silently drop |
| `FILTER` | hand the message to the transport named in *Data* |
| `REDIRECT` | deliver to the address in *Data* (Access Control) |
| `OK` | explicitly allow (Access Control) |

---

## The interface

![Policies](screenshots/03-policies.png)

| Area | Use |
|---|---|
| **Top bar** | product name, your user name (with a **READ-ONLY** badge for viewers) and **Sign out** |
| **Breadcrumb** | where you are, e.g. *Home › Quotas › Configure › Standard daily limit* |
| **Navigation tree** | the same menu as the PHP WebUI, grouped by module. The current page is highlighted. Modules that aren't running on this server are greyed and tagged *module off* or *not in use* (see [Module status](#module-status)). |
| **List view** | one row per item. Click the name to open it. Status badge: *active* / *disabled* |
| **Row buttons** | **Edit**, **Enable/Disable** (no data lost) and **Delete** (tick **sure** first) |
| **Add panel** | at the bottom of each list, a form to create a new item |
| **Messages** | green-blue confirmation or red error at the top of the page after every action |

![Validation error](screenshots/22-validation-error.png)

Errors explain exactly what's wrong; here, an invalid *Track* value. Nothing is written when an
error is shown.

### Module status

policyd-ui reads cbpolicyd's `cbpolicyd.conf` and amavisd's `amavisd.conf` (read-only) to tell which
features are really working on this server, so you don't spend time on rules that do nothing.

| Tag | Meaning | What you can do |
|---|---|---|
| *(none)* | the module is on, or it couldn't be checked | everything, as normal |
| **module off** | the module is switched off in cbpolicyd: its rules are stored but **not enforced** | edit as normal, to prepare rules before switching it on; the page shows the `zmprov` command to switch it on |
| **not in use** | Amavis only: amavisd doesn't take its settings from cbpolicyd | look only; options are shown greyed out and changes are refused ([details](#amavis-integration)) |

![Module off](screenshots/26-module-off.png)

The tags change by themselves once the module is switched on and cbpolicyd is restarted: there is
no need to restart policyd-ui. Settings: [CONFIGURATION.md › \[integration\]](CONFIGURATION.md#integration).

---

## Dashboard

![Dashboard](screenshots/02-dashboard.png)

- **Tiles:** for each module, the number of rows and how many are active. Click a tile to open its
  list. A *module off* or *not in use* tag means the rules on that tile aren't being enforced (see
  [Module status](#module-status)).
- **Top quota usage:** the ten senders closest to a quota limit, so you can spot a compromised
  account or a user about to be blocked. See [Quota usage](#quota-usage).

---

## Policies › Main

![Policies list](screenshots/03-policies.png)

| Field | Meaning |
|---|---|
| **Name** | label for humans |
| **Priority** | evaluation order. `0` runs first. Several policies may share a priority. |
| **Description** | free text |
| **Status** | disabled policies are ignored by cbpolicyd |

Open a policy to edit it, manage its **members** and see what **uses** it:

![Policy detail](screenshots/04-policy-detail.png)

- **Members:** add a line under *Add member*. Each existing line has *Edit* (inline),
  *Disable* and *Delete*.
- **Used by:** every quota, access rule, HELO/SPF/greylisting check, accounting rule and Amavis
  rule that belongs to this policy, with links.
- **Delete:** refused while anything is listed under *Used by*. The members go with the policy.

![Delete refused](screenshots/23-delete-protected.png)

> Prefer **Disable** to Delete. It's instant, reversible and keeps the history.

## Policies › Groups

![Groups](screenshots/05-groups.png)

A group is a reusable list referenced as `%name` in policy members.

![Group detail](screenshots/06-group-detail.png)

| Field | Meaning |
|---|---|
| **Name** | letters, digits, `_ . -`. Used as `%name`. |
| **Members** | one entry per line: `@domain`, `user@domain` or an IP/CIDR |
| **Referenced by policies** | the policies whose members mention `%name` |

The console refuses to **rename** or **delete** a group while a policy member references it,
because that would silently break the policy.

---

## Access Control

![Access control](screenshots/07-access-control.png)

Gives a fixed verdict to every message that matches a policy. Typical use: *users in
`%local_only_users` may not send outside*. The rule is attached to the *Local delivery only*
policy (Source `%local_only_users`, Destination `!%internal_domains`) with verdict `REJECT` and a
message.

| Field | Meaning |
|---|---|
| **Policy** | which policy this rule belongs to |
| **Verdict** | see [Verdicts](#verdicts) |
| **Data** | message returned to the sender, or the target for FILTER/REDIRECT |

---

## HELO/EHLO Checks

### Configure

![HELO check](screenshots/08-helo-check.png)

| Field | Meaning |
|---|---|
| **Use blacklist** | reject clients whose HELO is in the HELO blacklist |
| **Blacklist period (s)** | how long an offending client stays blacklisted (empty = check live only) |
| **Use HELO randomization prevention (HRP)** | stop clients that keep changing their HELO name |
| **HRP period / HRP limit** | within *period* seconds, more than *limit* different HELOs from one client is rejected |
| **Reject invalid / IP / unresolvable HELO** | RFC-compliance checks on the HELO name |

Each yes/no setting has three states: **inherit** (take the value from another matching policy),
**yes** or **no**.

### Blacklist

![HELO blacklist](screenshots/09-helo-blacklist.png)

HELO names nobody outside should ever use, such as `localhost` or your own server name. A client
announcing one of these is almost certainly forging.

### Whitelist

![HELO whitelist](screenshots/10-helo-whitelist.png)

Clients exempt from HELO checks, written as `SenderIP:203.0.113.10` or `SenderIP:203.0.113.0/24`.
Use it for partners with badly configured mail servers.

---

## SPF Checks

![SPF](screenshots/11-spf.png)

| Field | Meaning |
|---|---|
| **Use SPF** | look up the sender domain's SPF record |
| **Reject failed SPF** | reject when SPF says the client isn't allowed (`-all` fail) |
| **Add SPF header** | add a `Received-SPF` header so later filters (Amavis, users) can see the result |

---

## Greylisting

### Configure

![Greylisting](screenshots/12-greylisting.png)

Greylisting temporarily defers mail from unknown sender/recipient/IP combinations. Real mail
servers retry and get through; many spam bots don't.

| Field | Meaning |
|---|---|
| **Use greylisting** | turn it on for this policy |
| **Greylist period (s)** | how long a new combination is deferred (240 s is common) |
| **Track** | how to group senders, e.g. `SenderIP:/24` treats a whole /24 as one sender |
| **Auth / Unauth validity (s)** | how long a combination that passed stays trusted |
| **Auto-whitelist** (use, period, count, %) | automatically whitelist sources that reliably retry |
| **Auto-blacklist** (use, period, count, %) | automatically blacklist sources that mostly fail |

### Whitelist

![Greylisting whitelist](screenshots/13-greylisting-whitelist.png)

Sources that skip greylisting, such as big providers, partners or monitoring. Format
`SenderIP:203.0.113.10`.

### Auto-whitelist / Auto-blacklist

![Auto-whitelist](screenshots/14-greylisting-autowhitelist.png)

These entries are learned by cbpolicyd, so you can't add them by hand. Delete an
**auto-blacklist** entry to unblock a sender, or an **auto-whitelist** entry to make a source go
through greylisting again.

---

## Quotas

Quotas are cbpolicyd's **rate limits**. They're the main defence against a compromised account
sending spam.

### Configure

![Quotas](screenshots/15-quotas.png)

| Field | Meaning |
|---|---|
| **Track** | *who* is counted: `Sender:user@domain` (each address), `Sender:@domain` (each domain), `SASLUsername` (each login), `SenderIP:/32` or `/24`, `Recipient:...`, or `Policy` (one shared counter) |
| **Period (s)** | the window. `86400` is per day, `3600` per hour. |
| **Verdict** | what happens when the limit is reached, usually `REJECT` or `DEFER` |
| **Message** | text returned to the sender |
| **Stop after this quota** | when this quota applies, don't check lower-priority quotas |

Open a quota to manage its **limits**:

![Quota detail](screenshots/16-quota-detail.png)

| Limit type | Counts |
|---|---|
| `MessageCount` | messages |
| `MessageCumulativeSize` | bytes |

A quota with no limits does nothing. Add at least one.

### Quota usage

![Quota usage](screenshots/17-quota-usage.png)

Every tracked sender, sorted by how close they are to the limit:

- **Stored** is the raw counter in the database.
- **Est. now** is the estimated current value. cbpolicyd lets counters *decay* steadily: a
  counter falls by its limit over one period. For example, with a limit of 300/day, 12 hours
  after the last message, 150 has drained away. *Est. now* applies the same rule.
- **Usage bar:** green below 75%, amber from 75%, red at 100%.
- **Reset** (tick **sure**) deletes that sender's counter, which **unblocks them at once**.
  cbpolicyd starts again from zero on their next message.

Filter by part of the track key, e.g. `alice@` or `@example.com`.

---

## Accounting

![Accounting](screenshots/18-accounting.png)

Accounting is like quotas, but uses **calendar periods** (daily, weekly or monthly) instead of a
sliding window. It suits allowances such as "6,000 messages per month".

| Field | Meaning |
|---|---|
| **Period** | Daily, Weekly or Monthly |
| **Count limit** | messages per period (empty = no count limit) |
| **Cumulative size limit (KB)** | total size per period (empty = no size limit) |
| **Verdict / Data** | what happens when a limit is exceeded |
| **Stop after this rule** | don't evaluate lower-priority accounting rules |

### Accounting usage

![Accounting usage](screenshots/19-accounting-usage.png)

Counters per sender and period (for example `2026/12`), with a **Reset** button.

---

## Amavis Integration

![Amavis rule](screenshots/20-amavis.png)

Per-policy Amavis settings: spam score levels, subject tags, bypass options, banned files,
sender white/blacklists, admin notifications, quarantine destinations, BCC and maximum message
size.

Every setting has a **mode** next to its value:

| Mode | Effect |
|---|---|
| **inherit** | ignore the value here and use the one from another matching policy |
| **merge** | (lists only) combine this list with the inherited one |
| **overwrite** | use exactly the value given here |

A yes/no value left as *(not set)* only matters when the mode is *overwrite*. To add an Amavis
rule, create it with a name and policy, then open it to set its values.

**When the integration isn't available.** These rules only take effect if amavisd is integrated with
cbpolicyd, which Zimbra's bundled amavisd isn't. policyd-ui checks this itself. When it isn't
available, the page explains why and shows the rules and every option **greyed out**, so you can see
what exists and what could be set, without being able to save settings that would do nothing. The
navigation shows *not in use* next to it.

![Amavis not in use](screenshots/25-amavis-not-in-use.png)

Viewers see the same explanation, without the greyed form. On a server where amavisd *is* integrated
with cbpolicyd, the tag disappears and the page works like every other module. For the other modules,
see [Module status](#module-status).

---

## Read-only accounts

Accounts in `[viewers]` see every page with a **READ-ONLY** badge. Forms, buttons and resets are
hidden, and the server refuses any change even if one is attempted.

![Read-only view](screenshots/21-viewer-readonly.png)

---

## Common tasks (recipes)

### A user is blocked by their sending limit and has a good reason

1. **Quotas › Usage**, and filter by the user's address.
2. Tick **sure** and click **Reset** on their row. They can send again immediately.
3. If it keeps happening, give them a bigger allowance (see the next recipe).

### Give a user a higher daily limit

1. **Policies › Groups**, open the group behind a higher-limit policy (e.g. `vip_senders`).
2. **Add member** with `user@example.com`.

The higher-priority VIP policy now applies to them. Check that its quota has
**Stop after this quota** set, so the standard limit isn't also enforced.

### Spot a compromised account

Watch **Top quota usage** on the dashboard or **Quotas › Usage**. An account suddenly at 90–100%
of its daily limit at odd hours is suspicious. Reset its password in Zimbra first, then reset
the counter.

### Allow a partner past greylisting and HELO checks

1. **Greylisting › Whitelist**: add `SenderIP:<their IP>`.
2. **HELO/EHLO Checks › Whitelist**: add the same.

### Stop certain users from mailing outside

1. Create a group (e.g. `local_only_users`) with the addresses.
2. Create a policy with Source `%local_only_users` and Destination `!%internal_domains`.
3. Add an **Access Control** rule to it: verdict `REJECT`, with a message.

### Temporarily switch a rule off

Use **Disable** on the row. Nothing is lost, and **Enable** brings it back.

### Undo a mistake

policyd-ui copies the database before the first change each day to `backup_dir`. To restore:

```bash
sudo systemctl stop policyd-ui
su - zimbra -c "zmcbpolicydctl stop"
cp /opt/zimbra/data/cbpolicyd/ui-backups/cbpolicyd-YYYYMMDD.sqlitedb /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
chown zimbra:zimbra /opt/zimbra/data/cbpolicyd/db/cbpolicyd.sqlitedb
su - zimbra -c "zmcbpolicydctl start"
sudo systemctl start policyd-ui
```

Restoring also restores the old quota counters. The audit log shows exactly what changed and
when.
