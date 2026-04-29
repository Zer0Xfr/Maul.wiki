# Module: Accounts

**Name:** `accounts`
**Description:** Privileged group membership, adminCount, SID history, stale accounts
**OPSEC safe:** yes
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M accounts
```

---

## Checks

### PrivilegedGroupMembership

Enumerates members (recursive) of 11 sensitive groups. One finding per group.

**Groups checked (in order):**

| Group | Severity | Why |
|-------|----------|-----|
| Domain Admins | CRITICAL (>5 members) / HIGH | Full domain control |
| Enterprise Admins | CRITICAL (>5 members) / HIGH | Full forest control |
| Schema Admins | CRITICAL (>5 members) / HIGH | AD schema modification |
| Group Policy Creator Owners | CRITICAL (>5 members) / HIGH | GPO creation/editing |
| Protected Users | MEDIUM | Auth protection group |
| Administrators | MEDIUM | Local admin on all DCs |
| Account Operators | MEDIUM | User/group management |
| Backup Operators | MEDIUM | Bypass file permissions |
| Server Operators | MEDIUM | DC logon/management |
| Print Operators | MEDIUM | DC print queue management |
| DnsAdmins | MEDIUM | DLL injection via DNS service |

Severity is CRITICAL if >5 enabled members for the four highest-priv groups (DA/EA/SA/GPCO), HIGH otherwise. All others are MEDIUM.

Membership is queried with `(member:1.2.840.113556.1.4.1941:=<group_dn>)` (LDAP_MATCHING_RULE_IN_CHAIN — recursive).

```
[HIGH] accounts / PrivilegedGroupMembership
  Domain Admins: 3 enabled member(s)
  group: Domain Admins
  enabled_members: ['Administrator', 'e.belford', 'e.belford']
  disabled_members: []
  total: 3
```

---

### AdminCountResidual

Finds enabled users with `adminCount=1` that still have the attribute set (may no longer be in a privileged group).

- **LDAP filter:** `(&(objectClass=user)(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))`
- **Severity:** MEDIUM

SDProp runs every 60 minutes and overrides DACLs on protected accounts. Users with `adminCount=1` keep a restricted DACL even after removal from protected groups.

```
[MEDIUM] accounts / AdminCountResidual
  adminCount=1: 8 enabled user(s)
  count: 8
  accounts: ['Administrator', 'krbtgt', 'svc_ldap', ...]
```

---

### SIDHistoryPrivileged / SIDHistory

Two findings, both from the same query.

- **LDAP filter:** `(sIDHistory=*)`
- `SIDHistoryPrivileged` — **CRITICAL** — fires if any SID in `sIDHistory` matches a privileged group RID (`-512`, `-518`, `-519`, `-520`, `-526`, `-527`) or built-in admin SID (`S-1-5-32-544`, `-548`, `-549`, `-550`, `-551`)
- `SIDHistory` — **LOW** (INFO if privileged already reported) — all accounts with any SID history

```
[CRITICAL] accounts / SIDHistoryPrivileged
  SID history contains privileged SIDs: 1 account(s)
  privileged_mappings: ['svc_migration → S-1-5-21-...-512']

[LOW] accounts / SIDHistory
  SID history set on 2 account(s)
  accounts_with_sid_history: ['svc_migration', 'old_admin']
```

---

### PrivilegedPasswordNeverExpires / PasswordNeverExpires

Two findings from the same query.

- **LDAP filter:** `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))`
- `PrivilegedPasswordNeverExpires` — **HIGH** — fires separately for accounts where `adminCount=1`
- `PasswordNeverExpires` — **LOW** — all accounts with the flag set (list capped at 50)

```
[HIGH] accounts / PrivilegedPasswordNeverExpires
  Privileged accounts with non-expiring passwords: 3
  privileged_accounts: ['Administrator', 'krbtgt', 'svc_db']

[LOW] accounts / PasswordNeverExpires
  Accounts with non-expiring passwords: 12
  count: 12
  accounts: ['Administrator', 'krbtgt', ...]
```

---

### InactiveAccounts

Finds enabled user accounts that have not logged in for over 90 days, using `lastLogonTimestamp`.

- **LDAP filter:** `(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp<=<cutoff_filetime>))`
- **Severity:** LOW
- Account list capped at 50 in output.

> `lastLogonTimestamp` replicates every 9–14 days. Accounts inactive for 90 days haven't been seen in at least one replication cycle.

```
[LOW] accounts / InactiveAccounts
  Inactive accounts (>90d): 5
  count: 5
  inactive_days: 90
  accounts: ['old.user1', 'svc_old', ...]
```
