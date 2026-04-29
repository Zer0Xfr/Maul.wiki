# Module: GPO

**Name:** `gpo`
**Description:** GPO permissions, links, and local group membership via Group Policy
**OPSEC safe:** yes
**Needs SMB:** yes (GptTmpl.inf read; skipped gracefully if SMB unavailable)

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M gpo
```

---

## Checks

### GPOPresent

Enumerates all Group Policy Container objects.

- **LDAP filter:** `(objectClass=groupPolicyContainer)`
- **Severity:** INFO

```
[INFO] gpo / GPOPresent
  Group Policy Objects: 4
```

---

### GPOPermissions

Scans every GPO's DACL for explicit (non-inherited) write-level ACEs by non-admin principals.

- **LDAP:** `(objectClass=groupPolicyContainer)` with `nTSecurityDescriptor` + SD control
- **Severity:** CRITICAL if any affected GPO is linked to Domain Controllers or uses DC-related names; HIGH otherwise

**Rights flagged:**
- `GenericAll` (0x10000000)
- `GenericWrite` (0x40000000)
- `WriteDACL` (0x00040000)
- `WriteOwner` (0x00080000)

**Skipped SIDs:** SYSTEM, Enterprise DCs, Domain Admins, Enterprise Admins, Group Policy Creator Owners, `BUILTIN\Administrators`

GPOs linked to DCs are heuristically detected by display name: names containing "controller" or "default domain policy".

```
[CRITICAL] gpo / GPOPermissions
  Dangerous GPO write permissions: 2 ACE(s)
  affected_gpos: ['Default Domain Controllers Policy']
  dangerous_aces:
    Default Domain Controllers Policy: ELLINGSON\it.support (S-1-5-21-...-1301) — WriteDACL
  dc_linked_gpos: ['Default Domain Controllers Policy']

[HIGH] gpo / GPOPermissions
  Dangerous GPO write permissions: 1 ACE(s)
  affected_gpos: ['Workstation Policy']
  dangerous_aces:
    Workstation Policy: ELLINGSON\tier2_admins (S-1-5-21-...-1500) — GenericWrite
```

---

### GPOLinks

Maps GPO links across all OUs and the domain object by querying `gPLink` attributes.

- **LDAP filter:** `(gPLink=*)`
- **Severity:** INFO

Output is truncated at 30 entries.

```
[INFO] gpo / GPOLinks
  GPO links: 3 OU(s) with linked GPO(s)
  links:
    Domain: Default Domain Policy, Default Domain Controllers Policy
    Domain Controllers: Default Domain Controllers Policy
    Workstations: Workstation Policy
```

---

### GPOLocalGroups

Reads `GptTmpl.inf` files from SYSVOL over SMB and parses the `[Group Membership]` section for local group configurations pushed via GPO.

- **Method:** SMB read of `\\<domain>\SYSVOL\<domain>\Policies\{GUID}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf`
- **Severity:** MEDIUM

Files are decoded as UTF-16-LE first (standard Windows format), falling back to UTF-8.

```
[MEDIUM] gpo / GPOLocalGroups
  Local group membership configured via GPO: 1 GPO(s)
  gpos:
    {gpo: 'Workstation Policy', memberships: ['*S-1-5-32-544 Members: ELLINGSON\\Domain Admins']}
```

If SMB is unavailable, this check is silently skipped (logged at DEBUG level only).
