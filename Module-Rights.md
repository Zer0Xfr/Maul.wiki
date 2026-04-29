# Module: Rights

**Name:** `rights`
**Description:** DCSync rights, dangerous ACLs on sensitive AD objects, OU permissions
**OPSEC safe:** yes
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M rights
```

This module parses `nTSecurityDescriptor` attributes directly from LDAP (with SD control flags). It builds a SID-to-name cache at startup to resolve principal names.

---

## Checks

### DCSync

Reads the DACL on the domain root object and looks for principals that have both `DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All` extended rights — the two rights required to run DCSync (mimikatz `lsadump::dcsync`, impacket `secretsdump.py`).

- **LDAP:** `(objectClass=domain)` BASE with `nTSecurityDescriptor` + SD control
- **Severity:** CRITICAL

**Rights checked (GUIDs):**
| Right | GUID |
|-------|------|
| DS-Replication-Get-Changes | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` |
| DS-Replication-Get-Changes-All | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` |
| DS-Replication-Get-Changes-In-Filtered-Set | `89e95b76-444d-4c62-991a-0facbeda640c` |

**Skipped SIDs** (legitimate holders):
- SYSTEM (`S-1-5-18`)
- Enterprise Domain Controllers (`S-1-5-9`)
- Domain Controllers (`<domain_sid>-516`)
- Domain Admins (`<domain_sid>-512`)
- Enterprise Admins (`<domain_sid>-519`)
- Schema Admins (`<domain_sid>-518`)

Any other principal with both replication rights is reported.

`GenericAll` and `All Extended Rights` ACEs (without ObjectType restriction) are treated as implicit DCSync rights.

```
[CRITICAL] rights / DCSync
  DCSync rights: 2 non-DC principal(s)
  principals:
    ELLINGSON\exchange_srv (S-1-5-21-...-1234): DS-Replication-Get-Changes, DS-Replication-Get-Changes-All
    ELLINGSON\svc_ldap (S-1-5-21-...-1105): DS-Replication-Get-Changes-All
```

---

### ACL_AdminSDHolder / ACL_Domainroot

Checks the DACL on two sensitive objects for unexpected write-level ACEs:

| Object | DN | Context |
|--------|-----|---------|
| AdminSDHolder | `CN=AdminSDHolder,CN=System,<root_dn>` | DACL propagated every 60 min to all protected group members |
| Domain root | `<root_dn>` | Controls DCSync rights and domain-wide permissions |

- **LDAP:** BASE scope with `nTSecurityDescriptor` + SD control
- **Severity:** CRITICAL (explicit ACEs) / HIGH (inherited ACEs only)

**Rights flagged as dangerous:**
- `GenericAll` (0x10000000)
- `GenericWrite` (0x40000000)
- `WriteDACL` (0x00040000)
- `WriteOwner` (0x00080000)
- `CreateChild` (0x00000001)
- `ExtendedRight` (0x00000100)
- `WriteProperty` (0x00000020)

**Skipped SIDs** (same as DCSync list above).

```
[CRITICAL] rights / ACL_AdminSDHolder
  Dangerous ACL on AdminSDHolder: 1 ACE(s)
  dangerous_aces:
    ELLINGSON\it.support (S-1-5-21-...-1234): GenericAll
```

---

### OUPermissions

Scans every Organizational Unit in the domain for explicit (non-inherited) write-level ACEs by non-admin principals.

- **LDAP:** `(objectClass=organizationalUnit)` with `nTSecurityDescriptor` + SD control
- **Severity:** HIGH

Inherited ACEs are intentionally excluded — only direct ACEs are flagged, since those indicate deliberate delegation.

```
[HIGH] rights / OUPermissions
  Dangerous OU permissions: 3 ACE(s)
  affected_ous: ['OU=Computers,DC=ellingson,DC=com', ...]
  dangerous_aces:
    OU=Computers,...: ELLINGSON\lit.support (S-1-5-21-...-1301) — WriteDACL, WriteOwner
```
