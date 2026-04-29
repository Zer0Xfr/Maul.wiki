# Module: Delegation

**Name:** `delegation`
**Description:** Unconstrained, constrained, and RBCD delegation enumeration
**OPSEC safe:** yes
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M delegation
```

---

## Checks

### UnconstrainedDelegation

Finds computers and user accounts with the `TRUSTED_FOR_DELEGATION` UAC flag (0x80000) set. Domain Controllers are excluded (`SERVER_TRUST_ACCOUNT` bit 0x2000).

**LDAP filters:**

Computers:
```
(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))
```

Users (checked separately, rare but critical):
```
(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
```

- **Severity:** HIGH

**Why it matters:** When a user authenticates to a machine with unconstrained delegation, the machine receives a copy of that user's TGT. If you compromise the machine (or coerce auth via PrinterBug/PetitPotam), you get the TGT and can impersonate that user anywhere in the domain — including Domain Admins.

User accounts with unconstrained delegation are labeled `[USER]` in the output.

```
[HIGH] delegation / UnconstrainedDelegation
  Unconstrained delegation: 2 object(s)
  objects:
    srv01$ (srv01.ellingson.com)
    dc01$ (dc01.ellingson.com)
```

---

### ConstrainedDelegation

Finds objects with `msDS-AllowedToDelegateTo` set. The module also checks for the `TRUSTED_TO_AUTH_FOR_DELEGATION` UAC flag (0x1000000), which indicates protocol transition (S4U2Self).

- **LDAP filter:** `(msDS-AllowedToDelegateTo=*)`
- **Severity:**
  - HIGH — protocol transition enabled (`TRUSTED_TO_AUTH_FOR_DELEGATION`): any user can be impersonated without their credentials
  - MEDIUM — no protocol transition: only users who already authenticated to this account can be impersonated

One finding is emitted per object with constrained delegation.

```
[HIGH] delegation / ConstrainedDelegation
  Constrained delegation WITH protocol transition (any user can be impersonated): svc_ldap
  account: svc_ldap
  protocol_transition: True
  allowed_to_delegate_to: ['cifs/dc01.ellingson.com', 'host/dc01.ellingson.com']

[MEDIUM] delegation / ConstrainedDelegation
  Constrained delegation: svc_db
  account: svc_db
  protocol_transition: False
  allowed_to_delegate_to: ['MSSQLSvc/dc01.ellingson.com:1433']
```

---

### RBCD

Finds objects with `msDS-AllowedToActOnBehalfOfOtherIdentity` set. This attribute contains a security descriptor — the accounts listed in it can impersonate any user to the target service via S4U2Self + S4U2Proxy.

- **LDAP filter:** `(msDS-AllowedToActOnBehalfOfOtherIdentity=*)`
- **Severity:** MEDIUM

> The module reports which objects have RBCD configured but does not parse the `msDS-AllowedToActOnBehalfOfOtherIdentity` security descriptor to list which principals are in it. Use BloodHound or manual inspection to determine who can abuse it.

```
[MEDIUM] delegation / RBCD
  Resource-Based Constrained Delegation: 1 object(s)
  targets: ['dc01$']
```
