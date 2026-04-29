# Module: Domain

**Name:** `domain`
**Description:** Domain configuration, password policy, trusts, DCs, LDAP/SMB signing
**OPSEC safe:** yes
**Needs SMB:** yes (SMB signing check; skipped gracefully if SMB unavailable)

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M domain
```

---

## Checks

### DomainInfo

Enumerates basic domain facts from RootDSE and the domain object.

- **LDAP:** `(objectClass=domain)` at domain root (BASE scope) + `domain_controllers` cached property
- **Severity:** INFO
- **Details returned:** domain name, root DN, functional level name, domain SID, list of DC hostnames

```
[INFO] domain / DomainInfo
  Domain: ellingson.com
  Functional level: Windows Server 2016
  domain_controllers: ['dc01.ellingson.com']
  root_dn: DC=ellingson,DC=com
  domain_sid: S-1-5-21-...
```

---

### OldFunctionalLevel

Fires when the domain functional level is below Windows Server 2012 (value < 5).

- **LDAP:** reads `msDS-Behavior-Version` from the domain object
- **Severity:** MEDIUM
- **Attacker relevance:** Domains below 2012 lack Protected Users group and Kerberos FAST armoring, leaving credential attacks easier.

| Level value | Name |
|------------|------|
| 0 | Windows 2000 |
| 1 | Windows Server 2003 Interim |
| 2 | Windows Server 2003 |
| 3 | Windows Server 2008 |
| 4 | Windows Server 2008 R2 |
| 5 | Windows Server 2012 ← threshold |

---

### PasswordPolicy

Reads the default domain password policy from the domain object attributes.

- **LDAP:** `(objectClass=domain)` BASE — reads `minPwdLength`, `pwdHistoryLength`, `lockoutThreshold`, `lockoutDuration`, `maxPwdAge`, `pwdProperties`
- **Severity:** INFO (summary finding); additional findings below fire on bad values

```
  min_password_length: 7
  password_history: 24
  complexity_enabled: True
  reversible_encryption: False
  max_password_age_days: 90
  lockout_threshold: 5
  lockout_duration_minutes: 30
```

**Sub-checks from password policy:**

| Check | Condition | Severity |
|-------|-----------|---------|
| `WeakMinPasswordLength` | `minPwdLength < 8` | HIGH |
| `NoAccountLockout` | `lockoutThreshold == 0` | HIGH |
| `NoPasswordComplexity` | `pwdProperties & 0x1 == 0` | MEDIUM |
| `PasswordsNeverExpire` | `maxPwdAge` not set | LOW |
| `ReversibleEncryption` | `pwdProperties & 0x10 != 0` | HIGH |

---

### FineGrainedPolicy / WeakFineGrainedPolicy

Enumerates Password Settings Objects (PSOs) from the Password Settings Container.

- **LDAP:** `(objectClass=msDS-PasswordSettings)` under `CN=Password Settings Container,CN=System,<root_dn>`
- **Severity:** INFO per PSO; MEDIUM if `msDS-MinimumPasswordLength < 8` or `msDS-LockoutThreshold == 0`
- **Attacker relevance:** PSOs often apply weaker policies to service accounts — useful to know which accounts have no lockout.

---

### DomainTrust

Enumerates all trusted domain objects.

- **LDAP:** `(objectClass=trustedDomain)` at domain root
- **Severity:** INFO by default; MEDIUM for bidirectional forest trusts or inbound external trusts without SID filtering

| Trust attribute | Flag checked |
|----------------|-------------|
| Bidirectional forest trust | `trustAttributes & 0x8` (FOREST_TRANSITIVE) + `trustDirection == 3` |
| No SID filtering (quarantine) | `!(trustAttributes & 0x4)` (QUARANTINED_DOMAIN missing) |

Details include direction (Inbound/Outbound/Bidirectional), type (Windows NT / Active Directory / MIT), attribute flags, and SID filtering status.

---

### LDAPSigningNotRequired / LDAPSEnabled

Infers LDAP signing status from the connection method used.

- **Method:** If Maul connected via NTLM on port 389 without STARTTLS, the DC accepted an unsigned bind.
- **Severity:** HIGH (unsigned bind accepted) / INFO (LDAPS used)
- **Attacker relevance:** Without LDAP signing, any NTLM auth Maul captures (via Responder etc.) can be relayed to LDAP to create accounts or modify ACLs.

> This check does not actively test signing negotiation — it infers from the connection used.

---

### SMBSigningNotRequired / SMBSigningRequired

Checks whether the DC requires SMB message signing.

- **Method:** Establishes an impacket SMB connection and calls `smb.isSigningRequired()`
- **Severity:** MEDIUM (not required) / INFO (required)
- **Attacker relevance:** SMB relay to DC is possible when signing is not enforced (NTLMRelayX, Responder → relay).

If SMB is unavailable (e.g. port 445 filtered), this check silently skips.
