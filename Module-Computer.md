# Module: Computer

**Name:** `computer`
**Description:** LAPS deployment, outdated OS versions, infrastructure server discovery, stale computers
**OPSEC safe:** yes
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M computer
```

---

## Checks

### ComputerPresent

Enumerates all computer objects in the domain.

- **LDAP filter:** `(objectClass=computer)`
- **Severity:** INFO

---

### LAPS

Checks whether LAPS is deployed and what coverage it has. Two-stage check:

**Stage 1 — Schema check:** Queries the Schema NC for `ms-Mcs-AdmPwd` (legacy LAPS) and `msLAPS-Password` (Windows LAPS). If neither exists, fires HIGH immediately.

**Stage 2 — Coverage check:** For each enabled computer, looks for any of:
- `ms-Mcs-AdmPwd` or `ms-Mcs-AdmPwdExpirationTime` (legacy LAPS)
- `msLAPS-Password`, `msLAPS-EncryptedPassword`, or `msLAPS-PasswordExpirationTime` (Windows LAPS)

| Condition | Severity |
|-----------|----------|
| Schema attributes absent | HIGH |
| Coverage < 50% | HIGH |
| Coverage 50–99% | MEDIUM |
| Coverage 100% | INFO |

```
[HIGH] computer / LAPS
  LAPS not deployed (schema attributes absent)

[MEDIUM] computer / LAPS
  LAPS partial coverage: 6/10 computers (60%)
  computers_without_laps: ['ws01$', 'ws02$', 'legacy01$', 'legacy02$']

[INFO] computer / LAPS
  LAPS deployed: 10/10 computers covered (100%)
```

---

### OutdatedOS

Matches `operatingSystem` attribute against regex patterns for end-of-life Windows versions.

**EOL patterns detected:**

| OS | EOL Since |
|----|-----------|
| Windows XP | 2014 |
| Windows Vista | 2017 |
| Windows 7 | 2020 |
| Windows 8 | 2016 |
| Windows 8.1 | 2023 |
| Windows Server 2003 | 2015 |
| Windows Server 2008 | 2020 |
| Windows Server 2012 | 2023 |

- **Severity:** HIGH if any EOL server OS found; MEDIUM if workstations only
- Disabled computers skipped.

```
[HIGH] computer / OutdatedOS
  End-of-life operating systems: 3 computer(s)
  eol_breakdown:
    Windows Server 2008: ['dc-old.ellingson.com', 'srv01.ellingson.com']
    Windows 7: ['ws-old01.ellingson.com']
```

---

### InfrastructureServers

Identifies infrastructure servers by matching `servicePrincipalName` values against known role prefixes.

**Roles detected:**

| SPN prefix | Role |
|------------|------|
| `MSSQLSvc/` | MSSQL |
| `exchangeMDB/` | Exchange |
| `WSMAN/` | WinRM |
| `http/` | HTTP (IIS) |
| `vmware*` | VMware |

> DC-related SPNs (`ldap/`, `GC/`, `Dfsr-*/`) are excluded — DCs are already reported by the `domain` module.

- **Severity:** INFO

```
[INFO] computer / InfrastructureServers
  Infrastructure servers discovered: 3 host(s)
  MSSQL: ['dc01.ellingson.com']
  Exchange: ['mail.ellingson.com']
  HTTP: ['web01.ellingson.com']
```

---

### StaleComputers

Finds enabled computer accounts that have not authenticated in over 90 days (based on `lastLogonTimestamp`).

- **Severity:** LOW (INFO if none found)
- Computer list capped at 50 in output.

```
[LOW] computer / StaleComputers
  Stale computer accounts: 4 (>90 days inactive)
  stale_computers: ['ws-decom01$', 'ws-decom02$', 'srv-old$', 'testbox$']
```
