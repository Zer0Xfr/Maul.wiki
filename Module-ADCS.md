# Module: ADCS

**Name:** `adcs`
**Description:** AD CS CA enumeration, ESC1–ESC16 certificate template vulnerability checks
**OPSEC safe:** yes (one HTTP GET per CA for ESC8)
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M adcs
```

---

## Checks

### ADCSPresent

Enumerates `pKIEnrollmentService` objects from the Configuration NC. If none exist, a single INFO finding is emitted and the module exits.

- **LDAP:** `(objectClass=pKIEnrollmentService)` under `CN=Public Key Services,CN=Services,<config_dn>`
- **Severity:** INFO

```
[INFO] adcs / ADCSPresent
  Active Directory Certificate Services: 1 CA(s)
  cas: ['ellingson-DC-CA']
```

---

### ESC1 — Enrollee-supplies-subject

Template allows enrollee-supplied SAN + has an authentication EKU + is enrollable by low-priv users.

- **Severity:** CRITICAL

**All three conditions must be true:**

| Condition | Attribute / Flag |
|-----------|-----------------|
| Enrollee supplies subject | `msPKI-Certificate-Name-Flag & 0x00000001` |
| Auth EKU present (or no EKU) | `pKIExtendedKeyUsage` contains Client Auth / PKINIT / Smart Card / Any Purpose, or is empty (SubCA behavior) |
| Low-priv enrollment | ACL: Enroll extended right (`0e10c968-...`) or GenericAll granted to non-admin SID |

```
[CRITICAL] adcs / ESC1
  ESC1: Enrollee-supplies-subject with auth EKU — UserTemplate
  template: UserTemplate
  ekus: ['1.3.6.1.5.5.7.3.2']
  enrollee_supplies_subject: True
```

---

### ESC2 — Any-purpose template

Template has Any-Purpose EKU (`2.5.29.37.0`) or no EKUs (SubCA behavior) and is enrollable by low-priv users. Does not fire if `ENROLLEE_SUPPLIES_SUBJECT` is already set (ESC1 covers that).

- **Severity:** HIGH

---

### ESC3 — Certificate Request Agent

Template issues Certificate Request Agent certificates (EKU `1.3.6.1.4.1.311.20.2.1`) with 0 RA signatures required and is enrollable by low-priv users.

- **Severity:** HIGH

---

### ESC4 — Write rights on template

Non-admin principals have explicit write-level ACEs on a certificate template object. Inherited ACEs excluded.

- **Severity:** HIGH
- **Rights flagged:** GenericAll, GenericWrite, WriteDACL, WriteOwner, WriteProperty

---

### ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 (manual)

Per-CA informational finding. Cannot be confirmed via LDAP.

- **Severity:** INFO (one finding per CA, always emitted)
- **Verify:** `certutil -v -config "<CA>" -getreg policy\EditFlags`

---

### ESC7 — Dangerous rights on CA object

Non-admin principals have write-level rights on the CA enrollment service object.

- **Severity:** HIGH

---

### ESC8 — HTTP enrollment endpoint

HTTP probe to `/certsrv/`. Fires on any response including HTTP 401.

- **Severity:** HIGH
- **Network:** HTTP GET — the only non-LDAP/non-SMB request in Maul

---

### ESC9 — No security extension on template

Template has `CT_FLAG_NO_SECURITY_EXTENSION` (`msPKI-Enrollment-Flag & 0x80000`) set, has an auth EKU, and is enrollable by low-priv users. Does not fire if `ENROLLEE_SUPPLIES_SUBJECT` is set (ESC1 covers that).

- **Severity:** HIGH

**Attack path:** Certificates from this template lack `szOID_NTDS_CA_SECURITY_EXT` (OID `1.3.6.1.4.1.311.25.2`). The KDC falls back to UPN-based mapping. An attacker with GenericWrite on a target user can change the victim's UPN to match the SAN on an attacker-controlled certificate, enroll for the cert, revert the UPN, then authenticate as the victim.

```
[HIGH] adcs / ESC9
  ESC9: No security extension on template — InternalTemplate
  template: InternalTemplate
  no_security_extension: True
```

---

### ESC10 — Weak certificate mapping (DC-level)

Same template-side detection as ESC9 (`CT_FLAG_NO_SECURITY_EXTENSION` + auth EKU + low-priv enrollment). Describes the attack path when the DC has `StrongCertificateBindingEnforcement` set to 0 or 1.

- **Severity:** HIGH

**Note:** Exploitation depends on a DC registry setting not checkable via LDAP. The finding includes the registry path to verify:
`HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement`

Both ESC9 and ESC10 fire on the same vulnerable template — they describe different attack vectors against the same misconfiguration.

---

### ESC11 — No RPC encryption on CA

CA does not have `IF_ENFORCEENCRYPTICERTREQUEST` (0x200) set in its `flags` attribute. The ICertPassage Remote (ICPR) RPC interface accepts unencrypted enrollment.

- **Severity:** HIGH
- **Detection:** `ca_flags & 0x200 == 0`

**Attack path:** Relay NTLM authentication to the CA's RPC enrollment interface (port 135/dynamic) — similar to ESC8 but targeting RPC instead of HTTP.

```
[HIGH] adcs / ESC11
  ESC11: CA does not enforce encrypted RPC enrollment — ellingson-DC-CA
  ca_flags: 0x10
  missing_flag: IF_ENFORCEENCRYPTICERTREQUEST (0x200)
```

---

### ESC12 — YubiHSM default credentials

Not detectable via LDAP. The check is a no-op in Maul. Verify manually if CA server access is obtained: check if the CA's private key is stored on a YubiHSM2 with default auth key (key ID `0x0001`, password `"password"` unchanged).

---

### ESC13 — Issuance policy with OID group link

Template has an issuance policy (`msPKI-Certificate-Policy`) where one of the policy OIDs links to an AD security group via `msDS-OIDToGroupLink` on the OID object in `CN=OID,CN=Public Key Services,...`.

- **Severity:** CRITICAL if linked group is privileged (Domain Admins, EA, etc.); HIGH otherwise
- Template must also be enrollable by low-priv users.

**Attack path:** Certificates from this template grant the enrollee the privileges of the linked group (Authentication Mechanism Assurance). If the group is privileged, this is instant privilege escalation.

```
[CRITICAL] adcs / ESC13
  ESC13: Issuance policy links to privileged group — HighAssuranceTemplate
  linked_groups: ['1.3.6.1.4.1.311.21.8.xxx → CN=Domain Admins,...']
  privileged_links: ['1.3.6.1.4.1.311.21.8.xxx → CN=Domain Admins,...']
```

---

### ESC14 — Write access to certificate mapping attributes

Non-admin principals have `WriteProperty` on `altSecurityIdentities` (schema GUID `bf9679c4-...`) or `msDS-KeyCredentialLink` (schema GUID `5b47d60f-...`), or `GenericWrite`, on privileged accounts (`adminCount=1`).

- **Severity:** HIGH
- **Scope:** Only checks `adminCount=1` users to limit noise.

**Attack path:** An attacker with this access maps an attacker-controlled certificate to the victim account's `altSecurityIdentities`. Then authenticates as the victim using that certificate — no template enrollment needed, bypasses all template-level controls.

```
[HIGH] adcs / ESC14
  ESC14: Write access to certificate mapping attributes on 2 privileged account(s)
  affected_accounts:
    Administrator: ELLINGSON\it.support (S-1-5-21-...-1301) → altSecurityIdentities
    svc_db: ELLINGSON\tier1_support (S-1-5-21-...-1400) → GenericWrite (all properties)
```

---

### ESC15 — Schema Version 1 template (CVE-2024-49019)

Template uses `msPKI-Template-Schema-Version = 1` AND is enrollable by low-priv users AND has no manager approval (`CT_FLAG_PEND_ALL_REQUESTS` not set) AND requires 0 RA signatures.

- **Severity:** HIGH

**Attack path:** Schema V1 templates don't enforce Application Policy restrictions in certificate requests. A low-priv enrollee can specify arbitrary Application Policies (including Client Authentication) in their CSR, regardless of the template's configured EKUs.

```
[HIGH] adcs / ESC15
  ESC15: Schema Version 1 template enrollable by low-priv users — LegacyUserTemplate
  schema_version: 1
  manager_approval: False
  ra_signatures: 0
```

---

### ESC16 — CA-level security extension suppression (manual)

Per-CA informational finding. Cannot be confirmed via LDAP — this is a CA registry setting.

- **Severity:** INFO (one finding per CA, always emitted)

**What to check:** Whether the CA's `DisableExtensionList` policy registry key contains OID `1.3.6.1.4.1.311.25.2`. If it does, ALL certificates from this CA lack the NTDS SID extension, making every enrollable auth template equivalent to ESC9.

The finding includes the certutil command to verify:

```
[INFO] adcs / ESC16
  ESC16: Manual verification required for CA ellingson-DC-CA
  check_command: certutil -v -config 'dc01.ellingson.com\ellingson-DC-CA' -getreg policy\DisableExtensionList
  vulnerable_oid: 1.3.6.1.4.1.311.25.2 (szOID_NTDS_CA_SECURITY_EXT)
```

**Severity if confirmed:** CRITICAL — combined with ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), enables impersonation of any user from any template.

---

## Check Summary

| Check | Trigger | Severity |
|-------|---------|----------|
| ESC1 | Enrollee-supplied SAN + auth EKU + low-priv enroll | CRITICAL |
| ESC2 | Any-purpose/no EKU + low-priv enroll | HIGH |
| ESC3 | Cert Request Agent EKU + low-priv enroll + 0 RA sigs | HIGH |
| ESC4 | Write ACE on template object by non-admin | HIGH |
| ESC6 | Manual only (EDITF_ATTRIBUTESUBJECTALTNAME2) | INFO |
| ESC7 | Write ACE on CA enrollment service object | HIGH |
| ESC8 | HTTP enrollment endpoint reachable | HIGH |
| ESC9 | CT_FLAG_NO_SECURITY_EXTENSION + auth EKU + low-priv | HIGH |
| ESC10 | Same as ESC9, different attack path (DC weak mapping) | HIGH |
| ESC11 | CA missing IF_ENFORCEENCRYPTICERTREQUEST flag | HIGH |
| ESC12 | Not detectable via LDAP (YubiHSM) | — |
| ESC13 | Issuance policy OID linked to privileged group | CRITICAL/HIGH |
| ESC14 | WriteProperty on altSecurityIdentities/KeyCredLink | HIGH |
| ESC15 | Schema Version 1 + low-priv enroll + no approval | HIGH |
| ESC16 | Manual only (CA-level extension suppression) | INFO |

## Authentication EKUs

| OID | Name |
|-----|------|
| `1.3.6.1.5.5.7.3.2` | Client Authentication |
| `1.3.6.1.5.2.3.4` | PKINIT Client Auth |
| `1.3.6.1.4.1.311.20.2.2` | Smart Card Logon |
| `2.5.29.37.0` | Any Purpose |
| *(none)* | SubCA behavior — treated as Any Purpose |

---

## Dangerous Combinations

Some findings compound each other. When you see these combinations, treat the effective severity as higher than either finding alone.

### ESC6 + ESC9 — Impersonation on fully patched DCs

ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2`) lets any enrollment request specify a SAN. ESC9 (`CT_FLAG_NO_SECURITY_EXTENSION`) means certificates lack the SID binding extension, so the KDC falls back to name-based matching. Together: enroll a cert with any target UPN as the SAN → authenticate as that user, even without write access to the target account.

**Effective severity:** CRITICAL

### ESC6 + ESC16 — Domain compromise from any enrollable auth template

ESC16 (`DisableExtensionList` suppresses `szOID_NTDS_CA_SECURITY_EXT` at the CA level) has the same effect as ESC9 but for every certificate the CA issues. Combined with ESC6, an attacker can impersonate any user from any enrollable authentication template without needing to find a specifically misconfigured template.

**Effective severity:** CRITICAL

### ESC9 or ESC16 + GenericWrite on a user (ESC10 attack path)

If you have GenericWrite on a user account, you can change their `userPrincipalName` to match a SAN on a certificate you enroll for (using an ESC9/ESC16-affected template), then revert the UPN after enrollment. Requires the DC to have `StrongCertificateBindingEnforcement` set to 0 or 1 — check the registry key noted in the ESC10 finding. An attacker with GenericWrite on any user + an ESC9/ESC16 template can authenticate as that user without knowing their password.

**Effective severity:** CRITICAL (when DC registry condition is confirmed)
