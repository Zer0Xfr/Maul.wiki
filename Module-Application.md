# Module: Application

**Name:** `application`
**Description:** Exchange server detection, PrivExchange, SCCM/ConfigMgr enumeration, AD FS detection
**OPSEC safe:** yes
**Needs SMB:** no

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M application
```

---

## Checks

### Exchange / PrivExchange

Two findings from a single Exchange detection pass.

**Exchange detection (two methods, in order):**
1. `(objectClass=msExchExchangeServer)` in Configuration NC — returns hostname and `msExchProductID`
2. Fallback: `(servicePrincipalName=exchangeMDB/*)` on computer objects

**Exchange finding:**
- **Severity:** INFO

```
[INFO] application / Exchange
  Exchange servers detected: 1
  servers: ['mail01']
  versions: ['15.1.2507.21']
```

**PrivExchange check** — runs only if Exchange is detected:

Checks the domain root DACL for `WriteDACL` (0x00040000) held by the "Exchange Windows Permissions" group SID. The group is looked up first by CN, then the domain root `nTSecurityDescriptor` is parsed.

- **Severity:** HIGH (WriteDACL found) / INFO (not found)

```
[HIGH] application / PrivExchange
  PrivExchange: Exchange Windows Permissions has WriteDACL on domain
  ewp_group_dn: CN=Exchange Windows Permissions,OU=Microsoft Exchange Security Groups,...
  domain_dn: DC=ellingson,DC=com
```

**Exploit chain:** Coerce Exchange to authenticate → NTLM relay to LDAP → use EWP's WriteDACL to grant DCSync → `secretsdump.py`. See: CVE-2019-0686 (PushSubscription API).

---

### SCCM

Detects SCCM/ConfigMgr deployment using two methods:

1. `(objectClass=mSSMSSite)` in `CN=System Management,CN=System,<root_dn>` — returns site codes and management point hostnames
2. Fallback: `(servicePrincipalName=SMS/SMSPXE*)` on computer objects

If nothing is found, a single INFO finding is emitted. If detected:

- **Severity:** MEDIUM

```
[MEDIUM] application / SCCM
  SCCM/ConfigMgr detected: 1 site(s), 1 management point(s)
  sites: ['P01']
  management_points: ['sccm01.ellingson.com']
```

**Attack surface:** SCCM server has local admin on managed clients. NAA (Network Access Account) credentials are stored in WMI on managed machines and can be extracted without DA.

---

### ADFS

Detects AD FS using three independent queries:

1. `(objectClass=msAuthz-ResourceCondition)` in Configuration NC
2. `(|(objectClass=msDS-ClaimsProviderTrust)(objectClass=msDS-RelyingPartyTrust))` in Configuration NC
3. `(servicePrincipalName=adfs/*)` on any object

If none match, the check exits silently (no finding emitted). If detected:

- **Severity:** MEDIUM

```
[MEDIUM] application / ADFS
  AD FS deployment detected
  adfs_servers: ['adfs01.ellingson.com']
  relying_party_trusts: ['Microsoft Office 365', 'Ellingson ERP']
```

**Attack path:** Domain Admin can extract the DKM master key from `CN=ADFS,CN=Microsoft,CN=Program Data,<root_dn>` and forge SAML tokens for any relying party (Golden SAML — T1606.002).
