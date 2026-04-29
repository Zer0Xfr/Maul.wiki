# Module: Creds

**Name:** `creds`
**Description:** Kerberoastable accounts, AS-REP roastable accounts, SYSVOL credential exposure
**OPSEC safe:** yes (enumeration only — does not request Kerberos tickets)
**Needs SMB:** yes (SYSVOL scan; gracefully skipped if SMB unavailable)

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -M creds
```

For active ticket dumping, use the `maul kerberoast` and `maul asreproast` subcommands instead.

---

## Checks

### Kerberoast / KerberoastAES

Finds enabled user accounts with a `servicePrincipalName` set — these can be targeted for Kerberoasting.

- **LDAP filter:** `(&(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))`
- **Attributes:** `sAMAccountName`, `servicePrincipalName`, `msDS-SupportedEncryptionTypes`, `adminCount`
- **Severity:**
  - `Kerberoast` (RC4-capable accounts): HIGH
  - `KerberoastAES` (AES-only accounts): MEDIUM

RC4 is determined by `msDS-SupportedEncryptionTypes == 0` (default, allows RC4) or `& 0x04` (RC4 bit set). RC4 tickets are far faster to crack than AES.

The finding lists the accounts with their SPNs (first 3) and flags which ones have `adminCount=1` (privileged service accounts are the highest-value targets).

```
[HIGH] creds / Kerberoast
  Kerberoastable accounts (RC4): 3
  count: 3
  accounts: ['svc_db (SPNs: MSSQLSvc/dc01.ellingson.com:1433)', ...]
  privileged_accounts: ['svc_db']
```

> To actually get hashes: `maul kerberoast -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -o krb.txt`

---

### ASREPRoast

Finds enabled user accounts with `DONT_REQUIRE_PREAUTH` (UAC bit `0x400000`). An unauthenticated attacker can request AS-REP hashes for these without a valid credential.

- **LDAP filter:** `(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))`
- **Attributes:** `sAMAccountName`, `msDS-SupportedEncryptionTypes`, `adminCount`
- **Severity:** CRITICAL if any account has `adminCount=1`; HIGH otherwise

```
[CRITICAL] creds / ASREPRoast
  AS-REP roastable accounts: 2
  accounts: ['svc_ldap', 'svc_app']
  privileged_accounts: ['svc_ldap']
```

> To get hashes: `maul asreproast -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 -o asrep.txt`

---

### GPPCredentials

Scans SYSVOL for Group Policy Preferences XML files (`Groups.xml`, `Services.xml`, `Scheduledtasks.xml`, etc.) containing `cpassword` attributes. These are encrypted with Microsoft's publicly disclosed AES key (MS14-025) and are trivially decryptable.

- **Method:** SMB read of `\\<domain>\SYSVOL\<domain>\Policies\**\*.xml`
- **Decryption:** Built-in AES-256-CBC with Microsoft's hardcoded key
- **Severity:** CRITICAL
- **Details returned:** file path, GPO GUID, username, and decrypted plaintext password

```
[CRITICAL] creds / GPPCredentials
  GPP credentials found in SYSVOL: 2 item(s)
  decrypted_passwords: ['LocalAccount / Administrator: P@ssw0rd123', ...]
  files: ['\\ellingson.com\SYSVOL\ellingson.com\Policies\{GUID}\...\Groups.xml']
```

---

### SYSVOLScriptCredentials

Scans script files in SYSVOL (`.bat`, `.ps1`, `.vbs`, etc.) for common credential patterns using regex.

- **Patterns matched:**
  - `password = "..."`, `pwd = ...`
  - `net use ... <pass> /user:`
  - `-Password "..."`
  - `ConvertTo-SecureString "..."`
- **Severity:** HIGH
- **Note:** Results require manual review — some matches will be false positives.

---

### UnixPasswordAttributes

Finds AD accounts with `unixUserPassword`, `userPassword`, or `msSFU30Password` set. These attributes store passwords in reversible or weakly-hashed form for Unix/NIS integration and are readable by any authenticated user.

- **LDAP filter:** `(|(unixUserPassword=*)(userPassword=*)(msSFU30Password=*))`
- **Severity:** HIGH

---

### gMSAAccounts

Enumerates Group Managed Service Accounts. gMSA passwords auto-rotate but are readable by accounts listed in `msDS-GroupMSAMembership` ACL.

- **LDAP filter:** `(objectClass=msDS-GroupManagedServiceAccount)`
- **Severity:** INFO
- **Note:** ACL analysis of `msDS-GroupMSAMembership` to identify who can read the password is not yet implemented. Use BloodHound or manual ACL inspection.
