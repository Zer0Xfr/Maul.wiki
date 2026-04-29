# OPSEC Mode

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1 --opsec
```

## Current Behavior (v0.1)

All 9 modules have `opsec_safe = True`. The `--opsec` flag currently skips nothing.

```
$ maul enum --list-modules
Name            Opsec-safe  Description
domain          yes         Domain config, password policy, trusts, DCs, LDAP/SMB signing
creds           yes         Kerberoastable, AS-REP roastable, SYSVOL credential exposure
delegation      yes         Unconstrained, constrained, and RBCD delegation
accounts        yes         Privileged group membership, adminCount, SID history, stale accounts
rights          yes         DCSync rights, dangerous ACLs on AD objects, OU permissions
adcs            yes         AD CS CA enumeration and ESC1-ESC8 certificate template checks
gpo             yes         GPO permissions, links, and local group membership via Group Policy
computer        yes         LAPS deployment, outdated OS versions, infrastructure server discovery
application     yes         Exchange server detection, PrivExchange, SCCM/ConfigMgr enumeration
```

## What `enum` Actually Does to the Network

All checks are read-only LDAP queries unless noted:

| Module / Check | Network activity |
|----------------|-----------------|
| All modules | LDAP searches (paged, 1000/page) |
| `domain` / SMBSigning | TCP connect to port 445, impacket `isSigningRequired()` |
| `creds` / GPPCredentials | SMB read of `\\<dc>\SYSVOL\...\*.xml` |
| `creds` / SYSVOLScriptCredentials | SMB read of `\\<dc>\SYSVOL\...\*.bat|ps1|vbs` |
| `gpo` / GPOLocalGroups | SMB read of `GptTmpl.inf` files via SYSVOL |
| **`adcs` / ESC8** | **HTTP GET to `http://<ca_host>/certsrv/`** |

The ESC8 probe is the only outbound non-LDAP/non-SMB network request. It sends a plain HTTP GET with no credentials. The request will appear in the CA web server logs.

## What `maul` Does NOT Do During `enum`

- No Kerberos ticket requests (use `maul kerberoast` / `maul asreproast` for that)
- No LDAP writes or modifications
- No creation of accounts, groups, or AD objects
- No brute force or password spraying
- No exploitation — all checks are enumeration only

## Offensive Subcommands Are Always Active

`maul kerberoast`, `maul asreproast`, and `maul shadow-creds` are never gated by `--opsec`. They require explicit invocation and perform active operations:

| Command | What it does |
|---------|-------------|
| `maul kerberoast` | Sends TGS-REQ for each kerberoastable SPN — visible in DC event logs (EventID 4769) |
| `maul asreproast` | Sends AS-REQ without pre-auth — visible in DC event logs (EventID 4768) |
| `maul shadow-creds add` | Writes to `msDS-KeyCredentialLink` on the target account |
