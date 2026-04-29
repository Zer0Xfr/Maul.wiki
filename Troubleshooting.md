# Troubleshooting

## Connection Errors

| Error message | Cause | Fix |
|---------------|-------|-----|
| `Cannot reach <dc>:389 — verify the DC IP and that LDAP (389) is open` | Port 389 filtered or wrong IP | Check `--dc` IP, firewall rules |
| `Cannot reach <dc>:636 — verify the DC IP and that LDAPS (636) is open` | Port 636 filtered | Ensure LDAPS cert is configured on DC, or drop `--ldaps` |
| `STARTTLS failed — try using --ldaps for SSL or plain LDAP without TLS` | DC rejected STARTTLS | Use `--ldaps` (port 636) or remove any TLS flags |
| `Authentication failed for <user>@<domain> — check credentials and that the user exists in this domain` | Wrong password, locked account, or wrong domain | Verify credentials; check domain name matches `--dc` |
| `Connection failed: <detail>` | Unexpected error | Run with `--debug` for traceback |
| `Warning: DC <dc> serves '<dn>' but you specified domain '<domain>'` | DC serves a different domain | Specify the correct `--dc` for the target domain |

---

## Auth-Specific Issues

**Kerberos (`-k`) fails:**
- `KRB5CCNAME` must be set and the ccache must have a valid TGT
- The DC must be reachable by hostname (Kerberos uses hostnames, not IPs)
- Use `--kdcHost` if your KDC hostname differs from `--dc`
- Check clock skew — Kerberos allows ±5 minutes

**Hash auth (`-H`) fails:**
- Pass just the NT hash: `-H <nthash>` (no `LM:` prefix needed)
- Full format also accepted: `-H aad3b435b51404eeaad3b435b51404ee:<nthash>`

**PFX auth (`--pfx`) fails:**
- PKINIT requires Kerberos and a routable KDC
- For LDAPS cert auth (no Kerberos), use `--pfx` + `--pass-the-cert` + `--ldaps`
- If the PFX has no password, omit `--pfx-pass`

---

## LDAP Query Errors

**Module returns no results / empty findings:**
- The account may lack read permission on certain attributes (`nTSecurityDescriptor` requires explicit request + `SD_FLAG_CONTROL`)
- Some attributes are only readable by Domain Admins or the account itself
- Try with a Domain Admin account to confirm

**`adcs` module finds no CAs:**
- The account needs read access to `CN=Public Key Services,CN=Services,<config_dn>`
- Verify AD CS is installed: `Get-WindowsFeature AD-Certificate`

---

## SMB Issues

**GPP / SYSVOL checks skipped:**
- Logged at DEBUG level: `SMB unavailable for ... scan`
- Verify SMB port 445 is reachable: `nc -zv <dc> 445`
- The account needs read access to the SYSVOL share
- Run with `--debug` to see the exact exception

**SMB signing check missing:**
- Same cause — port 445 unreachable or filtered
- The `domain / SMBSigningNotRequired` check silently skips if SMB is unavailable

---

## Module Failures

If a module crashes, Maul prints an error and continues with other modules:

```
[!] Module adcs failed: <error>
```

Run with `--debug` to get a full traceback:

```bash
maul enum ... --debug -M adcs
```

---

## ESC8 False Negatives

The ESC8 HTTP probe uses a 5-second timeout. If the CA web server is slow or behind a load balancer:
- Connection refused → endpoint not listening (correct skip behavior)
- Timeout → skipped (may be a false negative)
- HTTP 401 → endpoint detected (correct)

The probe checks `/certsrv/` first; if that times out, `/certsrv/certrqus.asp` is not tried.

---

## Python / Install Issues

**`ImportError: No module named 'certipy'`:**
```bash
pip install certipy-ad>=4.8
```

**`ImportError: No module named 'impacket'`:**
```bash
pip install impacket>=0.12
```

**ldap3 version conflicts with certipy:**
- certipy pins ldap3 — install both in the same virtualenv
- If conflicts persist: `pip install --force-reinstall ldap3>=2.9`

**`argcomplete` not found (tab completion missing):**
- Optional dependency — `pip install argcomplete` to enable
- Activate: `eval "$(register-python-argcomplete maul)"`
