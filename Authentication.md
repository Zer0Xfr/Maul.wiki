# Authentication

## DC Resolution

If `--dc` is not specified, Maul queries DNS for `_ldap._tcp.dc._msdcs.<domain>` SRV records and picks the highest-priority result. Always use `--dc` in lab environments or when DNS is not set to the DC.

After connecting, Maul reads the DC's `defaultNamingContext` from RootDSE and warns if it doesn't match the `--domain` you specified — this catches wrong-DC mistakes before you waste time on a session that returns empty results.

---

## Auth Methods

### 1. Password (NTLM)

Username and plaintext password. The most common case.

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1
```

Uses NTLM authentication over LDAP (port 389 by default). Add `--ldaps` to use LDAPS (port 636).

---

### 2. NT Hash / Pass-the-Hash

Supply the NT hash (or `LM:NT` pair) instead of a password.

```bash
# NT hash only (LM portion is zeroed automatically)
maul enum -d ellingson.com -u e.belford -H aad3b435b51404eeaad3b435b51404ee:4c4f5e5e... --dc 10.0.0.1

# Or just the NT portion
maul enum -d ellingson.com -u e.belford -H 4c4f5e5e... --dc 10.0.0.1
```

Internally uses impacket's LDAP client for PtH because ldap3 cannot do it natively. The LDAP search layer is wrapped in a compatibility shim — most module queries work, but some edge cases may surface errors.

---

### 3. AES Key (Kerberos)

Use a Kerberos AES-128 or AES-256 key instead of a password or hash.

```bash
maul enum -d ellingson.com -u e.belford --aes-key <64-hex-chars> --dc 10.0.0.1
```

Requires correct time sync with the KDC (within 5 minutes). Use `--kdcHost` if the KDC hostname differs from the DC.

---

### 4. Kerberos ccache (`-k`)

Use an existing Kerberos ticket from a ccache file (e.g. from `getTGT.py`, `impacket-getTGT`, or a stolen ccache).

```bash
export KRB5CCNAME=/tmp/e.belford.ccache
maul enum -d ellingson.com -u e.belford -k --dc 10.0.0.1
```

Requires DNS to resolve the DC hostname (not just IP). If DNS doesn't point to the DC, add an entry to `/etc/hosts`.

---

### 5. Certificate / PKINIT (`--pfx`)

Authenticate with a PFX/P12 certificate file. Maul uses certipy's PKINIT implementation to obtain a TGT, then proceeds with Kerberos.

```bash
maul enum -d ellingson.com -u e.belford --pfx e.belford.pfx --pfx-pass 'cert_password' --dc 10.0.0.1
```

Use this after exploiting an ADCS misconfiguration (ESC1, ESC3, etc.) to obtain a certificate. Requires a domain-joined-valid certificate with Client Authentication EKU.

---

### 6. Pass-the-Cert / Schannel (`--pfx --pass-the-cert`)

Use a client certificate for LDAPS Schannel authentication (the `EXTERNAL` SASL mechanism). Different from PKINIT — no Kerberos involved; the TLS handshake itself authenticates.

```bash
maul enum -d ellingson.com --pfx machine.pfx --pfx-pass '' --pass-the-cert --dc 10.0.0.1
```

Requires LDAPS (automatically forced when `--pass-the-cert` is set). The certificate must be valid for the target account — typically used after exploiting ADCS with a machine account certificate.

---

### 7. LDAPS (`--ldaps`)

Force LDAPS (port 636) for any auth method. Transport is SSL/TLS. Server certificate validation is disabled.

```bash
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --ldaps --dc 10.0.0.1
```

Use when the DC has LDAP signing/channel binding enforced and plain LDAP is blocked.

---

## Common Auth Errors

| Error | Cause | Fix |
|-------|-------|-----|
| `Cannot reach <dc>:389` | Wrong IP, DC down, or firewall | Verify `--dc` IP; check `nmap -p 389,636` |
| `Authentication failed for <user>@<domain>` | Wrong password, locked account, or wrong domain | Check creds; verify `--domain` matches the DC's domain |
| `STARTTLS failed` | DC doesn't support STARTTLS upgrade | Don't pass `--ldaps` on port 389; use plain LDAP or `--ldaps` on 636 |
| `DC serves 'DC=X' but you specified 'Y'` | `--dc` IP serves a different domain | Use the correct DC for the target domain |
| `KerberosError: Clock skew` | System clock >5min off | `ntpdate <dc_ip>` or `sudo rdate -n <dc_ip>` |

## Cross-Domain Auth

To enumerate a trusted domain, connect directly to a DC in that domain with valid credentials for that domain. Maul does not perform cross-domain enumeration through trust relationships automatically.

```bash
# Enumerate ellingson.com
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1

# Enumerate corp.ellingson.com separately
maul enum -d corp.ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.2
```
