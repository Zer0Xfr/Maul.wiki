# Installation

## Requirements

- Python 3.10+
- Linux (Kali, Parrot, Ubuntu 22.04+)
- Network access to DC on LDAP (389) or LDAPS (636), and SMB (445) for SYSVOL/GPO checks

## Install with pipx (recommended)

```bash
pipx install git+https://github.com/youruser/maul.git
maul --help
```

pipx isolates the environment and puts `maul` on your PATH automatically.

## Install with pip in a venv

```bash
python3 -m venv ~/.venvs/maul
source ~/.venvs/maul/bin/activate
pip install git+https://github.com/youruser/maul.git
maul --help
```

## Install from git clone (development)

```bash
git clone https://github.com/youruser/maul.git
cd maul
pip install -e .
maul --help
```

## Verify install

```bash
maul --version
# maul 0.1.0

maul enum --list-modules
# lists all available modules with opsec flag and description
```

## Dependencies

All installed automatically. Listed here for awareness:

| Package | Version | Purpose |
|---------|---------|---------|
| `impacket` | ≥0.12.0 | Kerberos, SMB, NTLM, NT hash auth |
| `ldap3` | ≥2.9 | LDAP queries, paged search |
| `certipy-ad` | ≥4.8 | PKINIT (used for `--pfx` auth) |
| `rich` | ≥13.0 | Console output, progress bar, tables |
| `pycryptodome` | ≥3.19 | GPP cpassword decryption (AES) |
| `dnspython` | ≥2.4 | DC discovery via DNS SRV |
| `argcomplete` | ≥3.0 | Tab completion |
| `jinja2` | ≥3.1 | (available, HTML report uses inline template) |

## Known dependency issues

**impacket version conflicts:** Many tools on Kali ship a patched `impacket` fork. If you see `ImportError` for impacket internals, install into an isolated venv rather than the system Python.

```bash
# Quick check
pip show impacket | grep Version
# should be 0.12.0 or newer
```

**certipy-ad API:** certipy's internal API changes across releases. If PKINIT auth (`--pfx`) breaks, check the certipy-ad version matches the requirement.

## Kali notes

The system Python on Kali often has conflicting impacket packages (NetExec, CrackMapExec, impacket-scripts all vendor their own). Using `pipx` avoids this entirely:

```bash
sudo apt install pipx
pipx install git+https://github.com/youruser/maul.git
```
