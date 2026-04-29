# Output and Reporting

## Console Output

Findings print to stdout grouped by module, sorted by severity descending within each module.

**Severity colors (rich):**

| Severity | Color | Label |
|----------|-------|-------|
| CRITICAL | bold red | `CRIT` |
| HIGH | red | `HIGH` |
| MEDIUM | yellow | ` MED` |
| LOW | cyan | ` LOW` |
| INFO | white | `INFO` |

Each finding prints: `[LABEL] module / check`, title, description, and details key-value pairs. List values are printed one bullet per item, capped at 20 items with a "… and N more" line.

A summary table with counts per severity prints at the end.

---

## Severity Filtering

By default, INFO findings are hidden (minimum displayed: LOW). Use `-v` or `--min-severity info` to show everything.

```bash
# Default: LOW and above
maul enum -d ellingson.com -u e.belford -p 'Hack_The_Planet!' --dc 10.0.0.1

# Show only HIGH and CRITICAL
maul enum ... --min-severity high

# Show everything including INFO
maul enum ... -v
maul enum ... --min-severity info
```

---

## File Output

```bash
# Write all formats (html + json + txt)
maul enum ... -o /tmp/report

# Produces:
#   /tmp/report.html
#   /tmp/report.json
#   /tmp/report.txt

# Single format
maul enum ... -o /tmp/report -f json
maul enum ... -o /tmp/report -f html
maul enum ... -o /tmp/report -f txt
```

`-f` / `--format` choices: `all` (default), `html`, `json`, `txt`

---

## JSON Report Schema

```json
{
  "meta": {
    "tool": "maul",
    "version": "0.1.0",
    "generated": "2025-01-15T12:34:56.789+00:00",
    "domain": "ellingson.com"
  },
  "summary": {
    "total": 14,
    "by_severity": {
      "CRITICAL": 2,
      "HIGH": 5,
      "MEDIUM": 4,
      "LOW": 2,
      "INFO": 1
    }
  },
  "findings": [
    {
      "module": "creds",
      "check": "ASREPRoast",
      "severity": "CRITICAL",
      "title": "AS-REP roastable accounts: 2",
      "description": "...",
      "details": {"accounts": ["svc_ldap", "svc_app"]},
      "references": ["https://attack.mitre.org/..."]
    }
  ]
}
```

---

## HTML Report

Self-contained single-file HTML. Features:
- Severity filter badges — click to toggle visibility by severity level
- All findings grouped by severity
- Details rendered inline

```bash
# Open in browser
maul enum ... -o /tmp/ellingson && xdg-open /tmp/ellingson.html
```

---

## Diff

Compare two JSON reports to track changes between scans.

```bash
maul report diff \
  --baseline /tmp/scan-jan.json \
  --current  /tmp/scan-feb.json \
  --output   /tmp/diff-jan-feb
```

Produces three files:
- `/tmp/diff-jan-feb.diff.json` — machine-readable diff
- `/tmp/diff-jan-feb.diff.txt` — text diff
- `/tmp/diff-jan-feb.diff.html` — interactive HTML diff

Diff categories: `new`, `resolved`, `escalated`, `improved`, `unchanged`. Findings are matched by `module::check` key — not by title.

---

## Convert

Re-render a JSON report to another format without re-running the scan.

```bash
# JSON → HTML
maul report convert --input /tmp/report.json --output /tmp/report -f html

# JSON → text
maul report convert --input /tmp/report.json --output /tmp/report -f txt
```

`-f` choices for convert: `html`, `txt` (not `all`)

---

## Flags

| Flag | Effect |
|------|--------|
| `--no-color` | Disable all ANSI color codes |
| `-v` / `--verbose` | Show INFO findings, module timing |
| `--debug` | DEBUG-level logging + tracebacks on module failures |
| `--min-severity LEVEL` | Filter display threshold (`critical`/`high`/`medium`/`low`/`info`) |

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Completed — no HIGH or CRITICAL findings |
| `1` | Completed — at least one HIGH or CRITICAL finding found |
| `2` | Authentication failure |
| `3` | Connection failure |

Useful for CI/CD pipelines: `maul enum ... && echo "clean"` exits non-zero if serious findings exist.
