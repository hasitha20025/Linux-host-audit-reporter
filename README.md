# Linux Host Audit Reporter

A read-only Python CLI that collects a Linux host's security posture and triage
signals into Markdown and JSON reports. It uses Python's standard library and
does not change host configuration.

## Run

```bash
python3 audit_report.py
```

By default, the reports are written to `audit-reports/report.html`,
`audit-reports/report.md`, and `audit-reports/report.json`. Open `report.html`
in a browser for a readable, responsive summary; use its print option to save
or print a PDF. Choose a different output directory with:

```bash
python3 audit_report.py --output-dir /path/to/reports
```

Run as an ordinary user for a least-privilege collection, or use `sudo` in a
trusted lab if you want to make more checks available. Some sections may be
incomplete without elevated permissions. The tool reports unavailable and
failed checks instead of treating them as successful.

## Collected sections

- Host identity, kernel, uptime, UTC collection time, and IP addresses.
- UID 0 accounts, interactive shells, sudo/wheel membership, and password
  states when `/etc/shadow` is readable. Password hashes are never collected.
- Listening sockets, IPv4 forwarding, and available firewall status commands.
- Selected effective SSH daemon settings and a count of recent authentication
  failure log entries. Raw authentication log lines are not included.
- A bounded scan for SUID/SGID and world-writable entries in common system and
  user paths. Examples are capped to keep output manageable.
- Active/failed systemd services and locally available package update status.

The report is a triage aid, not a complete security audit. It can contain
sensitive host details, so review and sanitize reports before sharing them.
