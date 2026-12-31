#!/usr/bin/env python3
"""Collect a read-only Linux host security posture report."""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any


COMMAND_TIMEOUT = 8
MAX_SCAN_ENTRIES = 50_000
MAX_EXAMPLES = 50
SSH_KEYS = (
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "x11forwarding",
    "maxauthtries",
)


def run_command(args: list[str], timeout: int = COMMAND_TIMEOUT) -> dict[str, Any]:
    """Run a fixed-argument, read-only command without invoking a shell."""
    executable = shutil.which(args[0])
    if not executable:
        return {"status": "unavailable", "detail": f"{args[0]} not found"}

    try:
        result = subprocess.run(
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "detail": f"Timed out after {timeout}s"}
    except OSError as exc:
        return {"status": "error", "detail": str(exc)}

    return {
        "status": "ok" if result.returncode == 0 else "error",
        "returncode": result.returncode,
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
    }


def read_text(path: Path) -> tuple[str | None, str | None]:
    try:
        return path.read_text(encoding="utf-8", errors="replace"), None
    except OSError as exc:
        return None, str(exc)


def collect_accounts() -> dict[str, Any]:
    text, error = read_text(Path("/etc/passwd"))
    if text is None:
        return {"status": "error", "detail": error}

    users = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) < 7:
            continue
        try:
            uid = int(fields[2])
        except ValueError:
            continue
        users.append(
            {
                "username": fields[0],
                "uid": uid,
                "home": fields[5],
                "shell": fields[6],
            }
        )

    group_text, group_error = read_text(Path("/etc/group"))
    groups: dict[str, list[str]] = {}
    if group_text is not None:
        for line in group_text.splitlines():
            fields = line.split(":")
            if len(fields) >= 4:
                groups[fields[0]] = [name for name in fields[3].split(",") if name]

    shell_users = [
        user["username"]
        for user in users
        if user["shell"] and Path(user["shell"]).name not in {"false", "nologin"}
    ]
    privileged_groups = {
        name: groups[name] for name in ("sudo", "wheel") if name in groups
    }
    shadow_text, shadow_error = read_text(Path("/etc/shadow"))
    password_states: dict[str, str] = {}
    if shadow_text is not None:
        for line in shadow_text.splitlines():
            fields = line.split(":")
            if len(fields) < 2:
                continue
            password = fields[1]
            if password in {"", "!", "!!", "*"} or password.startswith("!"):
                state = "locked" if password else "empty"
            else:
                state = "set"
            password_states[fields[0]] = state

    return {
        "status": "ok",
        "uid_0_accounts": [u["username"] for u in users if u["uid"] == 0],
        "interactive_shell_accounts": shell_users,
        "privileged_groups": privileged_groups,
        "password_states": password_states,
        "password_state_status": "ok" if shadow_text is not None else "unavailable",
        "password_state_detail": shadow_error,
        "groups_status": "ok" if group_text is not None else "unavailable",
        "groups_detail": group_error,
    }


def collect_host() -> dict[str, Any]:
    ips = run_command(["ip", "-o", "address", "show"])
    addresses = []
    if ips.get("status") == "ok":
        for line in ips["stdout"].splitlines():
            match = re.search(r"\binet6?\s+(\S+)", line)
            if match:
                addresses.append(match.group(1))

    uptime_text, uptime_error = read_text(Path("/proc/uptime"))
    uptime_seconds = None
    if uptime_text:
        try:
            uptime_seconds = int(float(uptime_text.split()[0]))
        except (ValueError, IndexError):
            pass

    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "uptime_seconds": uptime_seconds,
        "uptime_status": "ok" if uptime_seconds is not None else "unavailable",
        "uptime_detail": uptime_error,
        "ip_addresses": addresses,
        "ip_addresses_status": ips["status"],
        "ip_addresses_detail": ips.get("detail") or ips.get("stderr"),
        "collected_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def collect_network() -> dict[str, Any]:
    sockets = run_command(["ss", "-H", "-lntup"])
    forwarding_text, forwarding_error = read_text(Path("/proc/sys/net/ipv4/ip_forward"))
    forwarding = forwarding_text.strip() == "1" if forwarding_text is not None else None
    firewall: dict[str, Any] = {}
    for name, args in (
        ("ufw", ["ufw", "status", "verbose"]),
        ("firewalld", ["firewall-cmd", "--state"]),
        ("nftables", ["nft", "list", "tables"]),
        ("iptables", ["iptables", "-S"]),
    ):
        result = run_command(args)
        if result.get("status") != "unavailable":
            result["stdout"] = "\n".join(result.get("stdout", "").splitlines()[:100])
            firewall[name] = result

    return {
        "listening_sockets": sockets.get("stdout", "").splitlines(),
        "listening_sockets_status": sockets["status"],
        "listening_sockets_detail": sockets.get("detail") or sockets.get("stderr"),
        "ipv4_forwarding_enabled": forwarding,
        "ipv4_forwarding_status": "ok" if forwarding is not None else "unavailable",
        "ipv4_forwarding_detail": forwarding_error,
        "firewall_checks": firewall,
    }


def collect_ssh() -> dict[str, Any]:
    result = run_command(["sshd", "-T"])
    settings: dict[str, str] = {}
    if result.get("status") == "ok":
        for line in result["stdout"].splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2 and fields[0].lower() in SSH_KEYS:
                settings[fields[0].lower()] = fields[1]

    auth = run_command(
        [
            "journalctl",
            "--no-pager",
            "--since",
            "7 days ago",
            "-u",
            "ssh",
            "-u",
            "sshd",
            "-o",
            "short-iso",
        ],
        timeout=15,
    )
    log_source = "journal"
    auth_text = auth.get("stdout", "")
    if auth["status"] != "ok":
        log_source = "unavailable"
        for path in (Path("/var/log/auth.log"), Path("/var/log/secure")):
            text, _ = read_text(path)
            if text is not None:
                auth_text = "\n".join(text.splitlines()[-20_000:])
                log_source = str(path)
                break

    failure_pattern = re.compile(
        r"failed password|invalid user|authentication failure|failed publickey",
        re.IGNORECASE,
    )
    failure_count = sum(bool(failure_pattern.search(line)) for line in auth_text.splitlines())
    return {
        "effective_settings": settings,
        "effective_settings_status": result["status"],
        "effective_settings_detail": result.get("detail") or result.get("stderr"),
        "recent_auth_failures_7d": failure_count if log_source != "unavailable" else None,
        "auth_log_source": log_source,
    }


def scan_filesystems() -> dict[str, Any]:
    roots = (
        Path("/usr/bin"),
        Path("/usr/sbin"),
        Path("/usr/local"),
        Path("/opt"),
        Path("/tmp"),
        Path("/var/tmp"),
        Path("/home"),
        Path("/etc"),
    )
    suid: list[str] = []
    sgid: list[str] = []
    writable: list[str] = []
    errors = 0
    examined = 0
    truncated = False

    def on_error(_: OSError) -> None:
        nonlocal errors
        errors += 1

    for root in roots:
        if not root.is_dir():
            continue
        for current, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
            dirs[:] = [name for name in dirs if not (Path(current) / name).is_symlink()]
            for name in dirs + files:
                path = Path(current) / name
                try:
                    info = path.lstat()
                except OSError:
                    errors += 1
                    continue
                examined += 1
                mode = info.st_mode
                rendered = str(path)
                if mode & 0o4000 and len(suid) < MAX_EXAMPLES:
                    suid.append(rendered)
                if mode & 0o2000 and len(sgid) < MAX_EXAMPLES:
                    sgid.append(rendered)
                if mode & 0o002 and len(writable) < MAX_EXAMPLES:
                    writable.append(rendered)
                if examined >= MAX_SCAN_ENTRIES:
                    truncated = True
                    break
            if truncated:
                break
        if truncated:
            break

    return {
        "status": "partial" if errors or truncated else "ok",
        "roots": [str(root) for root in roots],
        "entries_examined": examined,
        "permission_or_io_errors": errors,
        "scan_truncated": truncated,
        "suid_count_sampled": len(suid),
        "sgid_count_sampled": len(sgid),
        "world_writable_count_sampled": len(writable),
        "suid_examples": suid,
        "sgid_examples": sgid,
        "world_writable_examples": writable,
        "note": f"Examples are limited to {MAX_EXAMPLES}; counts are capped at that limit.",
    }


def collect_services_and_updates() -> dict[str, Any]:
    running = run_command(
        ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"]
    )
    failed = run_command(
        ["systemctl", "list-units", "--type=service", "--state=failed", "--no-legend", "--no-pager"]
    )
    services = {
        "running": running.get("stdout", "").splitlines(),
        "running_status": running["status"],
        "running_detail": running.get("detail") or running.get("stderr"),
        "failed": failed.get("stdout", "").splitlines(),
        "failed_status": failed["status"],
        "failed_detail": failed.get("detail") or failed.get("stderr"),
    }

    updates: dict[str, Any] = {"status": "unsupported", "manager": None, "pending_count": None}
    if shutil.which("apt"):
        result = run_command(["apt", "list", "--upgradable"], timeout=20)
        lines = [
            line for line in result.get("stdout", "").splitlines()
            if "/" in line and not line.startswith("Listing")
        ]
        updates = {
            "status": result["status"],
            "manager": "apt",
            "pending_count": len(lines) if result["status"] == "ok" else None,
            "packages": lines[:100],
            "detail": result.get("detail") or result.get("stderr"),
        }
    elif shutil.which("dnf"):
        result = run_command(["dnf", "--cacheonly", "check-update", "--quiet"], timeout=20)
        lines = result.get("stdout", "").splitlines()
        valid = result.get("returncode") in (0, 100)
        packages = [
            line for line in lines
            if line and not line.startswith(("Last metadata", "Obsoleting"))
        ]
        updates = {
            "status": "ok" if valid else result["status"],
            "manager": "dnf",
            "pending_count": len(packages) if valid else None,
            "packages": packages[:100],
            "detail": result.get("detail") or result.get("stderr"),
        }
    return {"services": services, "updates": updates}


def make_findings(report: dict[str, Any]) -> list[str]:
    findings = []
    accounts = report["accounts"]
    other_uid0 = [name for name in accounts.get("uid_0_accounts", []) if name != "root"]
    if other_uid0:
        findings.append("Additional account(s) use UID 0: " + ", ".join(other_uid0))
    empty_password_accounts = [
        name
        for name, state in accounts.get("password_states", {}).items()
        if state == "empty"
    ]
    if empty_password_accounts:
        findings.append(
            "Account(s) have an empty password field in /etc/shadow: "
            + ", ".join(empty_password_accounts)
        )

    ssh = report["ssh"]
    settings = ssh.get("effective_settings", {})
    if settings.get("permitrootlogin", "").lower() == "yes":
        findings.append("SSH permits direct root login.")
    if settings.get("passwordauthentication", "").lower() == "yes":
        findings.append("SSH password authentication is enabled.")
    failures = ssh.get("recent_auth_failures_7d")
    if failures:
        findings.append(f"{failures} matching authentication failure log entries were found in the checked period.")

    network = report["network"]
    if network.get("ipv4_forwarding_enabled"):
        findings.append("IPv4 forwarding is enabled.")
    filesystem = report["filesystem"]
    if filesystem.get("world_writable_count_sampled"):
        findings.append(
            "World-writable files/directories were found in scanned paths "
            f"(up to {MAX_EXAMPLES} examples). Review context and ownership."
        )
    if filesystem.get("scan_truncated"):
        findings.append("The filesystem permission scan reached its entry limit; results are incomplete.")
    if not findings:
        findings.append("No configured risk flags were detected; this is not a guarantee of system security.")
    return findings


def render_markdown(report: dict[str, Any]) -> str:
    def section(title: str, data: Any) -> str:
        return f"## {title}\n\n```json\n{json.dumps(data, indent=2, ensure_ascii=False)}\n```\n"

    findings = "\n".join(f"- {item}" for item in report["findings"])
    parts = [
        "# Linux Host Security Posture Report",
        "",
        "## Findings / Risk Flags",
        "",
        findings,
        "",
        f"Collected at: `{report['host']['collected_at_utc']}`",
        "",
        section("Host & Time Context", report["host"]),
        section("Accounts & Privileges", report["accounts"]),
        section("Network & Firewall Exposure", report["network"]),
        section("Authentication & SSH", report["ssh"]),
        section("Filesystem Permissions", report["filesystem"]),
        section("Services & Updates", report["services_and_updates"]),
        "## Limitations",
        "",
        "- Checks are read-only; results depend on installed tools and the running user's permissions.",
        "- Missing, timed-out, and permission-restricted checks are reported as unavailable or partial.",
        "- This report is a triage aid, not a complete security audit.",
        "",
    ]
    return "\n".join(parts)


def render_html(report: dict[str, Any]) -> str:
    def esc(value: Any) -> str:
        if value is None:
            value = "Not available"
        elif isinstance(value, bool):
            value = "Yes" if value else "No"
        elif isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        return html.escape(str(value))

    def table(rows: list[tuple[str, Any]]) -> str:
        body = "".join(
            f"<tr><th scope=\"row\">{esc(label)}</th><td>{esc(value)}</td></tr>"
            for label, value in rows
        )
        return f"<div class=\"table-wrap\"><table><tbody>{body}</tbody></table></div>"

    def list_items(items: list[Any], empty: str = "None reported") -> str:
        if not items:
            return f"<p class=\"muted\">{esc(empty)}</p>"
        return "<ul>" + "".join(f"<li>{esc(item)}</li>" for item in items) + "</ul>"

    def details(title: str, items: list[Any]) -> str:
        if not items:
            return f"<p class=\"muted\">{esc(title)}: none reported</p>"
        return (
            f"<details><summary>{esc(title)} ({len(items)})</summary>"
            f"{list_items(items)}</details>"
        )

    def section(section_id: str, title: str, body: str) -> str:
        return (
            f"<section class=\"card\" id=\"{esc(section_id)}\">"
            f"<h2>{esc(title)}</h2>{body}</section>"
        )

    host = report["host"]
    accounts = report["accounts"]
    network = report["network"]
    ssh = report["ssh"]
    filesystem = report["filesystem"]
    service_data = report["services_and_updates"]
    services = service_data["services"]
    updates = service_data["updates"]
    no_flags = report["findings"] == [
        "No configured risk flags were detected; this is not a guarantee of system security."
    ]
    finding_class = "notice" if no_flags else "warning"
    findings = "".join(
        f"<li>{esc(item)}</li>" for item in report["findings"]
    )

    host_section = table(
        [
            ("Hostname", host.get("hostname")),
            ("Operating system", host.get("os")),
            ("Kernel", host.get("kernel")),
            ("Architecture", host.get("architecture")),
            ("Uptime (seconds)", host.get("uptime_seconds")),
            ("IP addresses", ", ".join(host.get("ip_addresses", [])) or "None detected"),
            ("Collected (UTC)", host.get("collected_at_utc")),
        ]
    )
    account_section = (
        table(
            [
                ("UID 0 accounts", ", ".join(accounts.get("uid_0_accounts", [])) or "None reported"),
                (
                    "Interactive-shell accounts",
                    ", ".join(accounts.get("interactive_shell_accounts", [])) or "None reported",
                ),
                ("Sudo/wheel groups", accounts.get("privileged_groups", {})),
                ("Password states (no hashes)", accounts.get("password_states", {})),
                ("Password state check", accounts.get("password_state_status")),
            ]
        )
    )
    firewall_parts = []
    for name, result in network.get("firewall_checks", {}).items():
        command_output = result.get("stdout") or result.get("detail") or result.get("stderr") or "No output"
        firewall_parts.append(
            f"<details><summary>{esc(name)} — {esc(result.get('status'))}</summary>"
            f"<pre>{esc(command_output)}</pre></details>"
        )
    if not firewall_parts:
        firewall_parts.append('<p class="muted">No supported firewall utility was found.</p>')
    network_section = (
        table(
            [
                ("Listening sockets check", network.get("listening_sockets_status")),
                ("IPv4 forwarding", network.get("ipv4_forwarding_enabled")),
            ]
        )
        + "<h3>Listening sockets</h3>"
        + list_items(network.get("listening_sockets", []), "No listening sockets reported")
        + "<h3>Firewall checks</h3>"
        + "".join(firewall_parts)
    )
    ssh_section = table(
        [
            ("Effective settings check", ssh.get("effective_settings_status")),
            ("Selected SSH settings", ssh.get("effective_settings", {})),
            ("Authentication failures (7 days)", ssh.get("recent_auth_failures_7d")),
            ("Authentication log source", ssh.get("auth_log_source")),
        ]
    )
    filesystem_section = (
        table(
            [
                ("Scan status", filesystem.get("status")),
                ("Entries examined", filesystem.get("entries_examined")),
                ("Permission/I/O errors", filesystem.get("permission_or_io_errors")),
                ("Scan truncated", filesystem.get("scan_truncated")),
                ("SUID examples (max 50)", filesystem.get("suid_count_sampled")),
                ("SGID examples (max 50)", filesystem.get("sgid_count_sampled")),
                ("World-writable examples (max 50)", filesystem.get("world_writable_count_sampled")),
            ]
        )
        + details("SUID paths", filesystem.get("suid_examples", []))
        + details("SGID paths", filesystem.get("sgid_examples", []))
        + details("World-writable paths", filesystem.get("world_writable_examples", []))
        + f"<p class=\"muted\">{esc(filesystem.get('note'))}</p>"
    )
    update_packages = updates.get("packages", [])
    services_section = (
        table(
            [
                ("Running services check", services.get("running_status")),
                ("Failed services check", services.get("failed_status")),
                ("Update manager", updates.get("manager")),
                ("Update check", updates.get("status")),
                ("Pending updates", updates.get("pending_count")),
            ]
        )
        + details("Running services", services.get("running", []))
        + details("Failed services", services.get("failed", []))
        + details("Pending package updates", update_packages)
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <title>Linux Host Audit — {esc(host.get('hostname'))}</title>
  <style>
    :root {{ color-scheme: light; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; color: #172033; background: #f3f6fb; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; line-height: 1.55; }}
    header {{ padding: 2rem max(1rem, calc((100% - 1040px) / 2)); color: white; background: linear-gradient(120deg, #12335b, #176b73); }}
    header h1 {{ margin: 0 0 .4rem; font-size: clamp(1.7rem, 4vw, 2.4rem); }}
    header p {{ margin: .2rem 0; color: #e0f2f1; }}
    main {{ max-width: 1040px; margin: 1.5rem auto; padding: 0 1rem 2rem; }}
    nav {{ display: flex; flex-wrap: wrap; gap: .55rem; margin-bottom: 1rem; }}
    nav a {{ color: #125b70; background: white; border: 1px solid #d5e0eb; border-radius: 999px; padding: .35rem .75rem; text-decoration: none; font-size: .9rem; }}
    nav a:hover, nav a:focus {{ background: #e7f5f4; }}
    .card {{ background: white; border: 1px solid #dce5ef; border-radius: 14px; padding: 1.2rem clamp(1rem, 3vw, 1.5rem); margin: 1rem 0; box-shadow: 0 4px 16px #132b4510; scroll-margin-top: 1rem; }}
    h2 {{ margin: 0 0 .9rem; font-size: 1.35rem; }}
    h3 {{ margin: 1.2rem 0 .4rem; font-size: 1rem; }}
    .warning {{ border-left: 5px solid #d97706; background: #fffaf0; }}
    .notice {{ border-left: 5px solid #16826b; background: #f0fbf7; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ text-align: left; vertical-align: top; border-bottom: 1px solid #edf1f5; padding: .58rem .55rem; overflow-wrap: anywhere; }}
    th {{ width: 30%; color: #4a5b70; font-weight: 600; }}
    ul {{ padding-left: 1.3rem; }}
    li {{ margin: .25rem 0; overflow-wrap: anywhere; }}
    details {{ margin: .65rem 0; border: 1px solid #e0e7ef; border-radius: 8px; padding: .65rem .8rem; }}
    summary {{ cursor: pointer; color: #125b70; font-weight: 600; }}
    pre {{ white-space: pre-wrap; overflow-wrap: anywhere; max-height: 24rem; overflow: auto; background: #f5f7fa; padding: .75rem; border-radius: 6px; }}
    .muted, footer {{ color: #607086; font-size: .9rem; }}
    footer {{ text-align: center; padding: 1rem; }}
    @media (max-width: 600px) {{ th {{ width: 40%; }} .card {{ border-radius: 10px; }} }}
    @media print {{ :root {{ background: white; }} header {{ background: #12335b !important; print-color-adjust: exact; }} main {{ max-width: none; margin: .5rem auto; }} nav {{ display: none; }} .card {{ box-shadow: none; break-inside: avoid; }} details > * {{ display: block; }} }}
  </style>
</head>
<body>
  <header>
    <h1>Linux Host Security Posture</h1>
    <p>{esc(host.get('hostname'))} · collected {esc(host.get('collected_at_utc'))}</p>
    <p>Read-only triage report — findings need human review.</p>
  </header>
  <main>
    <nav aria-label="Report sections">
      <a href="#findings">Findings</a><a href="#host">Host</a><a href="#accounts">Accounts</a>
      <a href="#network">Network</a><a href="#ssh">SSH</a><a href="#filesystem">Filesystem</a><a href="#services">Services &amp; updates</a>
    </nav>
    {section("findings", "Findings / Risk Flags", f'<ul class="{finding_class}">{findings}</ul>')}
    {section("host", "Host & Time Context", host_section)}
    {section("accounts", "Accounts & Privileges", account_section)}
    {section("network", "Network & Firewall", network_section)}
    {section("ssh", "Authentication & SSH", ssh_section)}
    {section("filesystem", "Filesystem Permissions", filesystem_section)}
    {section("services", "Services & Updates", services_section)}
    <p class="muted">Checks are read-only and can be incomplete due to missing tools or permissions. This report is not a complete security audit. Handle and share it as sensitive host data.</p>
  </main>
  <footer>Generated by Linux Host Audit Reporter</footer>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("audit-reports"),
        help="directory for report.html, report.md, and report.json (default: audit-reports)",
    )
    args = parser.parse_args()

    report: dict[str, Any] = {
        "schema_version": 1,
        "host": collect_host(),
        "accounts": collect_accounts(),
        "network": collect_network(),
        "ssh": collect_ssh(),
        "filesystem": scan_filesystems(),
        "services_and_updates": collect_services_and_updates(),
    }
    report["findings"] = make_findings(report)

    try:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        (args.output_dir / "report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (args.output_dir / "report.md").write_text(
            render_markdown(report), encoding="utf-8"
        )
        (args.output_dir / "report.html").write_text(
            render_html(report), encoding="utf-8"
        )
    except OSError as exc:
        parser.exit(1, f"error: could not write report files: {exc}\n")

    print(f"Reports written to {args.output_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
