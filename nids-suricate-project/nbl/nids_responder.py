#!/usr/bin/env python3
"""
Task 4 — Network Intrusion Detection System (All-in-One Script)
- Generates custom Suricata rules (suricata_local.rules)
- Generates sample telemetry (sample_eve.json)
- Monitors eve.json continuously and triggers safe automated response
- Generates an interactive HTML SOC dashboard (nids_dashboard.html)
"""

import argparse
import html
import ipaddress
import json
import logging
import platform
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("nids_response.log", encoding="utf-8"),
        logging.StreamHandler(),
    ],
)

SURICATA_RULES = """# Custom Suricata NIDS Rules - Task 4
alert icmp any any -> $HOME_NET any (msg:"NIDS-ALERT [Recon] High-rate ICMP echo sweep detected"; itype:8; threshold:type both, track by_src, count 15, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET 22 (msg:"NIDS-ALERT [BruteForce] Potential SSH brute-force activity"; flow:to_server,established; threshold:type both, track by_src, count 5, seconds 30; classtype:attempted-admin; sid:1000002; rev:1;)
alert http any any -> $HOME_NET any (msg:"NIDS-ALERT [WebScan] Automated vulnerability scanner User-Agent"; content:"User-Agent|3a|"; nocase; pcre:"/^User-Agent\\x3a[^\\r\\n]*(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wpscan)/mi"; classtype:web-application-attack; sid:1000003; rev:1;)
alert http any any -> $HOME_NET any (msg:"NIDS-ALERT [Policy] Cleartext HTTP Authorization header detected"; content:"Authorization|3a 20|Basic"; nocase; classtype:policy-violation; sid:1000004; rev:1;)
"""


def write_rules_file(path: Path) -> None:
    path.write_text(SURICATA_RULES, encoding="utf-8")
    logging.info("Suricata rules written to %s", path.resolve())


def generate_sample_eve(path: Path) -> None:
    now = datetime.now(timezone.utc).isoformat()
    events = [
        ("192.168.1.50", "192.168.1.10", 1000002, 1, "NIDS-ALERT [BruteForce] Potential SSH brute-force activity"),
        ("192.168.1.50", "192.168.1.10", 1000002, 1, "NIDS-ALERT [BruteForce] Potential SSH brute-force activity"),
        ("10.0.0.24", "192.168.1.10", 1000003, 2, "NIDS-ALERT [WebScan] Automated vulnerability scanner User-Agent"),
        ("172.16.4.12", "192.168.1.10", 1000001, 3, "NIDS-ALERT [Recon] High-rate ICMP echo sweep detected"),
        ("203.0.113.88", "192.168.1.10", 1000004, 2, "NIDS-ALERT [Policy] Cleartext HTTP Authorization header detected"),
    ]
    with path.open("w", encoding="utf-8") as f:
        for src, dst, sid, sev, sig in events:
            record = {
                "timestamp": now,
                "event_type": "alert",
                "src_ip": src,
                "dest_ip": dst,
                "alert": {"signature_id": sid, "severity": sev, "signature": sig},
            }
            f.write(json.dumps(record) + "\n")
    logging.info("Sample telemetry written to %s", path.resolve())


def parse_alerts(eve_path: Path) -> list[dict]:
    alerts: list[dict] = []
    with eve_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_type") == "alert":
                alerts.append(record)
    return alerts


def is_blockable_ip(ip_str: str, allowlist: set[str]) -> bool:
    if ip_str in allowlist:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip_obj.is_loopback
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_link_local
    )


def enforce_block(ip_str: str, apply_firewall: bool) -> str:
    os_name = platform.system().lower()
    if os_name == "linux":
        cmd = ["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"]
    elif os_name == "windows":
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name=NIDS_BLOCK_{ip_str}", "dir=in", "action=block", f"remoteip={ip_str}",
        ]
    else:
        cmd = ["echo", f"Unsupported OS: {ip_str}"]

    if not apply_firewall:
        return f"SIMULATED -> {' '.join(cmd)}"

    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return f"ENFORCED -> {' '.join(cmd)}"


def process_alert_event(
    event: dict,
    max_severity: int,
    allowlist: set[str],
    apply_firewall: bool,
    blocked_cache: set[str],
) -> None:
    alert = event.get("alert", {})
    severity = int(alert.get("severity", 3))
    signature = alert.get("signature", "Unknown Signature")
    sid = alert.get("signature_id", "N/A")
    src_ip = str(event.get("src_ip", ""))
    dest_ip = str(event.get("dest_ip", ""))

    logging.warning(
        "ALERT | SID=%s | Sev=%d | %s -> %s | %s",
        sid, severity, src_ip, dest_ip, signature,
    )

    if severity <= max_severity and src_ip not in blocked_cache:
        if is_blockable_ip(src_ip, allowlist):
            try:
                outcome = enforce_block(src_ip, apply_firewall=apply_firewall)
                blocked_cache.add(src_ip)
                logging.info("RESPONSE | IP=%s | %s", src_ip, outcome)
            except subprocess.CalledProcessError as exc:
                logging.error("Block failed for %s: %s", src_ip, exc.stderr.strip())
        else:
            logging.info("SKIPPED | IP=%s is allowlisted or non-routable", src_ip)


def run_responder(
    eve_path: Path,
    max_severity: int,
    allowlist: set[str],
    apply_firewall: bool,
    watch: bool,
) -> None:
    blocked_cache: set[str] = set()

    while not eve_path.exists():
        if not watch:
            raise FileNotFoundError(f"Log file not found: {eve_path}")
        logging.warning("Waiting for %s...", eve_path)
        time.sleep(2)

    with eve_path.open("r", encoding="utf-8", errors="replace") as f:
        if watch:
            f.seek(0, 2)
            logging.info("Continuous monitoring started on %s (Ctrl+C to stop)", eve_path)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.3)
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event_type") == "alert":
                    process_alert_event(event, max_severity, allowlist, apply_firewall, blocked_cache)
        else:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event_type") == "alert":
                    process_alert_event(event, max_severity, allowlist, apply_firewall, blocked_cache)


def build_dashboard(alerts: list[dict], eve_path: Path, out_path: Path) -> None:
    esc = html.escape
    total = len(alerts)
    sev_counts = Counter(int(a.get("alert", {}).get("severity", 3)) for a in alerts)
    sig_counts = Counter(a.get("alert", {}).get("signature", "Unknown") for a in alerts)
    src_counts = Counter(a.get("src_ip", "Unknown") for a in alerts)

    high = sev_counts.get(1, 0)
    medium = sev_counts.get(2, 0)
    low = sev_counts.get(3, 0)

    max_sig = max(sig_counts.values(), default=1)
    sig_html = "".join(
        f'<div class="bar-row"><div class="bar-label"><span>{esc(sig)}</span><strong>{cnt}</strong></div>'
        f'<div class="bar-track"><div class="bar-fill" style="width:{int((cnt / max_sig) * 100)}%"></div></div></div>'
        for sig, cnt in sig_counts.most_common(8)
    ) or "<p>No alerts recorded.</p>"

    ip_html = "".join(
        f"<tr><td><code>{esc(ip)}</code></td><td>{cnt}</td></tr>"
        for ip, cnt in src_counts.most_common(8)
    ) or "<tr><td colspan='2'>No data</td></tr>"

    recent_html = ""
    for item in alerts[-10:][::-1]:
        al = item.get("alert", {})
        sev = int(al.get("severity", 3))
        badge_cls = f"sev-{sev if sev in (1, 2, 3) else 3}"
        recent_html += (
            f"<tr><td>{esc(str(item.get('timestamp', ''))[:19])}</td>"
            f"<td><span class='badge {badge_cls}'>Sev {sev}</span></td>"
            f"<td><code>{esc(str(item.get('src_ip', '')))}</code></td>"
            f"<td><code>{esc(str(item.get('dest_ip', '')))}</code></td>"
            f"<td>{esc(str(al.get('signature', '')))}</td></tr>"
        )
    if not recent_html:
        recent_html = "<tr><td colspan='5'>No alerts recorded.</td></tr>"

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NIDS SOC Dashboard</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 2rem; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  .sub {{ color: #94a3b8; margin-bottom: 1.5rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 1.5rem; }}
  .kpi {{ background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 1rem; }}
  .kpi span {{ font-size: 0.82rem; color: #94a3b8; display: block; }}
  .kpi strong {{ font-size: 1.7rem; margin-top: 0.25rem; display: block; }}
  .grid {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 1.2rem; }}
  .bar-row {{ margin-bottom: 0.75rem; }}
  .bar-label {{ display: flex; justify-content: space-between; font-size: 0.88rem; margin-bottom: 0.25rem; }}
  .bar-track {{ background: #1e293b; height: 8px; border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ background: #38bdf8; height: 100%; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 0.55rem 0.6rem; border-bottom: 1px solid #1f2937; }}
  th {{ color: #94a3b8; }}
  code {{ background: #1e293b; padding: 0.15rem 0.4rem; border-radius: 4px; color: #7dd3fc; }}
  .badge {{ padding: 0.2rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .sev-1 {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .sev-2 {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  .sev-3 {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Network Intrusion Detection System (NIDS) — SOC Report</h1>
  <div class="sub">Source: <code>{esc(str(eve_path))}</code></div>
  <div class="kpis">
    <div class="kpi"><span>Total Alerts</span><strong>{total}</strong></div>
    <div class="kpi"><span>High (1)</span><strong style="color:#f87171">{high}</strong></div>
    <div class="kpi"><span>Medium (2)</span><strong style="color:#fbbf24">{medium}</strong></div>
    <div class="kpi"><span>Low (3)</span><strong style="color:#38bdf8">{low}</strong></div>
  </div>
  <div class="grid">
    <div class="card"><h2>Top Signatures</h2>{sig_html}</div>
    <div class="card"><h2>Top Source IPs</h2><table><thead><tr><th>IP</th><th>Hits</th></tr></thead><tbody>{ip_html}</tbody></table></div>
  </div>
  <div class="card"><h2>Recent Alerts</h2><table><thead><tr><th>Time</th><th>Severity</th><th>Source</th><th>Dest</th><th>Signature</th></tr></thead><tbody>{recent_html}</tbody></table></div>
</div>
</body>
</html>"""
    out_path.write_text(page, encoding="utf-8")
    logging.info("Dashboard generated at %s", out_path.resolve())


def main() -> None:
    parser = argparse.ArgumentParser(description="All-in-one NIDS tool")
    parser.add_argument("--eve", type=Path, default=Path("sample_eve.json"))
    parser.add_argument("--out", type=Path, default=Path("nids_dashboard.html"))
    parser.add_argument("--rules-out", type=Path, default=Path("suricata_local.rules"))
    parser.add_argument("--max-severity", type=int, default=2)
    parser.add_argument("--allowlist", nargs="*", default=["127.0.0.1", "::1"])
    parser.add_argument("--apply", action="store_true", help="Apply live firewall block rules")
    parser.add_argument("--watch", action="store_true", help="Monitor eve.json continuously")
    parser.add_argument("--sim", action="store_true", help="Generate sample_eve.json first")
    parser.add_argument("--no-dashboard", action="store_true", help="Skip HTML dashboard generation")
    args = parser.parse_args()

    write_rules_file(args.rules_out)

    if args.sim:
        generate_sample_eve(args.eve)

    try:
        run_responder(
            eve_path=args.eve,
            max_severity=args.max_severity,
            allowlist=set(args.allowlist),
            apply_firewall=args.apply,
            watch=args.watch,
        )
    except KeyboardInterrupt:
        logging.info("Stopped by user.")

    if not args.no_dashboard and args.eve.exists():
        alerts = parse_alerts(args.eve)
        build_dashboard(alerts, args.eve, args.out)


if __name__ == "__main__":
    main()