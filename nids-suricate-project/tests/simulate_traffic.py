#!/usr/bin/env python3
"""Generates sample Suricata eve.json alert records to validate the NIDS pipeline."""

import json
from datetime import datetime, timezone
from pathlib import Path

SAMPLE_EVENTS = [
    ("192.168.1.50", "192.168.1.10", 1000002, 1, "NIDS-ALERT [BruteForce] Potential SSH brute-force activity"),
    ("192.168.1.50", "192.168.1.10", 1000002, 1, "NIDS-ALERT [BruteForce] Potential SSH brute-force activity"),
    ("10.0.0.24", "192.168.1.10", 1000003, 2, "NIDS-ALERT [WebScan] Automated vulnerability scanner User-Agent"),
    ("172.16.4.12", "192.168.1.10", 1000001, 3, "NIDS-ALERT [Recon] High-rate ICMP echo sweep detected"),
    ("203.0.113.88", "192.168.1.10", 1000004, 2, "NIDS-ALERT [Policy] Cleartext HTTP Authorization header detected"),
]


def main() -> None:
    out_file = Path("sample_eve.json")
    now = datetime.now(timezone.utc).isoformat()

    with out_file.open("w", encoding="utf-8") as f:
        for src, dst, sid, sev, sig in SAMPLE_EVENTS:
            record = {
                "timestamp": now,
                "event_type": "alert",
                "src_ip": src,
                "dest_ip": dst,
                "alert": {
                    "signature_id": sid,
                    "severity": sev,
                    "signature": sig,
                },
            }
            f.write(json.dumps(record) + "\n")

    print(f"[OK] Sample telemetry written to {out_file.resolve()}")


if __name__ == "__main__":
    main()