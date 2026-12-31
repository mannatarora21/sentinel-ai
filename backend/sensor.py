"""Read Suricata EVE records from a local file or standard input."""

import argparse
import getpass
import json
import os
import sys
from ipaddress import ip_address

import httpx


def normalize(record):
    if record.get("event_type") != "alert":
        return None
    info = record["alert"]
    destination = str(ip_address(record["dest_ip"]))
    source = str(ip_address(record["src_ip"]))
    priority = {1: 5, 2: 4, 3: 2, 4: 1}.get(int(info.get("severity", 3)), 3)
    volume = int(record.get("flow", {}).get("bytes_toserver", 0))
    return dict(
        origin=source,
        asset=destination,
        title=str(info["signature"])[:180],
        priority=priority,
        attempts=1,
        outbound_kb=max(0, volume // 1024),
    )


def forward(lines, client):
    accepted = skipped = 0
    for number, line in enumerate(lines, 1):
        try:
            signal = normalize(json.loads(line))
        except (ValueError, TypeError, KeyError, AttributeError):
            print(f"Invalid event at line {number}", file=sys.stderr)
            skipped += 1
            continue
        if not signal:
            continue
        r = client.post("/api/signals", json=signal)
        if r.status_code == 422:
            skipped += 1
            print(f"Rejected event at line {number}", file=sys.stderr)
            continue
        r.raise_for_status()
        accepted += 1
    return accepted, skipped


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument(
        "source",
        type=argparse.FileType("r", encoding="utf-8"),
        help="EVE JSON lines file, or - for stdin",
    )
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    with httpx.Client(
        base_url=f"http://127.0.0.1:{args.port}", trust_env=False, timeout=20
    ) as client:
        login = client.post(
            "/api/session",
            json=dict(
                name=args.name,
                password=os.getenv("SENTINEL_SENSOR_PASSWORD") or getpass.getpass(),
            ),
        )
        login.raise_for_status()
        client.headers["Authorization"] = "Bearer " + login.json()["token"]
        print("Accepted, skipped:", forward(args.source, client))
