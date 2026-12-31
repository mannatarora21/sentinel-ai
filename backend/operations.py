"""Defensive controls. OS-level enforcement requires explicit scope at startup."""

import asyncio
import io
import ipaddress
import json
import os
import struct
import subprocess
import sys
import time
from typing import Literal

from fastapi import Depends, HTTPException, Response
from pydantic import BaseModel, Field
from reportlab.pdfgen.canvas import Canvas

from .store import engine, log, rows, run, schema

schema.extend(
    [
        "CREATE TABLE IF NOT EXISTS responses (id INTEGER PRIMARY KEY,signal INTEGER,ip TEXT,kind TEXT,status TEXT,detail TEXT,created INTEGER)",
        "CREATE TABLE IF NOT EXISTS automation (pattern TEXT PRIMARY KEY,mode TEXT)",
        "CREATE TABLE IF NOT EXISTS proposals (pattern TEXT PRIMARY KEY, status TEXT)",
        "CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, name TEXT,score REAL,behaviour TEXT)",
        "CREATE TABLE IF NOT EXISTS preferences (name TEXT PRIMARY KEY,value TEXT)",
    ]
)
started = time.monotonic()
lock = asyncio.Lock()


def enforce(number, address, release=False):
    scope = os.getenv("SENTINEL_FIREWALL_SCOPE")
    if not scope or sys.platform != "win32":
        return "Lab only"
    target = ipaddress.ip_address(address)
    if (
        target.is_loopback
        or target.is_multicast
        or target.is_unspecified
        or target not in ipaddress.ip_network(scope)
    ):
        raise ValueError("Outside configured firewall scope")
    name = "Sentinel-incident-" + str(int(number))

    def invoke(*args):
        return subprocess.run(
            ["netsh", "advfirewall", "firewall", *args],
            capture_output=True,
            timeout=12,
            check=True,
        )

    if release:
        invoke("delete", "rule", "name=" + name, "remoteip=" + str(target))
        return "Removed"
    invoke(
        "add",
        "rule",
        "name=" + name,
        "dir=in",
        "action=block",
        "remoteip=" + str(target),
    )
    try:
        invoke(
            "add",
            "rule",
            "name=" + name,
            "dir=out",
            "action=block",
            "remoteip=" + str(target),
        )
    except Exception:
        invoke("delete", "rule", "name=" + name, "remoteip=" + str(target))
        raise
    return "Enforced"


async def decide(number, choice, actor, note):
    async with lock, engine.begin() as db:
        result = await rows(db, "SELECT * FROM responses WHERE id=:i", i=number)
        if not result:
            raise HTTPException(404)
        row = result[0]
        if row["status"] not in (
            ["Enforced", "Lab only"] if choice == "Release" else ["Pending", "Failed"]
        ):
            raise HTTPException(409, "Response already processed")
        status = "Denied"
        if choice != "Deny":
            try:
                status = (
                    await asyncio.to_thread(
                        enforce, number, row["ip"], choice == "Release"
                    )
                    if row["status"] != "Lab only"
                    else "Removed"
                )
                if choice == "Release" and status == "Lab only":
                    raise ValueError("Enforcement unavailable")
            except (ValueError, subprocess.SubprocessError, OSError):
                if choice == "Release":
                    raise HTTPException(
                        409,
                        "Removal failed. Check privileges, scope and firewall state.",
                    )
                status = "Failed"
        await run(
            db,
            "UPDATE responses SET status=:s,detail=:d WHERE id=:i",
            s=status,
            d=note,
            i=number,
        )
        await log(
            db, actor, f"#{row['signal']} {choice} {row['ip']} · {status} · {note}"
        )


async def queue(db, item, number, hit, state):
    if state != "Review":
        return
    mode = (
        await run(db, "SELECT mode FROM automation WHERE pattern=:p", p=hit)
    ).scalar()
    if not hit:
        await run(
            db,
            "INSERT OR IGNORE INTO proposals VALUES(:p,'Pending')",
            p=item.title.strip().casefold(),
        )
    if mode == "Notify":
        await log(db, "policy", f"#{number} notification for {item.asset}")
        return
    result = await run(
        db,
        "INSERT INTO responses(signal,ip,kind,status,detail,created) VALUES(:s,:ip,:kind,'Pending','',:t)",
        s=number,
        ip=item.origin,
        kind=mode or "Review block",
        t=int(time.time()),
    )
    if mode == "Automatic block":
        return result.lastrowid


class Decision(BaseModel):
    choice: Literal["Approve", "Deny", "Release"]
    note: str = Field(min_length=2, max_length=256)


class Mode(BaseModel):
    pattern: str
    mode: Literal[
        "Automatic block",
        "Review block",
        "Review isolation",
        "Review rate limit",
        "Notify",
        "Approve",
        "Reject",
    ]


class Report(BaseModel):
    name: str = Field(max_length=100)
    score: float = Field(ge=0, le=10)
    behaviour: str = Field(max_length=3000)


def install(app, member, analyst, admin, changed):
    @app.get("/api/operations")
    async def overview(user=Depends(member)):
        async with engine.connect() as db:
            outcomes = await rows(
                db,
                "SELECT title, COUNT(label) AS reviewed, SUM(label) AS confirmed FROM signals WHERE label IS NOT NULL GROUP BY title",
            )
            return dict(
                responses=await rows(
                    db, "SELECT * FROM responses ORDER BY id DESC LIMIT 1000"
                ),
                suggestions=await rows(
                    db, "SELECT * FROM proposals WHERE status='Pending'"
                ),
                modes=await rows(db, "SELECT * FROM automation"),
                reports=await rows(
                    db, "SELECT * FROM reports ORDER BY id DESC LIMIT 100"
                ),
                outcomes=outcomes,
                uptime=int(time.monotonic() - started),
                live_firewall=bool(
                    os.getenv("SENTINEL_FIREWALL_SCOPE") and sys.platform == "win32"
                ),
            )

    @app.post("/api/response/{number}")
    async def change(number: int, d: Decision, who=Depends(analyst)):
        await decide(number, d.choice, who, d.note)
        return await changed()

    @app.post("/api/mode")
    async def mode(item: Mode, who=Depends(admin)):
        async with engine.begin() as db:
            if item.mode in ["Approve", "Reject"]:
                found = await run(
                    db,
                    "UPDATE proposals SET status=:s WHERE pattern=:p AND status='Pending'",
                    s=item.mode,
                    p=item.pattern,
                )
                if not found.rowcount:
                    raise HTTPException(409)
                if item.mode == "Approve":
                    await run(
                        db,
                        "INSERT OR REPLACE INTO policies VALUES(:p,1)",
                        p=item.pattern,
                    )
            else:
                if not (
                    await run(
                        db, "SELECT 1 FROM policies WHERE pattern=:p", p=item.pattern
                    )
                ).first():
                    raise HTTPException(404)
                await run(
                    db,
                    "INSERT OR REPLACE INTO automation VALUES(:p,:m)",
                    p=item.pattern,
                    m=item.mode,
                )
            await log(db, who, f"{item.mode} · {item.pattern}")
        return await changed()

    @app.post("/api/report")
    async def report(item: Report, who=Depends(analyst)):
        async with engine.begin() as db:
            await run(
                db,
                "INSERT INTO reports(name,score,behaviour) VALUES(:name,:score,:behaviour)",
                **item.model_dump(),
            )
            await log(db, who, "Imported sandbox summary " + item.name)
        return await changed()

    @app.post("/api/patch/{number}")
    async def patch(number: int, who=Depends(admin)):
        async with engine.begin() as db:
            result = await run(
                db,
                "UPDATE findings SET state='Patch requested' WHERE id=:n AND kind='CVE' AND state='Active'",
                n=number,
            )
            if not result.rowcount:
                raise HTTPException(409)
            await log(db, who, f"Patch requested for finding {number}")
        return await changed()


def render(record, kind):
    file = io.BytesIO()
    if kind == "pdf":
        pdf = Canvas(file, pagesize=(595, 842))
        pdf.setTitle("Sentinel AI incident evidence")
        pdf.setAuthor("Mannat Arora")
        y = 795
        for line in [
            "Sentinel AI  /  Asset history and decision log",
            *json.dumps(record, indent=2).splitlines(),
        ]:
            for i in range(0, max(len(line), 1), 90):
                pdf.setFont("Courier", 9)
                pdf.drawString(42, y, line[i : i + 90])
                y -= 13
                if y < 50:
                    pdf.showPage()
                    y = 795
        pdf.save()
        return Response(file.getvalue(), media_type="application/pdf")
    # PCAP USER0 carries event JSON and does not claim to be captured network traffic.
    file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
    for event in record["asset_history"]:
        raw = json.dumps({"synthetic_event_record": event}).encode()
        file.write(struct.pack("<IIII", event["created"], 0, len(raw), len(raw)) + raw)
    return Response(file.getvalue(), media_type="application/vnd.tcpdump.pcap")
