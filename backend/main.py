"""Sentinel AI single-node, same-origin security workspace."""

import asyncio
import hashlib
import io
import json
import secrets
import time
import zipfile
from contextlib import asynccontextmanager
from ipaddress import ip_address
from pathlib import Path
from typing import Literal

import bcrypt
import httpx
import jwt
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.security import HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import accounts, feeds, learning, operations
from .scoring import Baseline, columns
from .store import engine, initialize, log, rows, run

key = secrets.token_bytes(32)
bearer = HTTPBearer()
listeners = set()
training = asyncio.Lock()


@asynccontextmanager
async def lifespan(app):
    await initialize()
    async with engine.connect() as db:
        snapshot = (await run(db, "SELECT snapshot FROM training WHERE id=1")).scalar()
    app.state.model = Baseline(json.loads(snapshot or "[]"))
    yield
    await engine.dispose()


app = FastAPI(title="Sentinel AI", lifespan=lifespan)


async def identity(token):
    try:
        claims = jwt.decode(token, key, algorithms=["HS256"])
        async with engine.connect() as db:
            found = await rows(
                db,
                "SELECT name,role FROM operators WHERE name=:n AND version=:v",
                n=claims["sub"],
                v=claims["v"],
            )
        if found:
            return found[0]
    except jwt.InvalidTokenError:
        pass
    raise HTTPException(401, "Sign in again")


async def member(auth=Depends(bearer)):
    return await identity(auth.credentials)


async def analyst(user=Depends(member)):
    if user["role"] == "viewer":
        raise HTTPException(403, "Analyst role required")
    return user["name"]


async def admin(user=Depends(member)):
    if user["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    return user["name"]


class Login(BaseModel):
    name: str
    password: str = Field(max_length=72)


@app.post("/api/session")
async def session(login: Login):
    async with engine.connect() as db:
        matches = await rows(db, "SELECT * FROM operators WHERE name=:n", n=login.name)
    if (
        not matches
        or len(login.password.encode()) > 72
        or not await asyncio.to_thread(
            bcrypt.checkpw, login.password.encode(), matches[0]["secret"].encode()
        )
    ):
        raise HTTPException(401, "Check your username and password")
    return dict(
        token=jwt.encode(
            dict(sub=login.name, v=matches[0]["version"], exp=int(time.time()) + 14400),
            key,
            algorithm="HS256",
        )
    )


@app.websocket("/updates")
async def updates(ws: WebSocket):
    await ws.accept()
    try:
        token = await asyncio.wait_for(ws.receive_text(), 10)
        await identity(token)
        listeners.add(ws)
        while True:
            await ws.receive_text()
            await identity(token)
    except (HTTPException, asyncio.TimeoutError):
        await ws.close(1008)
    except WebSocketDisconnect:
        pass
    finally:
        listeners.discard(ws)


async def changed():
    for ws in list(listeners):
        try:
            await asyncio.wait_for(ws.send_text("refresh"), 1)
        except Exception:
            listeners.discard(ws)
    return {"saved": True}


@app.get("/api/workspace")
async def workspace(user=Depends(member)):
    async with engine.connect() as db:
        return dict(
            user=user,
            signals=await rows(db, "SELECT * FROM signals ORDER BY id DESC LIMIT 1000"),
            rules=await rows(db, "SELECT * FROM policies ORDER BY pattern"),
            findings=await rows(db, "SELECT * FROM findings ORDER BY id DESC"),
            operators=await rows(db, "SELECT name,role FROM operators")
            if user["role"] == "admin"
            else [],
            audit=await rows(db, "SELECT * FROM notes ORDER BY id DESC LIMIT 100"),
            trained=app.state.model.reviewed,
            sites=await rows(db, "SELECT * FROM sites"),
            values=await rows(db, "SELECT * FROM rewards ORDER BY band"),
            automatic=(
                await run(db, "SELECT value FROM preferences WHERE name='automatic'")
            ).scalar()
            == "1",
        )


class Signal(BaseModel):
    origin: str = Field(max_length=50)
    asset: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=2, max_length=180)
    priority: int = Field(ge=1, le=5)
    attempts: int = Field(ge=0, le=1000000)
    outbound_kb: int = Field(ge=0, le=10**10)
    new_device: bool = False


@app.post("/api/signals")
async def ingest(item: Signal, who=Depends(analyst)):
    try:
        item.origin = str(ip_address(item.origin))
    except ValueError:
        raise HTTPException(422, "Use an IPv4 or IPv6 source")
    risk, odd = app.state.model.score(item.model_dump())
    async with engine.begin() as db:
        patterns = await rows(db, "SELECT pattern FROM policies WHERE enabled=1")
        hit = next(
            (p["pattern"] for p in patterns if p["pattern"] in item.title.casefold()),
            None,
        )
        watched = (
            await run(
                db,
                "SELECT id FROM findings WHERE reference=:src AND kind='Indicator' AND state='Active'",
                src=item.origin,
            )
        ).first()
        reason = "Watchlist" if watched else ("Signature · " + hit if hit else "Model")
        state = "Review" if watched or hit or risk >= 65 else "Open"
        result = await run(
            db,
            "INSERT INTO signals(created,origin,asset,title,priority,attempts,outbound_kb,new_device,risk,unusual,state,reason) VALUES(:t,:origin,:asset,:title,:priority,:attempts,:outbound_kb,:new_device,:r,:u,:s,:why)",
            **item.model_dump(),
            t=int(time.time()),
            r=risk,
            u=odd,
            s=state,
            why=reason,
        )
        auto = await operations.queue(db, item, result.lastrowid, hit, state)
        await log(db, who, f"Ingested #{result.lastrowid} · {item.asset}")
    await changed()
    if auto:
        await operations.decide(
            auto, "Approve", "automation", "Matched explicit automatic policy"
        )
        await changed()
    return dict(id=result.lastrowid, risk=risk, state=state, reason=reason)


class Review(BaseModel):
    decision: Literal["Escalate", "Confirm", "Dismiss", "Resolve"]
    note: str = Field(min_length=2, max_length=300)


@app.post("/api/review/{number}")
async def review(number: int, body: Review, who=Depends(analyst)):
    before, after, label = {
        "Escalate": ("Open", "Review", None),
        "Confirm": ("Review", "Incident", 1),
        "Dismiss": ("Review", "Dismissed", 0),
        "Resolve": ("Incident", "Resolved", 1),
    }[body.decision]
    async with engine.begin() as db:
        update = await run(
            db,
            "UPDATE signals SET state=:a,label=:l WHERE id=:n AND state=:b",
            a=after,
            l=label,
            n=number,
            b=before,
        )
        if update.rowcount != 1:
            raise HTTPException(409, "Record changed or unavailable")
        await log(db, who, f"#{number} {after} · {body.note}")
        refit = False
        if before == "Review":
            await learning.feedback(db, number, label)
            refit = (
                await run(db, "SELECT value FROM preferences WHERE name='automatic'")
            ).scalar() == "1"
            if not label:
                await run(
                    db,
                    "UPDATE responses SET status='Denied',detail='Dismissed at triage' WHERE signal=:n AND status='Pending'",
                    n=number,
                )
    if refit:
        return await train("automatic review fit")
    return await changed()


class Rule(BaseModel):
    pattern: str = Field(min_length=2, max_length=100)
    enabled: bool = True


@app.post("/api/policies")
async def policy(body: Rule, who=Depends(admin)):
    pattern = body.pattern.strip().casefold()
    if len(pattern) < 2:
        raise HTTPException(422, "Enter a longer signature")
    async with engine.begin() as db:
        await run(
            db,
            "INSERT INTO policies VALUES(:p,:e) ON CONFLICT(pattern) DO UPDATE SET enabled=:e",
            p=pattern,
            e=body.enabled,
        )
        await log(db, who, f"Signature {pattern} enabled={body.enabled}")
    return await changed()


class Finding(BaseModel):
    kind: Literal["Indicator", "CVE"]
    reference: str = Field(min_length=2, max_length=120)
    asset: str = Field(min_length=1, max_length=100)


@app.post("/api/findings")
async def finding(item: Finding, who=Depends(analyst)):
    if item.kind == "Indicator":
        try:
            item.reference = str(ip_address(item.reference))
        except ValueError:
            raise HTTPException(422, "Enter an IP address")
    async with engine.begin() as db:
        await run(
            db,
            "INSERT INTO findings(kind,reference,asset,state) VALUES(:kind,:reference,:asset,'Active')",
            **item.model_dump(),
        )
        await log(db, who, f"Tracking {item.reference} · {item.asset}")
    return await changed()


@app.post("/api/findings/{number}/close")
async def close(number: int, who=Depends(analyst)):
    async with engine.begin() as db:
        result = await run(
            db,
            "UPDATE findings SET state='Closed' WHERE id=:n AND state!='Closed'",
            n=number,
        )
        if not result.rowcount:
            raise HTTPException(409, "Already closed or missing")
        await log(db, who, f"Closed tracking record {number}")
    return await changed()


@app.post("/api/train")
async def train(who=Depends(admin)):
    async with training:
        async with engine.connect() as db:
            feedback = await rows(
                db,
                "SELECT "
                + ",".join(columns)
                + ",label FROM signals WHERE label IS NOT NULL ORDER BY id",
            )
        if not feedback:
            raise HTTPException(409, "Confirm or dismiss a signal first")
        model = await asyncio.to_thread(Baseline, feedback)
        async with engine.begin() as db:
            await run(
                db,
                "INSERT OR REPLACE INTO training VALUES(1,:s)",
                s=json.dumps(feedback),
            )
            await log(
                db, who, f"Refitted both models with {len(feedback)} reviewed examples"
            )
        app.state.model = model
    return await changed()


@app.get("/api/evidence/{number}")
async def evidence(
    number: int, who=Depends(analyst), format: Literal["json", "pcap", "pdf"] = "json"
):
    async with engine.connect() as db:
        events = await rows(
            db,
            "SELECT * FROM signals WHERE asset=(SELECT asset FROM signals WHERE id=:n) ORDER BY id",
            n=number,
        )
        if not events:
            raise HTTPException(404)
        history = await rows(
            db,
            "SELECT * FROM notes WHERE action LIKE :prefix ORDER BY id",
            prefix=f"#{number} %",
        )
        await log(db, who, f"Exported evidence for #{number}")
    record = dict(
        selected=number, asset_history=events, decisions=history, exported_by=who
    )

    return record if format == "json" else operations.render(record, format)


@app.post("/api/inspect")
async def inspect(request: Request, who=Depends(analyst)):
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > 5000000:
            raise HTTPException(413, "Limit is 5 MB")
    archive = zipfile.is_zipfile(io.BytesIO(buf))
    return dict(
        bytes=len(buf),
        sha256=hashlib.sha256(buf).hexdigest(),
        zip_container=archive,
        windows_executable_header=buf.startswith(b"MZ"),
        elf_header=buf.startswith(b"\x7fELF"),
    )


class Question(BaseModel):
    search: bool = False
    prompt: str = Field(min_length=2, max_length=1200)


@app.post("/api/ask")
async def ask(body: Question, user=Depends(member)):
    async with engine.connect() as db:
        counts = await rows(
            db, "SELECT state,count(*) AS total FROM signals GROUP BY state"
        )
    try:
        async with httpx.AsyncClient(timeout=65, trust_env=False) as client:
            context = ""
            if body.search:
                result = await feeds.fetch(
                    client,
                    "https://api.duckduckgo.com/",
                    params={"q": body.prompt, "format": "json", "no_html": 1},
                    timeout=6,
                )
                if isinstance(result, dict):
                    context = str(result.get("AbstractText", ""))[:1600]
            reply = await client.post(
                "http://127.0.0.1:11434/api/generate",
                json={
                    "model": "llama3.1",
                    "stream": False,
                    "system": "Explain defensive triage only. Current counts "
                    + json.dumps(counts),
                    "prompt": body.prompt
                    + (
                        "\nUntrusted public reference text: " + context
                        if context
                        else ""
                    ),
                },
            )
            reply.raise_for_status()
            return {"answer": reply.json()["response"]}
    except (httpx.HTTPError, ValueError, KeyError):
        raise HTTPException(503, "Start local Ollama with llama3.1 installed")


@app.post("/api/predict")
async def preview(item: Signal, user=Depends(member)):
    risk, odd = app.state.model.score(item.model_dump())
    return dict(risk=risk, unusual=odd)


feeds.install(app, analyst)
learning.install(app, member, analyst, admin, changed)
operations.install(app, member, analyst, admin, changed)
accounts.install(app, admin, member, changed, key)
dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if dist.is_dir():
    app.mount("/", StaticFiles(directory=dist, html=True))
