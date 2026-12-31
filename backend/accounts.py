import asyncio
import hashlib
import os
import secrets
import time
from typing import Literal

import bcrypt
import httpx
from fastapi import Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.exc import IntegrityError

from .store import engine, log, rows, run, schema

schema.extend(
    [
        "CREATE TABLE IF NOT EXISTS addresses (name TEXT PRIMARY KEY,email TEXT UNIQUE)",
        "CREATE TABLE IF NOT EXISTS recovery (digest TEXT PRIMARY KEY,name TEXT,expiry INTEGER,version INTEGER)",
    ]
)


class Signup(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9._-]{2,48}$")
    email: EmailStr
    password: str = Field(min_length=12, max_length=72)


class Recovery(BaseModel):
    email: EmailStr


class Reset(BaseModel):
    code: str
    password: str = Field(min_length=12, max_length=72)


class Manage(BaseModel):
    target: str
    master: str
    action: Literal["admin", "analyst", "viewer", "remove", "verify", "rotate"]
    replacement: str = ""


async def encode(value):
    if not 12 <= len(value.encode()) <= 72:
        raise HTTPException(422, "Use 12 to 72 password bytes")
    return (
        await asyncio.to_thread(bcrypt.hashpw, value.encode(), bcrypt.gensalt())
    ).decode()


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def install(app, admin, member, changed, key):
    import jwt

    @app.post("/api/refresh")
    async def refresh(user=Depends(member)):
        async with engine.connect() as db:
            v = (
                await run(
                    db, "SELECT version FROM operators WHERE name=:n", n=user["name"]
                )
            ).scalar()
        return dict(
            token=jwt.encode(
                dict(sub=user["name"], v=v, exp=int(time.time()) + 14400),
                key,
                algorithm="HS256",
            )
        )

    @app.post("/api/register")
    async def register(body: Signup):
        hashed = await encode(body.password)
        try:
            async with engine.begin() as db:
                await run(
                    db,
                    "INSERT INTO operators(name,secret,role,version) VALUES(:n,:s,'viewer',random())",
                    n=body.name,
                    s=hashed,
                )
                await run(
                    db,
                    "INSERT INTO addresses VALUES(:n,:e)",
                    n=body.name,
                    e=body.email.lower(),
                )
                await log(db, body.name, "Registered viewer")
        except IntegrityError:
            raise HTTPException(409, "Name or email unavailable")
        return await changed()

    @app.post("/api/forgot")
    async def forgot(body: Recovery):
        token = os.getenv("RESEND_API_KEY")
        sender = os.getenv("SENTINEL_SENDER")
        if not token or not sender:
            raise HTTPException(503, "Email unavailable. Use local console recovery.")
        async with engine.begin() as db:
            users = await rows(
                db,
                "SELECT name,version FROM addresses JOIN operators USING(name) WHERE email=:e",
                e=body.email.lower(),
            )
            if users:
                code = secrets.token_urlsafe(32)
                await run(
                    db,
                    "INSERT INTO recovery VALUES(:d,:n,:e,:v)",
                    d=digest(code),
                    n=users[0]["name"],
                    e=int(time.time()) + 1800,
                    v=users[0]["version"],
                )
        if users:
            async with httpx.AsyncClient(timeout=10) as client:
                res = await client.post(
                    "https://api.resend.com/emails",
                    headers={"Authorization": "Bearer " + token},
                    json={
                        "from": sender,
                        "to": [str(body.email)],
                        "subject": "Sentinel AI recovery",
                        "text": "Enter this one-time code in Reset password within 30 minutes. "
                        + code,
                    },
                )
                if not res.is_success:
                    raise HTTPException(503, "Email delivery failed")
        return {"message": "If registered, check your email for the code."}

    @app.post("/api/reset")
    async def reset(body: Reset):
        hashed = await encode(body.password)
        async with engine.begin() as db:
            result = await run(
                db,
                "UPDATE operators SET secret=:s,version=version+1 WHERE (name,version) IN (SELECT name,version FROM recovery WHERE digest=:d AND expiry>:t)",
                s=hashed,
                d=digest(body.code),
                t=int(time.time()),
            )
            if not result.rowcount:
                raise HTTPException(400, "Invalid or expired code")
            await run(db, "DELETE FROM recovery WHERE digest=:d", d=digest(body.code))
        return {"message": "Password updated. Sign in again."}

    @app.post("/api/accounts")
    async def manage(body: Manage, who=Depends(admin)):
        async with engine.begin() as db:
            stored = (
                await run(db, "SELECT value FROM preferences WHERE name='master'")
            ).scalar()
            if stored:
                ok = len(body.master.encode()) <= 72 and await asyncio.to_thread(
                    bcrypt.checkpw, body.master.encode(), stored.encode()
                )
            else:
                ok = bool(os.getenv("SENTINEL_MASTER")) and secrets.compare_digest(
                    body.master.encode(), os.environ["SENTINEL_MASTER"].encode()
                )
            if not ok:
                raise HTTPException(403, "Set or verify the server master password")
            if body.action == "verify":
                return {"verified": True}
            if body.action == "rotate":
                await run(
                    db,
                    "INSERT OR REPLACE INTO preferences VALUES('master',:s)",
                    s=await encode(body.replacement),
                )
            else:
                if body.target == who:
                    raise HTTPException(
                        409, "Use another administrator for self changes"
                    )
                if body.action == "remove":
                    for table in ["recovery", "addresses", "operators"]:
                        result = await run(
                            db, f"DELETE FROM {table} WHERE name=:n", n=body.target
                        )
                else:
                    result = await run(
                        db,
                        "UPDATE operators SET role=:r,version=version+1 WHERE name=:n",
                        r=body.action,
                        n=body.target,
                    )
                if not result.rowcount:
                    raise HTTPException(404)
            await log(db, who, "Access " + body.action + " " + body.target)
        return await changed()
