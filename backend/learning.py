from .feeds import verdict

"""One-step action values for advisory feedback and operator supplied geography."""

import os
from ipaddress import ip_address

import httpx
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

from .store import engine, log, rows, run, schema

schema.extend(
    [
        "CREATE TABLE IF NOT EXISTS sites (origin TEXT PRIMARY KEY,latitude REAL,longitude REAL)",
        "CREATE TABLE IF NOT EXISTS rewards (band INTEGER PRIMARY KEY, value REAL, observations INTEGER)",
    ]
)


async def feedback(db, number, label):
    score = (await run(db, "SELECT risk FROM signals WHERE id=:n", n=number)).scalar()
    await run(
        db,
        "INSERT INTO rewards VALUES(:band,:reward,1) ON CONFLICT(band) DO UPDATE SET value=value+0.2*(:reward-value),observations=observations+1",
        band=min(9, score // 10),
        reward=1 if label else -1,
    )


class Location(BaseModel):
    origin: str
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)


class Training(BaseModel):
    active: bool


def install(app, member, analyst, admin, changed):
    @app.post("/api/learning")
    async def toggle(item: Training, who=Depends(admin)):
        async with engine.begin() as db:
            await run(
                db,
                "INSERT OR REPLACE INTO preferences VALUES('automatic',:v)",
                v=str(int(item.active)),
            )
            await log(
                db,
                who,
                "Automatic refitting " + ("enabled" if item.active else "disabled"),
            )
        return await changed()

    @app.post("/api/site")
    async def site(item: Location, who=Depends(analyst)):
        try:
            item.origin = str(ip_address(item.origin))
        except ValueError:
            raise HTTPException(422, "Invalid origin")
        async with engine.begin() as db:
            await run(
                db,
                "INSERT OR REPLACE INTO sites VALUES(:origin,:latitude,:longitude)",
                **item.model_dump(),
            )
            await log(db, who, "Updated source coordinates for " + item.origin)
        return await changed()

    @app.get("/api/reputation")
    async def reputation(origin: str, who=Depends(analyst)):
        try:
            addr = ip_address(origin)
        except ValueError:
            raise HTTPException(422, "Invalid IP")
        async with engine.connect() as db:
            events = await rows(
                db,
                "SELECT id,title,risk,state,asset FROM signals WHERE origin=:o ORDER BY id DESC",
                o=str(addr),
            )
        info = {
            "address": str(addr),
            "observations": events,
            "external": "Disabled or non-public address",
        }
        key = os.getenv("ABUSEIPDB_API_KEY")
        if key and addr.is_global:
            try:
                async with httpx.AsyncClient(timeout=8) as c:
                    r = await c.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": str(addr)},
                        headers={"Key": key, "Accept": "application/json"},
                    )
                    r.raise_for_status()
                    info["external"] = r.json()["data"]
            except (httpx.HTTPError, KeyError, ValueError):
                info["external"] = "Provider unavailable"
        info["VirusTotal"] = await verdict(addr)
        return info
