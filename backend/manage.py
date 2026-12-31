"""Local operator provisioning and optional isolated example data."""

import asyncio
import getpass
import random
import sys
import time

import bcrypt

from .store import engine, initialize, log, run


async def provision(name, password, role="admin"):
    if (
        role not in ("admin", "analyst", "viewer")
        or not (12 <= len(password.encode()) <= 72)
        or not name.strip()
    ):
        raise ValueError("Use a name, a valid role and 12 to 72 password bytes")
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    await initialize()
    async with engine.begin() as db:
        await run(
            db,
            "INSERT INTO operators(name,secret,role,version) VALUES (:n,:p,:r,random()) ON CONFLICT(name) DO UPDATE SET secret=:p,role=:r,version=version+1",
            n=name,
            p=hashed,
            r=role,
        )
        await log(db, "local console", f"Provisioned {name} as {role}")


async def examples():
    from .scoring import Baseline

    await initialize()
    model = Baseline([])
    rng = random.Random(7)
    async with engine.begin() as db:
        if (await run(db, "SELECT COUNT(*) FROM signals")).scalar():
            raise ValueError("Examples require an empty signal table")
        for i in range(48):
            k = rng.randrange(6)
            data = dict(
                priority=[5, 3, 1, 4, 2, 3][k],
                attempts=rng.randint(1, 9),
                outbound_kb=rng.randint(50, 3000),
                new_device=rng.randrange(2),
            )
            score, odd = model.score(data)
            await run(
                db,
                "INSERT INTO signals(created,origin,asset,title,priority,attempts,outbound_kb,new_device,risk,unusual,state,reason) VALUES(:t,:o,:a,:s,:priority,:attempts,:outbound_kb,:new_device,:v,:u,:state,'Made-up example')",
                **data,
                t=int(time.time()) - (47 - i) * 1650,
                o=f"192.0.2.{10 + k}",
                a=[
                    "finance-04",
                    "edge-02",
                    "vault-01",
                    "build-07",
                    "mail-03",
                    "ops-12",
                ][k],
                s=[
                    "Unusual data transfer",
                    "New remote session",
                    "Scheduled sync",
                    "Repeated sign-in failures",
                    "Device enrollment",
                    "Unexpected DNS volume",
                ][k],
                v=score,
                u=odd,
                state="Review" if score >= 65 else "Open",
            )
        await log(db, "local console", "Loaded 48 synthetic observations")


if __name__ == "__main__":
    if sys.argv[1:] == ["examples"]:
        asyncio.run(examples())
    elif len(sys.argv) == 3:
        asyncio.run(
            provision(sys.argv[1], getpass.getpass("New password: "), sys.argv[2])
        )
    else:
        sys.exit(
            "Usage: python -m backend.manage NAME admin|analyst|viewer OR python -m backend.manage examples"
        )
