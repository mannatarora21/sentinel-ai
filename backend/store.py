import os
import time

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

engine = create_async_engine(
    os.getenv("SENTINEL_DB", "sqlite+aiosqlite:///sentinel.sqlite")
)
schema = [
    "CREATE TABLE IF NOT EXISTS operators (name TEXT PRIMARY KEY,secret TEXT,role TEXT,version INTEGER DEFAULT 1)",
    "CREATE TABLE IF NOT EXISTS signals (id INTEGER PRIMARY KEY,created INTEGER,origin TEXT,asset TEXT,title TEXT,priority INTEGER,attempts INTEGER,outbound_kb INTEGER,new_device INTEGER,risk INTEGER,unusual INTEGER,state TEXT,label INTEGER,reason TEXT)",
    "CREATE TABLE IF NOT EXISTS policies (pattern TEXT PRIMARY KEY,enabled INTEGER)",
    "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY,created INTEGER,actor TEXT,action TEXT)",
    "CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY,kind TEXT,reference TEXT,asset TEXT,state TEXT)",
    "CREATE TABLE IF NOT EXISTS training (id INTEGER PRIMARY KEY, snapshot TEXT)",
    "CREATE INDEX IF NOT EXISTS by_asset ON signals(asset,created)",
]


async def run(db, sql, **args):
    return await db.execute(text(sql), args)


async def rows(db, sql, **args):
    return [dict(item) for item in (await run(db, sql, **args)).mappings()]


async def initialize():
    async with engine.begin() as db:
        for statement in schema:
            await run(db, statement)


async def log(db, actor, action):
    await run(
        db,
        "INSERT INTO notes(created,actor,action) VALUES (:t,:a,:m)",
        t=int(time.time()),
        a=actor,
        m=action,
    )
