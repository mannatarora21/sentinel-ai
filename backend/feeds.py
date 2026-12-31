"""Optional read-only monitoring feeds. No external requests on startup."""

import os
from ipaddress import ip_address

import httpx
from fastapi import Depends

from .store import engine, rows


async def fetch(client, url, **kwargs):
    try:
        response = await client.get(url, **kwargs)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        return None


async def sources(client):
    abuse = os.getenv("ABUSEIPDB_API_KEY")
    monitor = os.getenv("SHODAN_API_KEY")
    collected = []
    if abuse:
        result = await fetch(
            client,
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": abuse, "Accept": "application/json"},
            params={"limit": 100},
        )
        for record in (result or {}).get("data", []):
            if record.get("ipAddress"):
                collected.append(
                    (
                        "AbuseIPDB",
                        record["ipAddress"],
                        str(record.get("abuseConfidenceScore", "")),
                    )
                )
    if monitor:
        result = await fetch(
            client, "https://api.shodan.io/shodan/alert", params={"key": monitor}
        )
        if isinstance(result, list):
            for saved in result:
                for address in saved.get("filters", {}).get("ip", []):
                    collected.append(
                        (
                            "Shodan monitor",
                            str(address),
                            str(saved.get("name", "Saved monitor")),
                        )
                    )
    return collected


def install(app, analyst):
    @app.get("/api/feed")
    async def feed(who=Depends(analyst)):
        async with engine.connect() as db:
            local = await rows(
                db,
                "SELECT origin,count(*) AS hits,max(risk) AS risk FROM signals GROUP BY origin",
            )
        hits = {i["origin"]: i["hits"] for i in local}
        data = [("Local", i["origin"], "Peak risk " + str(i["risk"])) for i in local]
        async with httpx.AsyncClient(timeout=7, trust_env=False) as c:
            data.extend(await sources(c))
        return [
            dict(provider=name, indicator=ip, detail=detail, hits=hits.get(ip, 0))
            for name, ip, detail in data
        ]


async def verdict(origin):
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key or not ip_address(origin).is_global:
        return "Disabled or non-public address"
    async with httpx.AsyncClient(timeout=7, trust_env=False) as c:
        result = await fetch(
            c,
            "https://www.virustotal.com/api/v3/ip_addresses/" + str(origin),
            headers={"x-apikey": key},
        )
        return (
            (result or {})
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", "No verdict")
        )
