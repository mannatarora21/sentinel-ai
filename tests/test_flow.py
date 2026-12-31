import asyncio
import os
import secrets
import tempfile
from pathlib import Path

sandbox = tempfile.TemporaryDirectory()
os.environ["SENTINEL_DB"] = "sqlite+aiosqlite:///" + str(
    Path(sandbox.name) / "test.db"
)
from fastapi.testclient import TestClient

from backend.main import app
from backend.manage import provision

test_password = secrets.token_urlsafe(20)


def login(client, role):
    token = client.post(
        "/api/session", json={"name": role, "password": test_password}
    ).json()["token"]
    return {"Authorization": "Bearer " + token}


def test_workflow():
    for role in ["admin", "analyst", "viewer"]:
        asyncio.run(provision(role, test_password, role))
    with TestClient(app) as c:
        admin, analyst, viewer = [login(c, r) for r in ("admin", "analyst", "viewer")]
        assert c.get("/api/workspace").status_code == 403
        assert c.post("/api/train", headers=analyst).status_code == 403
        event = dict(
            origin="192.0.2.8",
            title="Repeated access",
            asset="test",
            attempts=2,
            priority=2,
            outbound_kb=1,
        )
        assert c.post("/api/signals", json=event, headers=viewer).status_code == 403
        with c.websocket_connect("/updates") as ws:
            ws.send_text(viewer["Authorization"][7:])
            assert c.post(
                "/api/policies", json={"pattern": "access"}, headers=admin
            ).is_success
            assert ws.receive_text() == "refresh"
        result = c.post("/api/signals", json=event, headers=analyst).json()
        assert result["state"] == "Review" and "access" in result["reason"]
        for decision, code in [("Confirm", 200), ("Dismiss", 409), ("Resolve", 200)]:
            assert (
                c.post(
                    "/api/review/1",
                    json={"decision": decision, "note": "checked"},
                    headers=analyst,
                ).status_code
                == code
            )
        assert c.get("/api/evidence/1", headers=viewer).status_code == 403
        assert len(c.get("/api/evidence/1", headers=analyst).json()["decisions"]) == 2
        assert c.post("/api/train", headers=admin).is_success
        assert c.post(
            "/api/findings",
            headers=analyst,
            json=dict(kind="Indicator", reference=event["origin"], asset="test"),
        ).is_success
        assert (
            c.post("/api/signals", headers=analyst, json=event).json()["reason"]
            == "Watchlist"
        )
        assert c.post("/api/findings/1/close", headers=analyst).is_success
        assert c.post("/api/inspect", headers=analyst, content=b"MZdata").json()[
            "windows_executable_header"
        ]
    with TestClient(app) as c:
        assert c.get("/api/workspace", headers=viewer).json()["trained"] == 1


def test_intake_validation_and_access():
    asyncio.run(provision("triage", test_password, "analyst"))
    with TestClient(app) as client:
        headers = login(client, "triage")
        assert (
            client.post(
                "/api/signals", headers=headers, json={"title": "incomplete"}
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/policies", headers=headers, json={"pattern": "test"}
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/inspect", headers=headers, content=b"x" * 5000001
            ).status_code
            == 413
        )
        asyncio.run(provision("triage", secrets.token_hex(20), "viewer"))
        assert client.get("/api/workspace", headers=headers).status_code == 401


def test_controls_and_reports(monkeypatch):
    monkeypatch.delenv("SENTINEL_FIREWALL_SCOPE", raising=False)
    monkeypatch.setenv("SENTINEL_MASTER", test_password)
    asyncio.run(provision("supervisor", test_password, "admin"))
    with TestClient(app) as c:
        h = login(c, "supervisor")

        def post(path, **body):
            result = c.post("/api/" + path, headers=h, json=body)
            assert result.is_success, result.text
            return result.json()

        post(
            "register",
            name="operator",
            email="operator@example.org",
            password=test_password,
        )
        post("accounts", target="operator", action="analyst", master=test_password)
        assert c.post("/api/refresh", headers=h).is_success
        post("policies", pattern="lab-only")
        post("mode", pattern="lab-only", mode="Automatic block")
        x = dict(
            origin="192.0.2.38",
            title="Lab-only event",
            asset="host-a",
            attempts=10,
            priority=5,
            outbound_kb=1000,
        )
        assert "risk" in post("predict", **x)
        item = post("signals", **x)
        row = c.get("/api/operations", headers=h).json()["responses"][0]
        assert row["status"] == "Lab only"
        post("response/" + str(row["id"]), choice="Release", note="checked")
        for ext, first in [("pdf", b"%PDF"), ("pcap", bytes.fromhex("d4c3b2a1"))]:
            assert c.get(
                f"/api/evidence/{item['id']}?format={ext}", headers=h
            ).content.startswith(first)
        post("findings", kind="CVE", reference="CVE-2025-0001", asset="host-a")
        number = c.get("/api/workspace", headers=h).json()["findings"][0]["id"]
        post("patch/" + str(number))
        post("report", name="example", score=4, behaviour="Synthetic example")
        post("accounts", target="operator", action="remove", master=test_password)


def test_learning_review_and_sites():
    asyncio.run(provision("manager", test_password, "admin"))
    with TestClient(app) as c:
        h = login(c, "manager")

        def post(path, **payload):
            resp = c.post("/api/" + path, headers=h, json=payload)
            assert resp.is_success, resp.text
            return resp.json()

        post("learning", active=True)
        post("policies", pattern="location test")
        post("site", origin="192.0.2.123", latitude=15, longitude=25)
        item = post(
            "signals",
            title="Location test",
            asset="lab",
            origin="192.0.2.123",
            priority=3,
            attempts=1,
            outbound_kb=2,
        )
        post(
            "review/" + str(item["id"]), decision="Dismiss", note="synthetic validation"
        )
        current = c.get("/api/workspace", headers=h).json()
        assert current["trained"] >= 1 and current["automatic"] and current["values"]
        assert current["sites"][0]["latitude"] == 15
        assert c.get("/api/reputation?origin=192.0.2.123", headers=h).json()[
            "observations"
        ]
        post("learning", active=False)


def test_one_time_recovery(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from backend import accounts

    monkeypatch.setenv("RESEND_API_KEY", secrets.token_hex(8))
    monkeypatch.setenv("SENTINEL_SENDER", "local@example.org")
    fake = AsyncMock(return_value=MagicMock(is_success=True))
    monkeypatch.setattr(accounts.httpx.AsyncClient, "post", fake)
    with TestClient(app) as c:
        account = {
            "name": "recoverable",
            "password": test_password,
            "email": "recover@example.org",
        }
        assert c.post("/api/register", json=account).is_success
        before = login(c, account["name"])
        assert c.post("/api/forgot", json={"email": account["email"]}).is_success
        code = fake.call_args.kwargs["json"]["text"].split()[-1]
        body = {"password": secrets.token_hex(12), "code": code}
        assert c.post("/api/reset", json=body).is_success
        assert c.post("/api/reset", json=body).status_code == 400
        assert c.get("/api/workspace", headers=before).status_code == 401
        assert c.post(
            "/api/session", json=dict(name=account["name"], password=body["password"])
        ).is_success


def test_firewall_adapter(monkeypatch):
    from unittest.mock import Mock

    import pytest

    from backend import operations

    fake = Mock()
    monkeypatch.setattr(operations.subprocess, "run", fake)
    monkeypatch.setattr(operations.sys, "platform", "win32")
    monkeypatch.setenv("SENTINEL_FIREWALL_SCOPE", "192.0.2.0/24")
    with pytest.raises(ValueError):
        operations.enforce(12, "198.51.100.1")
    assert operations.enforce(12, "192.0.2.4") == "Enforced"
    assert operations.enforce(12, "192.0.2.4", True) == "Removed"
    assert fake.call_count == 3


def test_monitoring_adapters(monkeypatch):
    from unittest.mock import AsyncMock

    from backend import feeds

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test")
    monkeypatch.setenv("SHODAN_API_KEY", "test")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test")
    read = AsyncMock(
        side_effect=[
            {"data": [{"ipAddress": "192.0.2.7", "abuseConfidenceScore": 82}]},
            [{"name": "Lab", "filters": {"ip": ["192.0.2.9"]}}],
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}},
        ]
    )
    monkeypatch.setattr(feeds, "fetch", read)
    assert asyncio.run(feeds.sources(None)) == [
        ("AbuseIPDB", "192.0.2.7", "82"),
        ("Shodan monitor", "192.0.2.9", "Lab"),
    ]
    assert asyncio.run(feeds.verdict("1.1.1.1")) == {"malicious": 1}
