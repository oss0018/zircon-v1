import asyncio
import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.auth import get_current_user
from app.database import get_db
from app.main import app
from app.models import (
    CompanyCase, CompanyCaseLeadReview, CompanyCaseSnapshot, EvidenceArchive, InfraFinding,
    InfraInvestigation, User,
)

BASE = "/api/v1/company-cases"
PAIR = [{"name": "A", "investigation_ids": [1]}, {"name": "B", "investigation_ids": [2]}]


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "cases.db"))
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async def setup():
        async with engine.begin() as conn:
            for table in (User.__table__, InfraInvestigation.__table__, InfraFinding.__table__,
                          EvidenceArchive.__table__, CompanyCase.__table__, CompanyCaseSnapshot.__table__,
                          CompanyCaseLeadReview.__table__):
                await conn.run_sync(table.create)
        async with sessions() as db:
            db.add_all([
                User(id=1, username="analyst", password_hash="x", role="user"),
                User(id=2, username="other", password_hash="x", role="user"),
                User(id=3, username="admin", password_hash="x", role="admin"),
                InfraInvestigation(id=1, target="a.example", target_type="domain", status="completed"),
                InfraInvestigation(id=2, target="b.example", target_type="domain", status="completed"),
                InfraInvestigation(id=3, target="c.example", target_type="domain", status="running"),
                InfraFinding(id=1, investigation_id=1, module="dns", finding_type="historical_dns",
                             entity="192.0.2.1", source="source-a"),
                InfraFinding(id=2, investigation_id=2, module="dns", finding_type="historical_dns",
                             entity="192.0.2.1", source="source-b"),
            ])
            await db.commit()

    async def override_db():
        async with sessions() as db:
            yield db

    async def no_external_requests(*args, **kwargs):
        raise AssertionError("Cases must not request external services")

    asyncio.run(setup())
    actor = {"id": 1, "username": "analyst", "role": "user"}
    app.dependency_overrides[get_current_user] = lambda: User(**actor)
    app.dependency_overrides[get_db] = override_db
    monkeypatch.setattr(httpx.AsyncClient, "send", no_external_requests)
    try:
        yield TestClient(app), actor, sessions
    finally:
        app.dependency_overrides.clear()
        asyncio.run(engine.dispose())


def _create(client, companies=PAIR, title="Case"):
    return client.post(BASE, json={"title": title, "companies": companies})


def test_cases_are_owner_scoped_and_validated(env):
    client, actor, _ = env
    created = _create(client, title="  Alpha  ")
    assert created.status_code == 201
    assert created.headers["cache-control"] == "no-store"
    case = created.json()
    assert case["title"] == "Alpha" and case["snapshots"] == [] and case["reviews"] == []
    assert [c["name"] for c in case["companies"]] == ["A", "B"]

    assert client.post(BASE, json={"title": "  ", "companies": PAIR}).status_code == 422
    assert client.post(BASE, json={"title": "x", "companies": PAIR[:1]}).status_code == 422
    assert client.post(BASE, json={"title": "x", "companies": [PAIR[0], {**PAIR[1], "name": "a"}]}).status_code == 422

    updated = client.put(f"{BASE}/{case['id']}", json={
        "title": "Renamed", "description": "notes", "companies": PAIR + [{"name": "C", "investigation_ids": [3]}],
    })
    assert updated.status_code == 200 and len(updated.json()["companies"]) == 3
    assert client.get(BASE).json()[0] | {"updated_at": None} == {
        "id": case["id"], "title": "Renamed", "company_count": 3, "snapshot_count": 0, "updated_at": None,
    }

    actor.update(id=2, username="other")
    assert client.get(BASE).json() == []
    for response in (
        client.get(f"{BASE}/{case['id']}"),
        client.put(f"{BASE}/{case['id']}", json={"title": "x", "companies": PAIR}),
        client.delete(f"{BASE}/{case['id']}"),
        client.post(f"{BASE}/{case['id']}/snapshots"),
    ):
        assert response.status_code == 404

    actor.update(id=1, username="analyst")
    assert client.delete(f"{BASE}/{case['id']}").status_code == 204
    assert client.get(f"{BASE}/{case['id']}").status_code == 404


def test_endpoints_require_authentication():
    client = TestClient(app)
    assert client.get(BASE).status_code == 401
    assert client.post(BASE, json={"title": "x", "companies": PAIR}).status_code == 401


def test_snapshots_are_persistent_hashed_and_report_changes(env):
    client, _, sessions = env
    case_id = _create(client).json()["id"]
    first = client.post(f"{BASE}/{case_id}/snapshots")
    assert first.status_code == 201
    first = first.json()
    assert first["changes_since_previous"] is None
    assert [(i["type"], i["value"]) for i in first["result"]["shared_indicators"]] == [("ip", "192.0.2.1")]
    assert first["shared_indicator_count"] == 1
    assert first["result"]["generated_at"]

    async def delete_findings():
        async with sessions() as db:
            for finding_id in (1, 2):
                await db.delete(await db.get(InfraFinding, finding_id))
            await db.commit()
    asyncio.run(delete_findings())

    stored = client.get(f"{BASE}/{case_id}/snapshots/{first['id']}").json()
    assert stored["integrity_verified"] is True
    assert stored["result"]["shared_indicators"][0]["value"] == "192.0.2.1"
    assert stored["sha256"] == first["sha256"]

    second = client.post(f"{BASE}/{case_id}/snapshots").json()
    assert second["shared_indicator_count"] == 0
    assert second["changes_since_previous"]["new_indicators"] == []
    assert second["changes_since_previous"]["not_observed_again"] == [{"type": "ip", "value": "192.0.2.1"}]
    assert "not disproven" in second["changes_since_previous"]["notice"]
    detail = client.get(f"{BASE}/{case_id}").json()
    assert [s["id"] for s in detail["snapshots"]] == [second["id"], first["id"]]

    async def tamper():
        async with sessions() as db:
            snapshot = await db.get(CompanyCaseSnapshot, first["id"])
            snapshot.result_json = snapshot.result_json.replace("192.0.2.1", "192.0.2.9")
            await db.commit()
    asyncio.run(tamper())
    assert client.get(f"{BASE}/{case_id}/snapshots/{first['id']}").status_code == 409
    assert client.get(f"{BASE}/{case_id}/snapshots/999").status_code == 404


def test_snapshot_requires_completed_investigations_and_saves_nothing_on_failure(env):
    client, _, _ = env
    case_id = _create(client, [PAIR[0], {"name": "C", "investigation_ids": [3]}]).json()["id"]
    assert client.post(f"{BASE}/{case_id}/snapshots").status_code == 409
    missing = _create(client, [PAIR[0], {"name": "D", "investigation_ids": [99]}]).json()["id"]
    assert client.post(f"{BASE}/{missing}/snapshots").status_code == 404
    assert client.get(f"{BASE}/{case_id}").json()["snapshots"] == []


def test_lead_reviews_are_attributed_validated_and_persist_across_snapshots(env):
    client, actor, _ = env
    case_id = _create(client).json()["id"]
    snapshot_id = client.post(f"{BASE}/{case_id}/snapshots").json()["id"]
    review = {"snapshot_id": snapshot_id, "indicator_type": "ip", "indicator_value": "192.0.2.1"}

    assert client.put(f"{BASE}/{case_id}/reviews", json={**review, "status": "dismissed"}).status_code == 422
    assert client.put(f"{BASE}/{case_id}/reviews", json={**review, "status": "corroborated", "note": "  "}).status_code == 422
    assert client.put(f"{BASE}/{case_id}/reviews", json={**review, "indicator_value": "192.0.2.77",
                                                          "status": "follow_up"}).status_code == 404
    assert client.put(f"{BASE}/{case_id}/reviews", json={**review, "snapshot_id": 999,
                                                          "status": "follow_up"}).status_code == 404

    saved = client.put(f"{BASE}/{case_id}/reviews", json={**review, "status": "follow_up"})
    assert saved.status_code == 200 and saved.json()["reviewer"] == "analyst"
    saved = client.put(f"{BASE}/{case_id}/reviews", json={
        **review, "status": "dismissed", "note": " Shared CDN address "}).json()
    assert saved["status"] == "dismissed" and saved["note"] == "Shared CDN address"

    later = client.post(f"{BASE}/{case_id}/snapshots").json()
    assert later["result"]["shared_indicators"][0]["review"]["status"] == "dismissed"
    detail = client.get(f"{BASE}/{case_id}").json()
    assert [(r["indicator_value"], r["status"]) for r in detail["reviews"]] == [("192.0.2.1", "dismissed")]

    actor.update(id=2, username="other")
    assert client.put(f"{BASE}/{case_id}/reviews", json={**review, "status": "follow_up"}).status_code == 404
    actor.update(id=1, username="analyst")
    cleared = client.put(f"{BASE}/{case_id}/reviews", json={**review, "status": "unreviewed"}).json()
    assert cleared["status"] == "unreviewed"
    assert client.get(f"{BASE}/{case_id}").json()["reviews"] == []
    shown = client.get(f"{BASE}/{case_id}/snapshots/{snapshot_id}").json()
    assert shown["result"]["shared_indicators"][0]["review"] is None


def test_accounts_owning_cases_cannot_be_deleted(env):
    client, actor, _ = env
    _create(client)
    actor.update(id=3, username="admin", role="admin")
    assert client.delete("/api/v1/auth/users/1").status_code == 409
    assert client.delete("/api/v1/auth/users/2").status_code == 200


def test_snapshot_digest_is_over_stored_canonical_json(env):
    client, _, sessions = env
    case_id = _create(client).json()["id"]
    snapshot = client.post(f"{BASE}/{case_id}/snapshots").json()

    async def stored():
        async with sessions() as db:
            return await db.get(CompanyCaseSnapshot, snapshot["id"])
    row = asyncio.run(stored())
    assert hashlib.sha256(row.result_json.encode("utf-8")).hexdigest() == snapshot["sha256"]
    assert json.loads(row.result_json)["generated_at"] == snapshot["result"]["generated_at"]
