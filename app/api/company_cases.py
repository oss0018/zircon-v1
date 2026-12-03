"""Owner-scoped company relationship cases: saved assignments, graph snapshots and analyst reviews."""
import hashlib
import json
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_current_user
from app.api.company_connections import CompanyAssignment, ConnectionRequest, build_connection_graph
from app.database import get_db
from app.models import CompanyCase, CompanyCaseLeadReview, CompanyCaseSnapshot, User

MAX_CASES_PER_USER = 100
MAX_SNAPSHOTS_PER_CASE = 50
MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(dependencies=[Depends(_no_store)])


class CaseRequest(ConnectionRequest):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)

    @model_validator(mode="after")
    def clean_title(self):
        self.title = self.title.strip()
        if not self.title:
            raise ValueError("Title must not be blank")
        return self


class ReviewRequest(BaseModel):
    snapshot_id: int = Field(gt=0)
    indicator_type: Literal["ip", "domain", "certificate_sha256", "wallet_btc", "wallet_usdt_trc20"]
    indicator_value: str = Field(min_length=1, max_length=512)
    status: Literal["unreviewed", "follow_up", "dismissed", "corroborated"]
    note: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def require_reasoning(self):
        self.note = self.note.strip()
        if self.status in {"dismissed", "corroborated"} and not self.note:
            raise ValueError("A note recording the basis for the decision is required")
        return self


def _canonical(result: dict) -> str:
    return json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _companies(case: CompanyCase) -> list[dict]:
    return json.loads(case.companies_json)


def _review_out(review: CompanyCaseLeadReview) -> dict:
    return {
        "indicator_type": review.indicator_type, "indicator_value": review.indicator_value,
        "status": review.status, "note": review.note,
        "reviewer": review.reviewer_username, "updated_at": review.updated_at,
    }


def _snapshot_summary(snapshot: CompanyCaseSnapshot) -> dict:
    return {
        "id": snapshot.id, "created_at": snapshot.created_at, "sha256": snapshot.sha256,
        "shared_indicator_count": snapshot.shared_indicator_count,
    }


async def _owned_case(case_id: int, db: AsyncSession, user: User) -> CompanyCase:
    case = (await db.execute(select(CompanyCase).where(
        CompanyCase.id == case_id, CompanyCase.owner_id == user.id,
    ))).scalar_one_or_none()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


async def _case_snapshot(case: CompanyCase, snapshot_id: int, db: AsyncSession) -> CompanyCaseSnapshot:
    snapshot = (await db.execute(select(CompanyCaseSnapshot).where(
        CompanyCaseSnapshot.id == snapshot_id, CompanyCaseSnapshot.case_id == case.id,
    ))).scalar_one_or_none()
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return snapshot


def _verified_result(snapshot: CompanyCaseSnapshot) -> dict:
    if _digest(snapshot.result_json) != snapshot.sha256:
        raise HTTPException(status_code=409, detail="Snapshot integrity check failed")
    return json.loads(snapshot.result_json)


async def _reviews(case: CompanyCase, db: AsyncSession) -> list[CompanyCaseLeadReview]:
    return (await db.execute(select(CompanyCaseLeadReview).where(
        CompanyCaseLeadReview.case_id == case.id,
    ).order_by(CompanyCaseLeadReview.indicator_type, CompanyCaseLeadReview.indicator_value))).scalars().all()


def _case_out(case: CompanyCase, snapshots: list[CompanyCaseSnapshot],
              reviews: list[CompanyCaseLeadReview]) -> dict:
    return {
        "id": case.id, "title": case.title, "description": case.description,
        "companies": _companies(case), "created_at": case.created_at, "updated_at": case.updated_at,
        "snapshots": [_snapshot_summary(snapshot) for snapshot in snapshots],
        "reviews": [_review_out(review) for review in reviews],
    }


async def _snapshots(case: CompanyCase, db: AsyncSession) -> list[CompanyCaseSnapshot]:
    return (await db.execute(select(CompanyCaseSnapshot).where(
        CompanyCaseSnapshot.case_id == case.id,
    ).order_by(CompanyCaseSnapshot.id.desc()))).scalars().all()


def _keys(result: dict) -> set[tuple[str, str]]:
    return {(item["type"], item["value"]) for item in result["shared_indicators"]}


async def _overlay_reviews(case: CompanyCase, result: dict, db: AsyncSession) -> None:
    reviews = {(review.indicator_type, review.indicator_value): _review_out(review)
               for review in await _reviews(case, db)}
    for item in result["shared_indicators"]:
        item["review"] = reviews.get((item["type"], item["value"]))


@router.get("")
async def list_cases(db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    cases = (await db.execute(select(CompanyCase).where(CompanyCase.owner_id == user.id)
                              .order_by(CompanyCase.updated_at.desc(), CompanyCase.id.desc()))).scalars().all()
    counts = dict((await db.execute(
        select(CompanyCaseSnapshot.case_id, func.count(CompanyCaseSnapshot.id))
        .where(CompanyCaseSnapshot.case_id.in_([case.id for case in cases]))
        .group_by(CompanyCaseSnapshot.case_id)
    )).all()) if cases else {}
    return [{
        "id": case.id, "title": case.title, "company_count": len(_companies(case)),
        "snapshot_count": counts.get(case.id, 0), "updated_at": case.updated_at,
    } for case in cases]


@router.post("", status_code=201)
async def create_case(request: CaseRequest, db: AsyncSession = Depends(get_db),
                      user: User = Depends(get_current_user)):
    owned = (await db.execute(select(func.count(CompanyCase.id)).where(
        CompanyCase.owner_id == user.id))).scalar_one()
    if owned >= MAX_CASES_PER_USER:
        raise HTTPException(status_code=409, detail=f"At most {MAX_CASES_PER_USER} cases are allowed")
    case = CompanyCase(
        owner_id=user.id, title=request.title, description=request.description,
        companies_json=json.dumps([company.model_dump() for company in request.companies]),
    )
    db.add(case)
    await db.commit()
    await db.refresh(case)
    return _case_out(case, [], [])


@router.get("/{case_id}")
async def get_case(case_id: int, db: AsyncSession = Depends(get_db),
                   user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    return _case_out(case, await _snapshots(case, db), await _reviews(case, db))


@router.put("/{case_id}")
async def update_case(case_id: int, request: CaseRequest, db: AsyncSession = Depends(get_db),
                      user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    case.title = request.title
    case.description = request.description
    case.companies_json = json.dumps([company.model_dump() for company in request.companies])
    case.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return _case_out(case, await _snapshots(case, db), await _reviews(case, db))


@router.delete("/{case_id}", status_code=204)
async def delete_case(case_id: int, db: AsyncSession = Depends(get_db),
                      user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    await db.delete(case)
    await db.commit()


@router.post("/{case_id}/snapshots", status_code=201)
async def create_snapshot(case_id: int, db: AsyncSession = Depends(get_db),
                          user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    existing = await _snapshots(case, db)
    if len(existing) >= MAX_SNAPSHOTS_PER_CASE:
        raise HTTPException(status_code=409, detail=f"At most {MAX_SNAPSHOTS_PER_CASE} snapshots are allowed per case")
    result = await build_connection_graph(db, [CompanyAssignment(**company) for company in _companies(case)])
    generated_at = datetime.now(timezone.utc)
    result["generated_at"] = generated_at.isoformat()
    payload = _canonical(result)
    if len(payload.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
        raise HTTPException(status_code=413, detail="The comparison result is too large to save")
    changes = None
    if existing:
        previous = _keys(_verified_result(existing[0]))
        current = _keys(result)
        changes = {
            "new_indicators": [{"type": kind, "value": value} for kind, value in sorted(current - previous)],
            "not_observed_again": [{"type": kind, "value": value} for kind, value in sorted(previous - current)],
            "notice": (
                "Changes compare two saved results only. An indicator that is not observed again is not "
                "disproven; assignments, investigations and source coverage may have changed."
            ),
        }
    snapshot = CompanyCaseSnapshot(
        case_id=case.id, result_json=payload, sha256=_digest(payload),
        shared_indicator_count=len(result["shared_indicators"]), created_at=generated_at,
    )
    db.add(snapshot)
    case.updated_at = generated_at
    await db.commit()
    await db.refresh(snapshot)
    await _overlay_reviews(case, result, db)
    return {**_snapshot_summary(snapshot), "case_id": case.id, "result": result,
            "integrity_verified": True, "changes_since_previous": changes}


@router.get("/{case_id}/snapshots/{snapshot_id}")
async def get_snapshot(case_id: int, snapshot_id: int, db: AsyncSession = Depends(get_db),
                       user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    snapshot = await _case_snapshot(case, snapshot_id, db)
    result = _verified_result(snapshot)
    await _overlay_reviews(case, result, db)
    return {**_snapshot_summary(snapshot), "case_id": case.id, "result": result,
            "integrity_verified": True}


@router.put("/{case_id}/reviews")
async def review_indicator(case_id: int, request: ReviewRequest, db: AsyncSession = Depends(get_db),
                           user: User = Depends(get_current_user)):
    case = await _owned_case(case_id, db, user)
    snapshot = await _case_snapshot(case, request.snapshot_id, db)
    if (request.indicator_type, request.indicator_value) not in _keys(_verified_result(snapshot)):
        raise HTTPException(status_code=404, detail="Indicator not found in this snapshot")
    review = (await db.execute(select(CompanyCaseLeadReview).where(
        CompanyCaseLeadReview.case_id == case.id,
        CompanyCaseLeadReview.indicator_type == request.indicator_type,
        CompanyCaseLeadReview.indicator_value == request.indicator_value,
    ))).scalar_one_or_none()
    if request.status == "unreviewed":
        if review is not None:
            await db.delete(review)
            await db.commit()
        return {"indicator_type": request.indicator_type, "indicator_value": request.indicator_value,
                "status": "unreviewed", "note": "", "reviewer": None, "updated_at": None}
    if review is None:
        review = CompanyCaseLeadReview(
            case_id=case.id, indicator_type=request.indicator_type,
            indicator_value=request.indicator_value,
        )
        db.add(review)
    review.status = request.status
    review.note = request.note
    review.reviewer_id = user.id
    review.reviewer_username = user.username
    review.updated_at = datetime.now(timezone.utc)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status_code=409, detail="The review was changed concurrently; retry") from exc
    return _review_out(review)
