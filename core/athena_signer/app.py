from __future__ import annotations

import base64
import binascii
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from athena_signer.service import SignerRefusal, SignerService

MAX_BODY_BYTES = 131072


class ApprovalChallengeRequest(BaseModel):
    change_record_id: uuid.UUID
    approver_id: uuid.UUID


class ApprovalSubmission(BaseModel):
    challenge_id: uuid.UUID
    change_record_id: uuid.UUID
    credential: dict[str, Any]


class EnrolmentChallengeRequest(BaseModel):
    admin_id: uuid.UUID
    user_id: uuid.UUID
    role: str = Field(pattern="^(approver|admin)$")
    registration: dict[str, Any]
    label: str | None = Field(default=None, max_length=200)


class EnrolmentSubmission(BaseModel):
    challenge_id: uuid.UUID
    credential: dict[str, Any]


class MandateRequest(BaseModel):
    body: str = Field(min_length=1, max_length=MAX_BODY_BYTES)


def create_app(service: SignerService) -> FastAPI:
    app = FastAPI(title="Athena Signer", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            return JSONResponse({"detail": "request too large"}, status_code=413)
        return await call_next(request)

    @app.exception_handler(SignerRefusal)
    async def refused(_: Request, refusal: SignerRefusal) -> JSONResponse:
        return JSONResponse({"detail": refusal.reason}, status_code=refusal.status)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "grant_key_id": service.key.key_id,
            "mandate_key_id": service.mandate_key.key_id if service.mandate_key else None,
        }

    @app.post("/v1/approvals/challenge")
    async def approval_challenge(body: ApprovalChallengeRequest) -> dict[str, Any]:
        return await run_in_threadpool(
            service.request_approval_challenge, body.change_record_id, body.approver_id
        )

    @app.post("/v1/approvals")
    async def approval(body: ApprovalSubmission) -> dict[str, Any]:
        return await run_in_threadpool(
            service.submit_approval, body.challenge_id, body.change_record_id, body.credential
        )

    @app.post("/v1/enrolments/challenge")
    async def enrolment_challenge(body: EnrolmentChallengeRequest) -> dict[str, Any]:
        return await run_in_threadpool(
            lambda: service.request_enrolment_challenge(
                admin_id=body.admin_id,
                user_id=body.user_id,
                role=body.role,
                registration=body.registration,
                label=body.label,
            )
        )

    @app.post("/v1/enrolments")
    async def enrolment(body: EnrolmentSubmission) -> dict[str, Any]:
        return await run_in_threadpool(service.submit_enrolment, body.challenge_id, body.credential)

    @app.post("/v1/mandates/sign")
    async def mandate(body: MandateRequest) -> dict[str, Any]:
        try:
            raw = base64.b64decode(body.body, validate=True)
        except (binascii.Error, ValueError):
            return JSONResponse({"detail": "body must be base64"}, status_code=400)
        return await run_in_threadpool(service.sign_mandate, raw)

    return app
