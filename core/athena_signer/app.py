from __future__ import annotations

import base64
import binascii
import uuid
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from athena.signing.wire import RESPONSE_SIGNATURE_HEADER
from athena_signer.auth import OPEN_ROUTES, Caller, CallerAuthenticator, CallerRejected
from athena_signer.service import SIGNER_ACTOR, SignerRefusal, SignerService

MAX_BODY_BYTES = 131072

log = structlog.get_logger(__name__)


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


class GrantRevocation(BaseModel):
    grant_id: uuid.UUID
    revoker_id: uuid.UUID
    reason: str = Field(min_length=1, max_length=500)


def _audit_rejection(service: SignerService, request: Request, rejected: CallerRejected) -> None:
    service.audit(
        actor=f"service:{rejected.caller}",
        action="SIGNER_CALL_REJECTED",
        subject=f"signer:{request.method} {request.url.path}"[:200],
        detail={"reason": rejected.reason, "status": rejected.status, "by": SIGNER_ACTOR},
    )


async def _signed(caller: Caller, answer: Response) -> Response:
    iterator = getattr(answer, "body_iterator", None)
    if iterator is not None:
        payload = b"".join([chunk async for chunk in iterator])
    else:
        payload = bytes(answer.body)
    headers = {
        key: value
        for key, value in answer.headers.items()
        if key.lower() not in {"content-length", RESPONSE_SIGNATURE_HEADER.lower()}
    }
    headers[RESPONSE_SIGNATURE_HEADER] = caller.sign(answer.status_code, payload)
    return Response(
        content=payload,
        status_code=answer.status_code,
        headers=headers,
        media_type=answer.media_type,
    )


def create_app(service: SignerService, authenticator: CallerAuthenticator) -> FastAPI:
    app = FastAPI(title="Athena Signer", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
            return JSONResponse({"detail": "request too large"}, status_code=413)
        if (request.method, request.url.path) in OPEN_ROUTES:
            return await call_next(request)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            return JSONResponse({"detail": "request too large"}, status_code=413)
        try:
            caller = authenticator.authenticate(
                request.method, request.url.path, request.headers, body
            )
        except CallerRejected as rejected:
            refusal = JSONResponse({"detail": rejected.reason}, status_code=rejected.status)
            if rejected.authentic is None:
                log.warning(
                    "signer.call_unauthenticated",
                    caller=rejected.caller,
                    path=request.url.path,
                    reason=rejected.reason,
                )
                return refusal
            await run_in_threadpool(_audit_rejection, service, request, rejected)
            return await _signed(rejected.authentic, refusal)
        request.state.caller = caller.name
        return await _signed(caller, await call_next(request))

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
    async def mandate(request: Request, body: MandateRequest) -> dict[str, Any]:
        try:
            raw = base64.b64decode(body.body, validate=True)
        except (binascii.Error, ValueError):
            return JSONResponse({"detail": "body must be base64"}, status_code=400)
        caller = request.state.caller
        return await run_in_threadpool(lambda: service.sign_mandate(raw, caller=caller))

    @app.post("/v1/grants/revoke")
    async def revoke(body: GrantRevocation) -> dict[str, Any]:
        return await run_in_threadpool(
            service.revoke_grant, body.grant_id, body.revoker_id, body.reason
        )

    return app
