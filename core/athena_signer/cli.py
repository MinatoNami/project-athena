from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

from athena_signer.config import SignerSettings
from athena_signer.keys import GrantKey, MandateKey
from athena_signer.service import SignerRefusal, SignerService


def build_service(settings: SignerSettings | None = None) -> SignerService:
    from athena.db.base import _get_factory

    settings = settings or SignerSettings()
    mandate = None
    if settings.mandate_private_key_file and Path(settings.mandate_private_key_file).is_file():
        mandate = MandateKey.from_pem_file(settings.mandate_private_key_file)
    return SignerService(
        key=GrantKey.from_pem_file(settings.grant_private_key_file),
        mandate_key=mandate,
        relying_party=settings.relying_party,
        session_factory=_get_factory(),
        challenge_ttl=settings.challenge_ttl,
        grant_ttl=settings.grant_ttl,
        mandate_policy=settings.mandate_policy,
    )


def _serve(_: argparse.Namespace) -> int:
    import uvicorn

    from athena_signer.app import create_app

    settings = SignerSettings()
    uvicorn.run(
        create_app(build_service(settings), settings.caller_authenticator()),
        host=settings.bind_host,
        port=settings.bind_port,
        log_level="info",
    )
    return 0


def _enroll_first_admin(args: argparse.Namespace) -> int:
    try:
        registration = json.loads(Path(args.registration).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read the registration: {exc}", file=sys.stderr)
        return 2
    try:
        enrolled = build_service().enroll_first_admin(
            uuid.UUID(args.user), registration, label=args.label
        )
    except SignerRefusal as refusal:
        print(f"refused: {refusal.reason}", file=sys.stderr)
        return 1
    print(json.dumps(enrolled))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="athena-signer")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="serve the signer on the private network").set_defaults(
        run=_serve
    )
    first = commands.add_parser(
        "enroll-first-admin",
        help="enrol one WebAuthn credential for an application admin while none exists",
    )
    first.add_argument("--user", required=True, help="the admin's application user id")
    first.add_argument(
        "--registration",
        required=True,
        help="a file holding the PublicKeyCredential JSON from navigator.credentials.create",
    )
    first.add_argument("--label", default=None)
    first.set_defaults(run=_enroll_first_admin)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
