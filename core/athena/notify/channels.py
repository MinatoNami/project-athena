from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from pydantic import TypeAdapter, ValidationError

from athena.api.types import AccountEmail
from athena.notify.message import (
    TEST_KIND,
    MessageFacts,
    render_payload,
    render_subject,
    render_text,
)
from athena.notify.transport import MailEnvelope, MailOutcome, Transport, require_host

NOTIFY_KINDS = ("slack", "telegram", "email", "webhook")
TICKET_KINDS = ("ticket_webhook",)
KINDS = NOTIFY_KINDS + TICKET_KINDS

SLACK_HOST = "hooks.slack.com"
TELEGRAM_HOST = "api.telegram.org"

SIGNATURE_HEADER = "X-Athena-Signature"
TIMESTAMP_HEADER = "X-Athena-Timestamp"
MIN_SIGNING_SECRET = 32
MAX_RECIPIENTS = 10

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_SLACK_PATH = re.compile(r"^/services/[A-Za-z0-9/_-]{10,200}$")
_TELEGRAM_TOKEN = re.compile(r"^\d{3,20}:[A-Za-z0-9_-]{30,64}$")
_TELEGRAM_CHAT = re.compile(r"^(?:-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
_URL_PATH = re.compile(r"^[A-Za-z0-9._~/%-]*$")
_URL_QUERY = re.compile(r"^[A-Za-z0-9._~%=&-]*$")


_EMAIL = TypeAdapter(AccountEmail)


class InvalidChannel(ValueError):
    pass


@dataclass(frozen=True)
class ChannelConfig:
    host: str
    settings: dict[str, Any]
    secret: dict[str, str]


@dataclass(frozen=True)
class SendResult:
    status: int | None
    payload_sha256: str
    accepted: tuple[str, ...] = ()
    deferred: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        if self.deferred or (self.refused and not self.accepted):
            return False
        return self.status is None or 200 <= self.status < 300


def _text(raw: dict[str, Any], key: str, *, required: bool = True, limit: int = 2048) -> str:
    value = raw.get(key)
    if value is None or value == "":
        if required:
            raise InvalidChannel(f"{key} is required")
        return ""
    if not isinstance(value, str) or len(value) > limit:
        raise InvalidChannel(f"{key} must be text of at most {limit} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise InvalidChannel(f"{key} must not contain control characters")
    return value.strip()


def is_hostname(value: str) -> bool:
    return bool(_HOSTNAME.match(value)) and not value.rsplit(".", 1)[-1].isdigit()


def _https_url(value: str, *, name: str) -> tuple[str, str]:
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise InvalidChannel(f"{name} must be an https url")
    if parts.username or parts.password or parts.fragment:
        raise InvalidChannel(f"{name} must not carry credentials or a fragment")
    host = parts.hostname.lower()
    if not is_hostname(host):
        raise InvalidChannel(f"{name} must name a host, not an address")
    if not _URL_PATH.match(parts.path) or not _URL_QUERY.match(parts.query):
        raise InvalidChannel(f"{name} contains characters that are not allowed")
    return value, host


def _email(value: Any, *, name: str) -> str:
    if not isinstance(value, str):
        raise InvalidChannel(f"{name} must be an email address")
    try:
        return _EMAIL.validate_python(value)
    except ValidationError:
        raise InvalidChannel(f"{name} must be an email address") from None


def validate(kind: str, raw: dict[str, Any]) -> ChannelConfig:
    if kind == "slack":
        url, host = _https_url(_text(raw, "webhook_url"), name="webhook_url")
        if host != SLACK_HOST or not _SLACK_PATH.match(urlsplit(url).path):
            raise InvalidChannel("webhook_url must be a Slack incoming webhook url")
        return ChannelConfig(host=host, settings={}, secret={"webhook_url": url})

    if kind == "telegram":
        token = _text(raw, "bot_token", limit=128)
        chat_id = _text(raw, "chat_id", limit=64)
        if not _TELEGRAM_TOKEN.match(token):
            raise InvalidChannel("bot_token is not a Telegram bot token")
        if not _TELEGRAM_CHAT.match(chat_id):
            raise InvalidChannel("chat_id must be a numeric id or an @channel name")
        return ChannelConfig(
            host=TELEGRAM_HOST, settings={"chat_id": chat_id}, secret={"bot_token": token}
        )

    if kind == "email":
        host = _text(raw, "smtp_host", limit=253).lower()
        if not is_hostname(host):
            raise InvalidChannel("smtp_host must be a hostname")
        port = raw.get("smtp_port", 587)
        if type(port) is not int or not 1 <= port <= 65535:
            raise InvalidChannel("smtp_port must be a port number")
        tls_mode = raw.get("tls_mode", "starttls")
        if tls_mode not in ("starttls", "implicit"):
            raise InvalidChannel("tls_mode must be starttls or implicit")
        username = _text(raw, "username", required=False, limit=320)
        password = _text(raw, "password", required=False, limit=1024)
        if bool(username) != bool(password):
            raise InvalidChannel("username and password go together")
        sender = _email(raw.get("sender"), name="sender")
        recipients = raw.get("recipients")
        if not isinstance(recipients, list) or not 1 <= len(recipients) <= MAX_RECIPIENTS:
            raise InvalidChannel(f"recipients must list 1 to {MAX_RECIPIENTS} addresses")
        settings = {
            "smtp_port": port,
            "tls_mode": tls_mode,
            "username": username or None,
            "sender": sender,
            "recipients": [_email(r, name="recipients") for r in recipients],
        }
        return ChannelConfig(host=host, settings=settings, secret={"password": password})

    if kind in ("webhook", "ticket_webhook"):
        url, host = _https_url(_text(raw, "url"), name="url")
        signing_secret = _text(raw, "signing_secret", limit=512)
        if len(signing_secret) < MIN_SIGNING_SECRET:
            raise InvalidChannel(f"signing_secret must be at least {MIN_SIGNING_SECRET} characters")
        return ChannelConfig(
            host=host, settings={}, secret={"url": url, "signing_secret": signing_secret}
        )

    raise InvalidChannel(f"kind must be one of {', '.join(KINDS)}")


def _digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign(signing_secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(signing_secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(timestamp.encode("ascii") + b"." + body)
    return f"sha256={mac.hexdigest()}"


def _json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _webhook_event(kind: str, facts: MessageFacts) -> str:
    if facts.kind == TEST_KIND:
        return "athena.test"
    if kind == "ticket_webhook":
        return "athena.ticket.create"
    return "athena.notification"


def send(
    *,
    kind: str,
    host: str,
    settings: dict[str, Any],
    secret: dict[str, str],
    facts: MessageFacts,
    transport: Transport,
    only_recipients: tuple[str, ...] | None = None,
) -> SendResult:
    json_headers = {"Content-Type": "application/json", "User-Agent": "athena-notify"}

    if kind == "slack":
        body = _json({"text": render_text(facts)})
        url = secret["webhook_url"]
        require_host(url, host)
        status = transport.post(host=host, url=url, body=body, headers=json_headers)
        return SendResult(status=status, payload_sha256=_digest(body))

    if kind == "telegram":
        body = _json(
            {
                "chat_id": settings["chat_id"],
                "text": render_text(facts),
                "disable_web_page_preview": True,
            }
        )
        url = f"https://{TELEGRAM_HOST}/bot{secret['bot_token']}/sendMessage"
        require_host(url, host)
        status = transport.post(host=host, url=url, body=body, headers=json_headers)
        return SendResult(status=status, payload_sha256=_digest(body))

    if kind == "email":
        text = render_text(facts)
        recipients = tuple(settings["recipients"])
        if only_recipients is not None:
            recipients = tuple(r for r in recipients if r in only_recipients)
        mail = MailEnvelope(
            host=host,
            port=settings["smtp_port"],
            tls_mode=settings["tls_mode"],
            username=settings.get("username"),
            password=secret.get("password") or None,
            sender=settings["sender"],
            recipients=recipients,
            subject=render_subject(facts),
            body=text,
        )
        outcome = transport.send_mail(mail) or MailOutcome(accepted=recipients)
        return SendResult(
            status=None,
            payload_sha256=_digest(text.encode("utf-8")),
            accepted=outcome.accepted,
            deferred=outcome.deferred,
            refused=outcome.refused,
        )

    if kind in ("webhook", "ticket_webhook"):
        event = _webhook_event(kind, facts)
        body = _json({"event": event, **render_payload(facts)})
        timestamp = str(int(time.time()))
        headers = {
            **json_headers,
            TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: sign(secret["signing_secret"], timestamp, body),
        }
        url = secret["url"]
        require_host(url, host)
        status = transport.post(host=host, url=url, body=body, headers=headers)
        return SendResult(status=status, payload_sha256=_digest(body))

    raise InvalidChannel(f"kind must be one of {', '.join(KINDS)}")
