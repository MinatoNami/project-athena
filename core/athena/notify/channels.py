from __future__ import annotations

import base64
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
from athena.notify.transport import (
    MailEnvelope,
    MailOutcome,
    Reply,
    Transport,
    require_host,
)

NOTIFY_KINDS = ("slack", "telegram", "email", "webhook")
TICKET_KINDS = ("ticket_webhook", "jira", "servicenow")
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
_JIRA_PROJECT = re.compile(r"^[A-Z][A-Z0-9_]{1,9}$")
_JIRA_ISSUE_TYPE = re.compile(r"^[A-Za-z][A-Za-z0-9 -]{0,39}$")
_JIRA_KEY = re.compile(r"^[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}$")
_JIRA_ID = re.compile(r"^[1-9][0-9]{0,18}$")
_SN_USER = re.compile(r"^[A-Za-z0-9._@-]{1,100}$")
_SN_SYS_ID = re.compile(r"^[0-9a-f]{32}$")
_SN_NUMBER = re.compile(r"^[A-Z]{2,10}[0-9]{4,12}$")

SN_URGENCY = {"urgent": "1", "critical": "1", "high": "2"}


_EMAIL = TypeAdapter(AccountEmail)


class InvalidChannel(ValueError):
    pass


@dataclass(frozen=True)
class ChannelConfig:
    host: str
    settings: dict[str, Any]
    secret: dict[str, str]


@dataclass(frozen=True)
class TicketRef:
    key: str
    url: str


@dataclass(frozen=True)
class SendResult:
    status: int | None
    payload_sha256: str
    ticket: TicketRef | None = None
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


def _site_host(raw: dict[str, Any]) -> str:
    url, host = _https_url(_text(raw, "site_url", limit=300), name="site_url")
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise InvalidChannel("site_url must be the site's https origin only") from None
    if parts.path not in ("", "/") or parts.query or port not in (None, 443):
        raise InvalidChannel("site_url must be the site's https origin only")
    return host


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

    if kind == "jira":
        host = _site_host(raw)
        email = _email(raw.get("email"), name="email")
        token = _text(raw, "api_token", limit=512)
        project = _text(raw, "project_key", limit=10)
        issue_type = _text(raw, "issue_type", required=False, limit=40) or "Task"
        if not _JIRA_PROJECT.match(project):
            raise InvalidChannel("project_key must be a Jira project key")
        if not _JIRA_ISSUE_TYPE.match(issue_type):
            raise InvalidChannel("issue_type must be a plain Jira issue type name")
        return ChannelConfig(
            host=host,
            settings={"email": email, "project_key": project, "issue_type": issue_type},
            secret={"api_token": token},
        )

    if kind == "servicenow":
        host = _site_host(raw)
        username = _text(raw, "username", limit=100)
        password = _text(raw, "password", limit=1024)
        if not _SN_USER.match(username):
            raise InvalidChannel("username must be a ServiceNow user name")
        return ChannelConfig(
            host=host, settings={"username": username}, secret={"password": password}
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


def _basic(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    return f"Basic {token}"


def _reply_json(reply: Reply) -> dict[str, Any]:
    try:
        value = json.loads(reply.data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def jira_ticket(host: str, reply: Reply) -> TicketRef | None:
    data = _reply_json(reply)
    key, issue_id = data.get("key"), data.get("id")
    if not isinstance(key, str) or not _JIRA_KEY.match(key):
        return None
    if issue_id is not None and not (isinstance(issue_id, str) and _JIRA_ID.match(issue_id)):
        return None
    return TicketRef(key=key, url=f"https://{host}/browse/{key}")


def servicenow_ticket(host: str, reply: Reply) -> TicketRef | None:
    result = _reply_json(reply).get("result")
    if not isinstance(result, dict):
        return None
    sys_id, number = result.get("sys_id"), result.get("number")
    if not isinstance(sys_id, str) or not _SN_SYS_ID.match(sys_id):
        return None
    if not isinstance(number, str) or not _SN_NUMBER.match(number):
        return None
    return TicketRef(key=number, url=f"https://{host}/incident.do?sys_id={sys_id}")


def _jira_description(facts: MessageFacts) -> dict[str, Any]:
    paragraphs = [
        {"type": "paragraph", "content": [{"type": "text", "text": line}]}
        for line in render_text(facts).splitlines()
    ]
    return {"type": "doc", "version": 1, "content": paragraphs}


def _ticket_send(
    *,
    kind: str,
    host: str,
    settings: dict[str, Any],
    secret: dict[str, str],
    facts: MessageFacts,
    transport: Transport,
    json_headers: dict[str, str],
) -> SendResult:
    headers = {**json_headers, "Accept": "application/json"}
    if kind == "jira":
        headers["Authorization"] = _basic(settings["email"], secret["api_token"])
        project = settings["project_key"]
        if facts.kind == TEST_KIND:
            url = f"https://{host}/rest/api/3/project/{project}"
            require_host(url, host)
            reply = transport.exchange(method="GET", host=host, url=url, body=None, headers=headers)
            return SendResult(status=reply.status, payload_sha256=_digest(b""))
        body = _json(
            {
                "fields": {
                    "project": {"key": project},
                    "issuetype": {"name": settings["issue_type"]},
                    "summary": render_subject(facts),
                    "description": _jira_description(facts),
                    "labels": ["athena", f"athena-{facts.severity}"],
                }
            }
        )
        url = f"https://{host}/rest/api/3/issue"
        require_host(url, host)
        reply = transport.exchange(method="POST", host=host, url=url, body=body, headers=headers)
        ticket = jira_ticket(host, reply) if 200 <= reply.status < 300 else None
        return SendResult(status=reply.status, payload_sha256=_digest(body), ticket=ticket)

    headers["Authorization"] = _basic(settings["username"], secret["password"])
    if facts.kind == TEST_KIND:
        url = f"https://{host}/api/now/table/incident?sysparm_limit=1&sysparm_fields=sys_id"
        require_host(url, host)
        reply = transport.exchange(method="GET", host=host, url=url, body=None, headers=headers)
        return SendResult(status=reply.status, payload_sha256=_digest(b""))
    level = SN_URGENCY.get(facts.severity, "3")
    body = _json(
        {
            "short_description": render_subject(facts),
            "description": render_text(facts),
            "urgency": level,
            "impact": level,
            "correlation_id": facts.reference,
            "correlation_display": "Athena",
        }
    )
    url = f"https://{host}/api/now/table/incident"
    require_host(url, host)
    reply = transport.exchange(method="POST", host=host, url=url, body=body, headers=headers)
    ticket = servicenow_ticket(host, reply) if 200 <= reply.status < 300 else None
    return SendResult(status=reply.status, payload_sha256=_digest(body), ticket=ticket)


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

    if kind in ("jira", "servicenow"):
        return _ticket_send(
            kind=kind,
            host=host,
            settings=settings,
            secret=secret,
            facts=facts,
            transport=transport,
            json_headers=json_headers,
        )

    raise InvalidChannel(f"kind must be one of {', '.join(KINDS)}")
