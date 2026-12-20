from __future__ import annotations

import smtplib
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import urlsplit

from athena.config import get_settings


class EgressRefused(RuntimeError):
    pass


class DeliveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class MailEnvelope:
    host: str
    port: int
    tls_mode: str
    username: str | None
    password: str | None
    sender: str
    recipients: tuple[str, ...]
    subject: str
    body: str


class Transport(Protocol):
    def post(self, *, host: str, url: str, body: bytes, headers: dict[str, str]) -> int: ...

    def send_mail(self, mail: MailEnvelope) -> None: ...


def require_host(url: str, host: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise EgressRefused("only https egress is allowed")
    if parts.username or parts.password:
        raise EgressRefused("credentials in the url are not allowed")
    if (parts.hostname or "").lower() != host.lower():
        raise EgressRefused("destination is not the channel's configured host")


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EgressRefused("redirects are not followed")


class StdlibTransport:
    def __init__(self) -> None:
        context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(
            _RefuseRedirects(),
            urllib.request.HTTPSHandler(context=context),
        )

    def post(self, *, host: str, url: str, body: bytes, headers: dict[str, str]) -> int:
        require_host(url, host)
        request = urllib.request.Request(url, data=body, method="POST", headers=headers)  # noqa: S310
        timeout = get_settings().notify_delivery_timeout_seconds
        try:
            with self._opener.open(request, timeout=timeout) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except EgressRefused:
            raise
        except Exception as exc:
            raise DeliveryError(f"connection failed ({type(exc).__name__})") from None

    def send_mail(self, mail: MailEnvelope) -> None:
        message = EmailMessage()
        message["From"] = mail.sender
        message["To"] = ", ".join(mail.recipients)
        message["Subject"] = mail.subject
        message.set_content(mail.body)
        timeout = get_settings().notify_delivery_timeout_seconds
        context = ssl.create_default_context()
        try:
            if mail.tls_mode == "implicit":
                client = smtplib.SMTP_SSL(mail.host, mail.port, timeout=timeout, context=context)
            else:
                client = smtplib.SMTP(mail.host, mail.port, timeout=timeout)
            with client:
                if mail.tls_mode != "implicit":
                    client.starttls(context=context)
                if mail.username:
                    client.login(mail.username, mail.password or "")
                client.send_message(message)
        except Exception as exc:
            raise DeliveryError(f"smtp delivery failed ({type(exc).__name__})") from None


_transport: Transport | None = None


def get_transport() -> Transport:
    global _transport
    if _transport is None:
        _transport = StdlibTransport()
    return _transport


def set_transport(transport: Transport | None) -> None:
    global _transport
    _transport = transport
