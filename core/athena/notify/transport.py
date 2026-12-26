from __future__ import annotations

import http.client
import ipaddress
import smtplib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Protocol
from urllib.parse import urlsplit

from athena.config import get_settings

MAX_REPLY_BYTES = 65536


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


@dataclass(frozen=True)
class Reply:
    status: int
    data: bytes


@dataclass(frozen=True)
class MailOutcome:
    accepted: tuple[str, ...]
    deferred: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()


class Transport(Protocol):
    def post(self, *, host: str, url: str, body: bytes, headers: dict[str, str]) -> int: ...

    def exchange(
        self, *, method: str, host: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> Reply: ...

    def send_mail(self, mail: MailEnvelope) -> MailOutcome | None: ...


def mail_outcome(recipients: tuple[str, ...], refused: dict[str, tuple[int, bytes]]) -> MailOutcome:
    transient = {r for r, (code, _) in refused.items() if 400 <= int(code) < 500}
    return MailOutcome(
        accepted=tuple(r for r in recipients if r not in refused),
        deferred=tuple(r for r in recipients if r in transient),
        refused=tuple(r for r in recipients if r in refused and r not in transient),
    )


Resolver = Callable[[str, int], list[str]]
Connector = Callable[[str, str, int, float], Any]
Mailer = Callable[[MailEnvelope, str, float], Any]


def require_host(url: str, host: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise EgressRefused("only https egress is allowed")
    if parts.username or parts.password:
        raise EgressRefused("credentials in the url are not allowed")
    if (parts.hostname or "").lower() != host.lower():
        raise EgressRefused("destination is not the channel's configured host")


def vet_address(raw: str) -> str:
    try:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        raise EgressRefused("the host resolved to something that is not an address") from None
    candidates = [address]
    if isinstance(address, ipaddress.IPv6Address):
        for embedded in (address.ipv4_mapped, address.sixtofour):
            if embedded is not None:
                candidates.append(embedded)
        if address.teredo is not None:
            candidates.extend(address.teredo)
    for candidate in candidates:
        if not candidate.is_global or candidate.is_multicast:
            raise EgressRefused(
                "the host resolves to a private, loopback, link-local or metadata address"
            )
    return str(address)


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def resolve_public(host: str, port: int, resolver: Resolver) -> str:
    try:
        addresses = resolver(host, port)
    except OSError:
        raise DeliveryError("the host did not resolve") from None
    if not addresses:
        raise DeliveryError("the host did not resolve")
    vetted = [vet_address(a) for a in addresses]
    return vetted[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host: str, *, address: str, port: int, timeout: float, context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)


class _PinnedSMTP(smtplib.SMTP):
    def __init__(self, host: str, port: int, *, address: str, timeout: float) -> None:
        self._address = address
        super().__init__(host, port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        return socket.create_connection((self._address, port), timeout, self.source_address)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    def __init__(
        self, host: str, port: int, *, address: str, timeout: float, context: ssl.SSLContext
    ) -> None:
        self._address = address
        super().__init__(host, port, timeout=timeout, context=context)

    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((self._address, port), timeout, self.source_address)
        return self.context.wrap_socket(sock, server_hostname=self._host)


def _https_connector(address: str, host: str, port: int, timeout: float) -> Any:
    return _PinnedHTTPSConnection(
        host, address=address, port=port, timeout=timeout, context=ssl.create_default_context()
    )


def _smtp_mailer(
    mail: MailEnvelope, address: str, timeout: float
) -> dict[str, tuple[int, bytes]]:
    context = ssl.create_default_context()
    message = EmailMessage()
    message["From"] = mail.sender
    message["To"] = ", ".join(mail.recipients)
    message["Subject"] = mail.subject
    message.set_content(mail.body)
    if mail.tls_mode == "implicit":
        client = _PinnedSMTPSSL(
            mail.host, mail.port, address=address, timeout=timeout, context=context
        )
    else:
        client = _PinnedSMTP(mail.host, mail.port, address=address, timeout=timeout)
    with client:
        if mail.tls_mode != "implicit":
            client.starttls(context=context)
        if mail.username:
            client.login(mail.username, mail.password or "")
        return client.send_message(message)


class StdlibTransport:
    def __init__(
        self,
        *,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        mailer: Mailer | None = None,
        max_reply_bytes: int = MAX_REPLY_BYTES,
        timeout: float | None = None,
    ) -> None:
        self._resolve = resolver or system_resolver
        self._connect = connector or _https_connector
        self._mail = mailer or _smtp_mailer
        self._max_reply = max_reply_bytes
        self._timeout = timeout

    def post(self, *, host: str, url: str, body: bytes, headers: dict[str, str]) -> int:
        return self.exchange(method="POST", host=host, url=url, body=body, headers=headers).status

    def exchange(
        self, *, method: str, host: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> Reply:
        require_host(url, host)
        parts = urlsplit(url)
        try:
            port = parts.port or 443
        except ValueError:
            raise EgressRefused("the url carries an invalid port") from None
        address = resolve_public(host, port, self._resolve)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        timeout = self._timeout or get_settings().notify_delivery_timeout_seconds
        try:
            connection = self._connect(address, host, port, timeout)
            try:
                connection.request(method, target, body=body, headers=headers)
                response = connection.getresponse()
                status = int(response.status)
                data = response.read(self._max_reply + 1)
            finally:
                connection.close()
        except EgressRefused:
            raise
        except Exception as exc:
            raise DeliveryError(f"connection failed ({type(exc).__name__})") from None
        if 300 <= status < 400:
            raise EgressRefused("redirects are not followed")
        if len(data) > self._max_reply:
            data = b""
        return Reply(status=status, data=data)

    def send_mail(self, mail: MailEnvelope) -> MailOutcome:
        address = resolve_public(mail.host, mail.port, self._resolve)
        timeout = get_settings().notify_delivery_timeout_seconds
        try:
            refused = self._mail(mail, address, timeout) or {}
        except EgressRefused:
            raise
        except smtplib.SMTPRecipientsRefused as exc:
            # smtplib aborts before DATA, so nothing was delivered: only explicit
            # 5xx refusals are permanent, everything else is retried.
            permanent = {r for r, (code, _) in exc.recipients.items() if int(code) >= 500}
            return MailOutcome(
                accepted=(),
                deferred=tuple(r for r in mail.recipients if r not in permanent),
                refused=tuple(r for r in mail.recipients if r in permanent),
            )
        except Exception as exc:
            raise DeliveryError(f"smtp delivery failed ({type(exc).__name__})") from None
        return mail_outcome(mail.recipients, refused)


_transport: Transport | None = None


def get_transport() -> Transport:
    global _transport
    if _transport is None:
        _transport = StdlibTransport()
    return _transport


def set_transport(transport: Transport | None) -> None:
    global _transport
    _transport = transport
