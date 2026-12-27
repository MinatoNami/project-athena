from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from contextvars import ContextVar, Token
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from sqlalchemy import Engine, text

from athena_executor.grants import VerifiedGrant
from athena_executor.nodes import NodeExchange, NodeUnavailable
from athena_executor.sealed import SealedCredentialError, open_sealed

NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
LATEST = text(
    "SELECT sealed FROM executor_credential WHERE name = :name ORDER BY id DESC LIMIT 1"
)
PINNED = text(
    "SELECT sealed FROM executor_credential WHERE name = :name AND revision = :revision "
    "ORDER BY id DESC LIMIT 1"
)


class CredentialUnavailable(Exception):
    pass


class EgressUnavailable(Exception):
    pass


class Credential:
    __slots__ = ("_name", "_value")

    def __init__(self, name: str, value: bytes) -> None:
        self._name = name
        self._value = value

    @property
    def name(self) -> str:
        return self._name

    def reveal(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return f"Credential({self._name!r}, <sealed>)"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a credential cannot be serialized")


class CredentialSource(Protocol):
    def open(self, name: str, revision: str | None = None) -> bytes: ...


class SealedCredentialStore:
    def __init__(self, engine: Engine, private_key: X25519PrivateKey) -> None:
        self._engine = engine
        self._private_key = private_key

    def open(self, name: str, revision: str | None = None) -> bytes:
        with self._engine.connect() as connection:
            if revision is None:
                found = connection.execute(LATEST, {"name": name})
            else:
                found = connection.execute(PINNED, {"name": name, "revision": revision})
            sealed = found.scalar_one_or_none()
        if sealed is None:
            raise CredentialUnavailable(
                f"no credential named {name} has been submitted"
                if revision is None
                else f"the approved revision of credential {name} is gone"
            )
        if revision is not None and hashlib.sha256(bytes(sealed)).hexdigest() != revision:
            raise CredentialUnavailable(f"credential {name} is not the approved revision")
        try:
            return open_sealed(self._private_key, name, bytes(sealed))
        except SealedCredentialError as exc:
            raise CredentialUnavailable(f"credential {name} cannot be opened: {exc}") from None


def declared_names(parameters: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = parameters.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return ()
    return tuple(value)


class ApplyContext:
    def __init__(
        self,
        grant_id: str,
        parameters: Mapping[str, Any],
        *,
        credentials: CredentialSource | None = None,
        egress_proxy: str | None = None,
        grant: VerifiedGrant | None = None,
        nodes: NodeExchange | None = None,
    ) -> None:
        self._grant_id = grant_id
        self._grant = grant
        self._nodes = nodes
        self._allowed = frozenset(declared_names(parameters, "credentials"))
        self._revisions = parameters.get("credential_revisions")
        self._egress = declared_names(parameters, "egress")
        self._credentials = credentials
        self._egress_proxy = egress_proxy
        self._open = True
        self.opened: list[str] = []

    @property
    def active(self) -> bool:
        return self._open

    @property
    def egress(self) -> tuple[str, ...]:
        return self._egress

    def close(self) -> None:
        self._open = False

    def credential(self, name: str) -> Credential:
        if not self._open:
            raise CredentialUnavailable("credentials are only available while applying a grant")
        if not NAME.fullmatch(name or ""):
            raise CredentialUnavailable("not a credential name")
        if name not in self._allowed:
            raise CredentialUnavailable(f"the grant does not name credential {name}")
        if self._credentials is None:
            raise CredentialUnavailable("the executor has no sealed credential store")
        if self._revisions is None:
            value = self._credentials.open(name)
        else:
            revision = self._revisions.get(name) if isinstance(self._revisions, Mapping) else None
            if not isinstance(revision, str):
                raise CredentialUnavailable(f"the grant pins no revision of credential {name}")
            value = self._credentials.open(name, revision)
        if name not in self.opened:
            self.opened.append(name)
        return Credential(name, value)

    def egress_proxy_url(self) -> str:
        if not self._open:
            raise EgressUnavailable("egress is only available while applying a grant")
        if not self._egress:
            raise EgressUnavailable("the grant names no egress allowlist")
        if not self._egress_proxy:
            raise EgressUnavailable("the executor has no egress proxy configured")
        return f"http://{self._grant_id}:@{self._egress_proxy}"


    @property
    def grant(self) -> VerifiedGrant | None:
        return self._grant

    def _node_channel(self) -> tuple[NodeExchange, VerifiedGrant]:
        if not self._open:
            raise NodeUnavailable("a node is only reachable while applying a grant")
        if self._nodes is None:
            raise NodeUnavailable("the executor has no node channel configured")
        if self._grant is None:
            raise NodeUnavailable("no signed grant is bound to this apply")
        return self._nodes, self._grant

    def node_exchange(self, op: str) -> Mapping[str, Any]:
        nodes, grant = self._node_channel()
        return nodes.exchange(grant, op)

    def node_probe(self) -> Mapping[str, Any]:
        nodes, grant = self._node_channel()
        return nodes.probe(grant)


_ACTIVE: ContextVar[ApplyContext | None] = ContextVar("athena_apply_context", default=None)


def active_context() -> ApplyContext | None:
    context = _ACTIVE.get()
    return context if context is not None and context.active else None


def activate(context: ApplyContext) -> Token[ApplyContext | None]:
    return _ACTIVE.set(context)


def deactivate(token: Token[ApplyContext | None]) -> None:
    _ACTIVE.reset(token)


ContextFactory = Callable[..., ApplyContext]


def context_factory(
    credentials: CredentialSource | None = None,
    egress_proxy: str | None = None,
    nodes: NodeExchange | None = None,
) -> ContextFactory:
    def make(
        grant_id: str, parameters: Mapping[str, Any], grant: VerifiedGrant | None = None
    ) -> ApplyContext:
        return ApplyContext(
            grant_id,
            parameters,
            credentials=credentials,
            egress_proxy=egress_proxy,
            grant=grant,
            nodes=nodes,
        )

    return make
