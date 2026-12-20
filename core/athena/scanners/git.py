from __future__ import annotations

import re
import uuid
from urllib.parse import urlsplit, urlunsplit

import structlog

from athena.config import get_settings
from athena.scanners.egress import HTTPS_PORT, Destination, EgressAllowlist, EgressPolicyError
from athena.scanners.sandbox import Mount, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

CLONE_TIMEOUT = 600
LS_REMOTE_TIMEOUT = 120

_SAFE_URL = re.compile(r"^(https://|git@|ssh://)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
CLONE_PURPOSE = "git.clone"
LS_REMOTE_PURPOSE = "git.ls-remote"


class CheckoutError(RuntimeError):
    pass


def _validate(url: str) -> None:
    if not _SAFE_URL.match(url):
        raise CheckoutError(f"Refusing to clone an unsupported or unsafe URL: {url!r}")
    lowered = url.lower()
    for scheme in ("ext::", "file://", "--upload-pack", "--config"):
        if scheme in lowered:
            raise CheckoutError(f"Refusing to clone a URL containing {scheme!r}")


def clone_egress(url: str, *, purpose: str = CLONE_PURPOSE) -> EgressAllowlist:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise CheckoutError(
            "Only https clone URLs are supported: the clone sandbox reaches the network "
            f"through the egress proxy, which ssh cannot use ({_without_credentials(url)!r})"
        )
    try:
        destination = Destination(host=parts.hostname or "", port=parts.port or HTTPS_PORT)
    except (EgressPolicyError, ValueError) as exc:
        raise CheckoutError(f"Refusing to clone from an unusable host: {exc}") from exc
    return EgressAllowlist(
        purpose=purpose,
        destinations=(destination,),
        subject=_without_credentials(url),
    )


def _without_credentials(url: str) -> str:
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[1]))


def clone(
    url: str,
    *,
    work_volume: str,
    ref: str | None = None,
    depth: int = 1,
) -> tuple[str, str]:
    _validate(url)
    egress = clone_egress(url)
    checkout = f"checkout-{uuid.uuid4().hex[:12]}"

    command = ["clone", "--depth", str(depth), "--single-branch"]
    if ref:
        command += ["--branch", ref]
    command += ["--", url, f"/work/{checkout}"]

    result = run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=command,
            mounts=[Mount(volume=work_volume, target="/work", read_only=False)],
            egress=egress,
            timeout=CLONE_TIMEOUT,
            env={"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
        )
    )
    if not result.ok:
        raise CheckoutError(
            f"Clone failed ({'timeout' if result.timed_out else result.exit_code}): "
            f"{result.stderr.strip()[-400:]}"
        )

    head = run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=["-C", f"/work/{checkout}", "rev-parse", "HEAD"],
            mounts=[Mount(volume=work_volume, target="/work", read_only=True)],
            timeout=60,
        )
    )
    commit = head.stdout.strip() if head.ok else ""
    return checkout, commit


def remote_heads(url: str) -> str:
    _validate(url)
    egress = clone_egress(url, purpose=LS_REMOTE_PURPOSE)
    result = run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=["ls-remote", "--heads", "--", url],
            egress=egress,
            timeout=LS_REMOTE_TIMEOUT,
            env={"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
        )
    )
    if not result.ok:
        raise CheckoutError(
            f"Listing branches failed ({'timeout' if result.timed_out else result.exit_code}): "
            f"{result.stderr.strip()[-400:]}"
        )
    return result.stdout


def remove_checkout(checkout: str, *, work_volume: str) -> None:
    if not re.fullmatch(r"checkout-[0-9a-f]{12}", checkout):
        log.warning("checkout.refused_removal", checkout=checkout)
        return
    run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=["sh", "-c", f"rm -rf /work/{checkout}"],
            mounts=[Mount(volume=work_volume, target="/work", read_only=False)],
            timeout=120,
        )
    )


DEEPEN_TIMEOUT = 900
_CHECKOUT = re.compile(r"checkout-[0-9a-f]{12}")


def is_shallow(checkout: str, *, work_volume: str) -> bool | None:
    if not _CHECKOUT.fullmatch(checkout):
        raise CheckoutError(f"Refusing to inspect an unexpected checkout name {checkout!r}")
    result = run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=["-C", f"/work/{checkout}", "rev-parse", "--is-shallow-repository"],
            mounts=[Mount(volume=work_volume, target="/work", read_only=True)],
            timeout=60,
            env={"GIT_CONFIG_NOSYSTEM": "1", "HOME": "/tmp"},  # noqa: S108
        )
    )
    answer = result.stdout.strip()
    if not result.ok or answer not in ("true", "false"):
        return None
    return answer == "true"


def ensure_full_history(url: str, checkout: str, *, work_volume: str) -> bool:
    shallow = is_shallow(checkout, work_volume=work_volume)
    if shallow is False:
        return True
    _validate(url)
    result = run_sandboxed(
        SandboxSpec(
            image=get_settings().git_image,
            command=["-C", f"/work/{checkout}", "fetch", "--unshallow", "--quiet", "origin"],
            mounts=[Mount(volume=work_volume, target="/work", read_only=False)],
            egress=clone_egress(url),
            timeout=DEEPEN_TIMEOUT,
            env={"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"},
        )
    )
    if not result.ok:
        log.warning("checkout.deepen_failed", checkout=checkout, reason=result.diagnosis)
        return False
    return is_shallow(checkout, work_volume=work_volume) is False
