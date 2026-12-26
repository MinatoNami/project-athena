from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

GPG_TIMEOUT = 30
STATUS_PREFIX = "[GNUPG:] "
VERIFIED = "verified"
BAD = "bad"
UNVERIFIED = "unverified"

Runner = Callable[..., subprocess.CompletedProcess]


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    fingerprint: str | None = None


def gpg_binary() -> str | None:
    return shutil.which("gpg")


def _common(home: str) -> list[str]:
    return [
        "--homedir",
        home,
        "--batch",
        "--no-tty",
        "--no-options",
        "--no-auto-key-retrieve",
        "--no-autostart",
    ]


def _run(runner: Runner, args: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return runner(args, capture_output=True, timeout=GPG_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def _status_lines(output: bytes | str | None) -> list[list[str]]:
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    return [
        line[len(STATUS_PREFIX) :].split()
        for line in (output or "").splitlines()
        if line.startswith(STATUS_PREFIX)
    ]


def judge(output: bytes | str | None, returncode: int, pinned: set[str]) -> Verdict:
    lines = _status_lines(output)
    keywords = {line[0] for line in lines if line}
    if "BADSIG" in keywords:
        return Verdict(BAD, "the signature does not match the document")
    if "REVKEYSIG" in keywords:
        return Verdict(BAD, "the document was signed with a revoked key")
    for line in lines:
        if line[0] != "VALIDSIG" or len(line) < 2:
            continue
        signer = {line[1].upper(), line[-1].upper()}
        accepted = sorted(signer & pinned)
        if returncode == 0 and "GOODSIG" in keywords and accepted:
            return Verdict(VERIFIED, "signed by a pinned provider key", accepted[0])
        return Verdict(UNVERIFIED, f"signed by a key that is not pinned: {line[1].upper()}")
    if "EXPKEYSIG" in keywords:
        return Verdict(UNVERIFIED, "the signing key has expired")
    if "NO_PUBKEY" in keywords or "ERRSIG" in keywords:
        return Verdict(UNVERIFIED, "no fetched provider key matches the signature")
    return Verdict(UNVERIFIED, "gpg reported no valid signature")


def verify_detached(
    document: bytes,
    signature: bytes,
    keys: Iterable[bytes],
    pinned: Iterable[str],
    *,
    gpg: str | None = None,
    runner: Runner = subprocess.run,
) -> Verdict:
    pins = {p.upper() for p in pinned if p}
    keys = [k for k in keys if k]
    if not pins:
        return Verdict(UNVERIFIED, "the provider publishes no pinned key fingerprint")
    if not keys:
        return Verdict(UNVERIFIED, "no provider public key was fetched")
    binary = gpg or gpg_binary()
    if binary is None:
        return Verdict(UNVERIFIED, "gpg is not installed")

    with tempfile.TemporaryDirectory(prefix="athena-gpg-") as home:
        os.chmod(home, 0o700)
        base = Path(home)
        imported = 0
        for number, key in enumerate(keys):
            path = base / f"key-{number}.asc"
            path.write_bytes(key)
            result = _run(runner, [binary, *_common(home), "--import", str(path)])
            if result is not None and result.returncode == 0:
                imported += 1
        if not imported:
            return Verdict(UNVERIFIED, "no provider public key could be imported")
        document_path = base / "document.json"
        signature_path = base / "document.json.asc"
        document_path.write_bytes(document)
        signature_path.write_bytes(signature)
        result = _run(
            runner,
            [
                binary,
                *_common(home),
                "--status-fd",
                "1",
                "--verify",
                str(signature_path),
                str(document_path),
            ],
        )
        if result is None:
            return Verdict(UNVERIFIED, "gpg could not be run")
        return judge(result.stdout, result.returncode, pins)
