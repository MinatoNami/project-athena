from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from athena_executor.sealed import (
    HEADER_BYTES,
    KEY_ID_BYTES,
    SealedCredentialError,
    generate_keypair,
    key_id,
    load_private_key,
    open_sealed,
    public_bytes,
    seal,
)


@pytest.fixture
def keypair() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    return private, public_bytes(private.public_key())


def test_seal_and_open_round_trip(keypair):
    private, public = keypair
    sealed = seal(public, "github-token", b"ghp_not_a_real_token")
    assert open_sealed(private, "github-token", sealed) == b"ghp_not_a_real_token"


def test_every_seal_uses_a_fresh_ephemeral_key(keypair):
    _, public = keypair
    first = seal(public, "a", b"same")
    second = seal(public, "a", b"same")
    assert first != second
    assert first[1 + KEY_ID_BYTES : HEADER_BYTES] != second[1 + KEY_ID_BYTES : HEADER_BYTES]


def test_the_header_names_the_recipient_key(keypair):
    _, public = keypair
    sealed = seal(public, "a", b"value")
    assert sealed[0] == 1
    assert sealed[1 : 1 + KEY_ID_BYTES] == key_id(public)
    assert b"value" not in sealed


@pytest.mark.parametrize("position", [0, 1, 5, HEADER_BYTES - 1, HEADER_BYTES, -1])
def test_any_tampered_byte_is_refused(keypair, position):
    private, public = keypair
    sealed = bytearray(seal(public, "a", b"value"))
    sealed[position] ^= 0x01
    with pytest.raises(SealedCredentialError):
        open_sealed(private, "a", bytes(sealed))


def test_a_truncated_credential_is_refused(keypair):
    private, public = keypair
    sealed = seal(public, "a", b"value")
    with pytest.raises(SealedCredentialError):
        open_sealed(private, "a", sealed[:-1])
    with pytest.raises(SealedCredentialError):
        open_sealed(private, "a", sealed[:HEADER_BYTES])


def test_a_credential_moved_to_another_name_is_refused(keypair):
    private, public = keypair
    sealed = seal(public, "github-token", b"value")
    with pytest.raises(SealedCredentialError, match="authentication"):
        open_sealed(private, "slack-token", sealed)


def test_another_key_cannot_open_it(keypair):
    _, public = keypair
    sealed = seal(public, "a", b"value")
    with pytest.raises(SealedCredentialError, match="another key"):
        open_sealed(X25519PrivateKey.generate(), "a", sealed)


def test_a_forged_key_id_does_not_help_another_key(keypair):
    _, public = keypair
    stranger = X25519PrivateKey.generate()
    sealed = bytearray(seal(public, "a", b"value"))
    sealed[1 : 1 + KEY_ID_BYTES] = key_id(public_bytes(stranger.public_key()))
    with pytest.raises(SealedCredentialError, match="authentication"):
        open_sealed(stranger, "a", bytes(sealed))


def test_empty_and_oversized_credentials_are_refused(keypair):
    _, public = keypair
    with pytest.raises(SealedCredentialError):
        seal(public, "a", b"")
    with pytest.raises(SealedCredentialError):
        seal(public, "a", b"x" * 16385)
    with pytest.raises(SealedCredentialError):
        seal(public[:31], "a", b"x")


def test_a_low_order_recipient_key_is_refused():
    with pytest.raises(SealedCredentialError):
        seal(bytes(32), "a", b"value")


def test_private_keys_load_from_pem_raw_or_base64(keypair):
    pem, public = generate_keypair()
    assert public_bytes(load_private_key(pem).public_key()) == public
    from cryptography.hazmat.primitives import serialization

    raw = load_private_key(pem).private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    assert public_bytes(load_private_key(raw).public_key()) == public
    encoded = base64.b64encode(raw) + b"\n"
    assert public_bytes(load_private_key(encoded).public_key()) == public
    with pytest.raises(SealedCredentialError):
        load_private_key(b"not a key")


def test_settings_load_the_executor_key_only_when_mounted(tmp_path, monkeypatch):
    from athena_executor.config import ExecutorSettings

    pem, public = generate_keypair()
    key_file = tmp_path / "executor_private_key"
    key_file.write_bytes(pem)
    monkeypatch.setenv("ATHENA_EXECUTOR_PRIVATE_KEY_FILE", str(key_file))
    monkeypatch.setenv("ATHENA_EGRESS_PROXY", "executor-egress:3129")
    settings = ExecutorSettings()
    assert public_bytes(settings.credential_key().public_key()) == public
    assert settings.egress_proxy == "executor-egress:3129"
    monkeypatch.setenv("ATHENA_EXECUTOR_PRIVATE_KEY_FILE", str(tmp_path / "absent"))
    assert ExecutorSettings().credential_key() is None
    monkeypatch.delenv("ATHENA_EXECUTOR_PRIVATE_KEY_FILE")
    assert ExecutorSettings().credential_key() is None
