from __future__ import annotations

import os

import pytest

from athena_signer import cbor
from athena_signer.canonical import b64url_encode
from athena_signer.webauthn import (
    EDDSA,
    ES256,
    RS256,
    RelyingParty,
    WebAuthnError,
    parse_assertion,
    parse_registration,
    verify_assertion,
)
from tests.signer_support import ORIGIN, RELYING_PARTY, RP_ID, FakeAuthenticator

CHALLENGE = os.urandom(32)


def _enrol(authenticator: FakeAuthenticator):
    return parse_registration(authenticator.registration(), RELYING_PARTY)


def _verify(authenticator, registration, assertion, *, stored=0, rp=RELYING_PARTY):
    return verify_assertion(
        parse_assertion(assertion),
        rp=rp,
        challenge=CHALLENGE,
        public_key=registration.public_key,
        algorithm=registration.algorithm,
        stored_sign_count=stored,
        allowed_credentials=[authenticator.credential_id],
    )


@pytest.mark.parametrize("algorithm", [ES256, EDDSA, RS256])
def test_a_registered_authenticator_proves_a_challenge(algorithm):
    authenticator = FakeAuthenticator(algorithm)
    registration = _enrol(authenticator)
    assert registration.algorithm == algorithm
    assert registration.credential_id == authenticator.credential_id
    verified = _verify(
        authenticator, registration, authenticator.assertion(b64url_encode(CHALLENGE))
    )
    assert verified.sign_count == 1
    assert verified.user_verified is True


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"origin": "https://evil.test"}, "origin"),
        ({"rp_id": "evil.test"}, "relying party"),
        ({"flags": 0x01}, "not verified"),
        ({"flags": 0x04}, "not present"),
        ({"kind": "webauthn.create"}, "type"),
    ],
)
def test_assertions_outside_the_ceremony_are_refused(change, message):
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    assertion = authenticator.assertion(b64url_encode(CHALLENGE), **change)
    with pytest.raises(WebAuthnError, match=message):
        _verify(authenticator, registration, assertion)


def test_an_assertion_over_another_challenge_is_refused():
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    assertion = authenticator.assertion(b64url_encode(os.urandom(32)))
    with pytest.raises(WebAuthnError, match="another challenge"):
        _verify(authenticator, registration, assertion)


def test_a_counter_that_does_not_advance_is_refused():
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    assertion = authenticator.assertion(b64url_encode(CHALLENGE))
    with pytest.raises(WebAuthnError, match="counter"):
        _verify(authenticator, registration, assertion, stored=1)


def test_a_signature_by_another_key_is_refused():
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    impostor = FakeAuthenticator()
    impostor.credential_id = authenticator.credential_id
    with pytest.raises(WebAuthnError, match="does not verify"):
        _verify(authenticator, registration, impostor.assertion(b64url_encode(CHALLENGE)))


def test_a_credential_outside_the_allow_list_is_refused():
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    other = FakeAuthenticator()
    with pytest.raises(WebAuthnError, match="not allowed"):
        _verify(authenticator, registration, other.assertion(b64url_encode(CHALLENGE)))


def test_user_verification_can_be_relaxed_only_by_configuration():
    relaxed = RelyingParty(RP_ID, frozenset({ORIGIN}), require_user_verification=False)
    authenticator = FakeAuthenticator()
    registration = _enrol(authenticator)
    assertion = authenticator.assertion(b64url_encode(CHALLENGE), flags=0x01)
    assert _verify(authenticator, registration, assertion, rp=relaxed).user_verified is False


def test_only_attestation_none_is_accepted():
    with pytest.raises(WebAuthnError, match="attestation format"):
        parse_registration(FakeAuthenticator().registration(fmt="packed"), RELYING_PARTY)


@pytest.mark.parametrize(
    ("key", "message"),
    [
        ({"rsa_bits": 1024}, "at least 2048 bits"),
        ({"rsa_bits": 2047}, "at least 2048 bits"),
        ({"rsa_bits": 1024, "modulus_padding": 128}, "leading zeros"),
        ({"rsa_bits": 2040, "modulus_padding": 1}, "leading zeros"),
        ({"rsa_bits": 2048, "modulus_padding": 1}, "leading zeros"),
        ({"rsa_bits": 2048, "exponent_padding": 1}, "leading zeros"),
    ],
)
def test_short_or_padded_rsa_keys_cannot_be_registered(key, message):
    with pytest.raises(WebAuthnError, match=message):
        _enrol(FakeAuthenticator(RS256, **key))


def test_a_registration_whose_id_differs_from_its_credential_is_refused():
    registration = FakeAuthenticator().registration()
    registration["id"] = b64url_encode(os.urandom(32))
    with pytest.raises(WebAuthnError, match="does not match"):
        parse_registration(registration, RELYING_PARTY)


@pytest.mark.parametrize(
    "credential",
    [
        None,
        {},
        {"id": "", "response": {}},
        {"id": "AAAA", "response": "x"},
        {"id": "AAAA", "type": "password", "response": {}},
        {"id": "AAAA", "response": {"clientDataJSON": "!!", "authenticatorData": "AA"}},
    ],
)
def test_malformed_assertions_are_refused(credential):
    with pytest.raises(WebAuthnError):
        parse_assertion(credential)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x5f",
        b"\x9f\xff",
        b"\xc0\x00",
        b"\xa2\x01\x01\x01\x02",
        b"\x43ab",
        b"\x01\x02",
        b"\x81" * 20 + b"\x01",
    ],
)
def test_the_cbor_decoder_refuses_what_webauthn_never_sends(payload):
    with pytest.raises(cbor.CBORError):
        cbor.decode(payload)


def test_cbor_round_trips_the_values_webauthn_uses():
    value = {"fmt": "none", "attStmt": {}, 1: -7, -2: b"\x00" * 32, "ok": [True, False, None]}
    assert cbor.decode(cbor.encode(value)) == value
