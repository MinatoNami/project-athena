from __future__ import annotations

import pytest

from athena_executor import credentials
from athena_executor.credentials import (
    FORGE_TOKEN,
    CredentialUnavailable,
    FileCredentialStore,
    load_credential,
    set_credential_store,
)
from athena_executor.egress import EgressFailed, EgressRefused, PinnedHttps


def test_the_file_store_reads_the_forge_token(tmp_path):
    secret = tmp_path / "forge_token"
    secret.write_text("ghp_example\n")
    store = FileCredentialStore({"ATHENA_EXECUTOR_FORGE_TOKEN_FILE": str(secret)})
    assert store.load_credential(FORGE_TOKEN) == "ghp_example"


@pytest.mark.parametrize("content", ["", "two\nlines", "has space"])
def test_the_file_store_refuses_malformed_tokens(tmp_path, content):
    secret = tmp_path / "forge_token"
    secret.write_text(content)
    store = FileCredentialStore({"ATHENA_EXECUTOR_FORGE_TOKEN_FILE": str(secret)})
    with pytest.raises(CredentialUnavailable):
        store.load_credential(FORGE_TOKEN)


def test_the_file_store_names_only_known_credentials(tmp_path):
    store = FileCredentialStore({"ATHENA_EXECUTOR_FORGE_TOKEN_FILE": str(tmp_path / "missing")})
    with pytest.raises(CredentialUnavailable, match="no credential named"):
        store.load_credential("database")
    with pytest.raises(CredentialUnavailable, match="unreadable"):
        store.load_credential(FORGE_TOKEN)
    with pytest.raises(CredentialUnavailable, match="not set"):
        FileCredentialStore({}).load_credential(FORGE_TOKEN)


def test_the_store_can_be_swapped():
    class Sealed:
        def load_credential(self, name: str) -> str:
            return f"sealed:{name}"

    try:
        set_credential_store(Sealed())
        assert load_credential(FORGE_TOKEN) == "sealed:forge_token"
    finally:
        set_credential_store(None)
    assert isinstance(credentials._store, FileCredentialStore)


class _Never:
    def __call__(self, *args):
        raise AssertionError("no connection may be made")


@pytest.mark.parametrize(
    ("addresses", "error"),
    [(["10.0.0.5"], EgressRefused), (["169.254.169.254"], EgressRefused), ([], EgressFailed)],
)
def test_pinned_https_refuses_private_addresses(addresses, error):
    http = PinnedHttps({"api.github.com"}, resolver=lambda h, p: addresses, connector=_Never())
    with pytest.raises(error):
        http.request("GET", "https://api.github.com/x", body=None, headers={})


def test_pinned_https_refuses_redirects_and_credentials_in_urls():
    class Reply:
        status = 302

        def read(self, n):
            return b""

    class Connection:
        def request(self, *a, **k):
            return None

        def getresponse(self):
            return Reply()

        def close(self):
            return None

    http = PinnedHttps(
        {"api.github.com"},
        resolver=lambda h, p: ["140.82.112.5"],
        connector=lambda *a: Connection(),
    )
    with pytest.raises(EgressRefused, match="redirects"):
        http.request("GET", "https://api.github.com/x", body=None, headers={})
    with pytest.raises(EgressRefused, match="credentials"):
        http.request("GET", "https://u:p@api.github.com/x", body=None, headers={})
