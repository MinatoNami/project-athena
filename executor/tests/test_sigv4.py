from __future__ import annotations

from datetime import UTC, datetime

from athena_executor.sigv4 import AwsKey, sign, signing_key

KEY = AwsKey("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
WHEN = datetime(2015, 8, 30, 12, 36, 0, tzinfo=UTC)


def suite(method: str, query: dict[str, str] | None = None) -> str:
    return sign(
        key=KEY,
        method=method,
        host="example.amazonaws.com",
        path="/",
        query=query,
        headers={},
        body=b"",
        region="us-east-1",
        service="service",
        now=WHEN,
    ).signature


def test_get_vanilla_matches_the_aws_test_suite():
    assert suite("GET") == "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"


def test_post_vanilla_matches_the_aws_test_suite():
    assert suite("POST") == "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"


def test_query_parameters_are_sorted_as_in_the_aws_test_suite():
    signature = suite("GET", {"Param2": "value2", "Param1": "value1"})
    assert signature == "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"


def test_iam_list_users_example_from_the_aws_documentation():
    signed = sign(
        key=KEY,
        method="GET",
        host="iam.amazonaws.com",
        path="/",
        query={"Action": "ListUsers", "Version": "2010-05-08"},
        headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
        body=b"",
        region="us-east-1",
        service="iam",
        now=WHEN,
    )
    key = signing_key(KEY.secret_access_key, "20150830", "us-east-1", "iam")
    assert key.hex() == "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
    assert signed.signature == "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    assert signed.headers["authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    )


def test_a_session_token_is_signed():
    signed = sign(
        key=AwsKey("AKIDEXAMPLE", "secret", "token-value"),
        method="POST",
        host="sts.amazonaws.com",
        path="/",
        query=None,
        headers={},
        body=b"Action=GetCallerIdentity&Version=2011-06-15",
        region="us-east-1",
        service="sts",
        now=WHEN,
    )
    assert "x-amz-security-token" in signed.headers["authorization"]
    assert signed.headers["x-amz-security-token"] == "token-value"


def test_the_secret_never_appears_in_repr():
    assert "EXAMPLEKEY" not in repr(KEY)
    assert "EXAMPLEKEY" not in str(KEY)
