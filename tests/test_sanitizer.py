import json
import time

import pytest

from mcp_k8s_safe_triage.sanitizer import scrub, scrub_text

# Split so secret scanners don't flag this file.
AWS_ID = "AKIA" + "IOSFODNN7EXAMPLE"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
PEM = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIhunter2\nabcd\n-----END RSA PRIVATE " + "KEY-----"


@pytest.mark.parametrize(
    "text,secret",
    [
        (f"using key {AWS_ID} now", AWS_ID),
        (f"using key {AWS_ID.replace('AKIA', 'ASIA')} now", "IOSFODNN7"),
        (f"auth {JWT} rejected", "eyJ"),
        ("password=hunter2", "hunter2"),
        ("DB_PASSWORD: hunter2", "hunter2"),
        ("aws_secret_access_key = hunter2/abc+def", "hunter2"),
        ('{"password": "hunter2"}', "hunter2"),
        ('{"password": "two words hunter2"}', "hunter2"),
        ('{"password": "a\\"hunter2"}', "hunter2"),
        (json.dumps({"log": '{"clientSecret":"hunter2"}'}), "hunter2"),
        ("api-key='hunter2'", "hunter2"),
        ("GET /cb?access_token=hunter2&x=1", "hunter2"),
        ("Authorization: Bearer hunter2hunter2", "hunter2"),
        ("Authorization: Basic aHVudGVyMjpodW50ZXIy", "aHVudGVy"),
        ("postgres://app:hunter2@db:5432/orders", "hunter2"),
        ("postgres://app:p@hunter2@db:5432/orders", "hunter2"),
        ("redis://:hunter2@cache:6379", "hunter2"),
        ("token ghp_" + "a1" * 18, "a1a1"),
        ("slack xoxb-" + "123456789012-abc", "123456789012"),
        (f"loaded {PEM} ok", "hunter2"),
        (PEM[:50], "MIIhunter2"),
        (PEM[40:], "abcd"),
        ("login failed for jane.doe@example.com", "jane.doe"),
    ],
)
def test_redacts(text, secret):
    assert secret in text or secret == "MIIhunter2"
    assert secret not in scrub_text(text)


@pytest.mark.parametrize(
    "text",
    [
        'secret "db-credentials" not found',
        "couldn't find key password in Secret default/db",
        "FATAL: cannot resolve database host orders-db.defualt.svc.cluster.local: no such host",
        "connected to postgres://db:5432/orders",
        'Failed to pull image "registry.example.com/app@sha256:abc123": not found',
        "0/3 nodes are available: 3 Insufficient memory.",
        "tokens: 500, max_tokens: 1000",
    ],
)
def test_leaves_diagnostic_text_alone(text):
    assert scrub_text(text) == text


def test_keeps_context_around_a_secret():
    assert scrub_text("connect postgres://app:x@db:5432/orders failed") == (
        "connect postgres://[CREDENTIALS]@db:5432/orders failed"
    )
    assert scrub_text('{"password": "x", "host": "db"}') == '{"password": [REDACTED], "host": "db"}'


def test_scrubs_nested_values():
    assert scrub({"a": [{"b": "password=x"}], "n": 3, "z": None}) == {
        "a": [{"b": "password=[REDACTED]"}],
        "n": 3,
        "z": None,
    }
    assert scrub_text(None) == ""


@pytest.mark.parametrize(
    "chunk", ["a", "password", "a.", "a@", "eyJ", "=", "x://", "-----BEGIN PRIVATE KEY-----", '\\"']
)
def test_hostile_input_is_not_slow(chunk):
    text = (chunk * 20_000)[:20_000]
    start = time.perf_counter()
    scrub_text(text)
    assert time.perf_counter() - start < 2
