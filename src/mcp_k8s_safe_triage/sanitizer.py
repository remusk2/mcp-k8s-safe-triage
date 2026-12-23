"""Best-effort redaction of credentials and email addresses in cluster output."""

import re
from typing import Any

# No leading wildcard: it is not needed to match DB_PASSWORD and makes long log lines quadratic.
_KEY = (
    r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credentials?)(?:[_-]?(?:id|key|value))?"
)

# Order matters: whole blocks and known formats first, then the generic key=value rule.
_PATTERNS = [
    # The end marker is optional because a log tail can cut a key in half.
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
        ),
        "[PRIVATE_KEY]",
    ),
    (re.compile(r"\A[A-Za-z0-9+/=\s]+-----END [A-Z ]*PRIVATE KEY-----"), "[PRIVATE_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS_KEY_ID]"),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*"), "[JWT]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})"), "[GITHUB_TOKEN]"),
    (re.compile(r"\bxox[a-z]-[A-Za-z0-9-]{10,}"), "[SLACK_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "[API_KEY]"),
    # The greedy match runs to the last @, so passwords that contain @ are covered too.
    (re.compile(r"(\b[a-z][a-z0-9+.-]{1,20}://)[^\s/'\"]*@", re.IGNORECASE), r"\1[CREDENTIALS]@"),
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE), r"\1 [TOKEN]"),
    (
        re.compile(
            rf"(?P<key>{_KEY})(?P<sep>\\?[\"']?\s*(?:=>|[:=])\s*)"
            # Quoted value, JSON-escaped quoted value, or a bare word. Already redacted values are skipped.
            r"(?!\[|Bearer |Basic )(?:\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|\\\".*?\\\"|[^\s\"',;&}]+)",
            re.IGNORECASE,
        ),
        r"\g<key>\g<sep>[REDACTED]",
    ),
    (re.compile(r"\b[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}\b"), "[EMAIL]"),
]


def scrub_text(text: str | None) -> str:
    if not text:
        return ""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def scrub(value: Any) -> Any:
    """Scrub every string in a nested structure."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value
