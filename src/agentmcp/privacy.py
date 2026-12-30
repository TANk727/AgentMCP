"""Keep passwords, keys and source code out of our records and answers.

Two things happen here, in this order:
1. Code is given a fingerprint, so two versions can be compared without keeping
   the code itself.
2. Passwords and keys are replaced by "<hidden>" in everything people can see.
"""

import hashlib
import hmac
from dataclasses import replace

from agentmcp.models import Finding

HIDDEN = "<hidden>"


def fingerprint(text: str, key: bytes) -> str:
    """The same text always gives the same result, but it cannot be read back.

    The key is random and different on every computer. Without it, someone could
    find a weak password by fingerprinting a list of common ones.
    """
    return hmac.new(key, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[
        :16
    ]


def line_fingerprints(text: str, key: bytes) -> list[str]:
    return [fingerprint(line, key) for line in text.split("\n")]


def protect(
    findings: list[Finding], secrets: dict[Finding, str], key: bytes
) -> list[Finding]:
    """Add fingerprints, then hide every known secret in every finding.

    All secrets are hidden in all findings, because one scanner may show a line
    in which another scanner found a password.
    """
    values = set()
    for secret in secrets.values():
        secret = _same_line_endings(secret)
        values.add(secret)
        # Part of a long key can appear alone, so hide each of its lines too.
        if "\n" in secret:
            values |= {line for line in secret.split("\n") if len(line) >= 16}
    values.discard("")
    longest_first = sorted(values, key=lambda value: (-len(value), value))

    protected = []
    for finding in findings:
        code = finding.code
        own = _same_line_endings(secrets.get(finding, ""))
        if own and own not in code:
            # The secret is written another way, such as in base64, so we cannot
            # point to it. Hide the whole statement.
            code = HIDDEN
        protected.append(
            replace(
                finding,
                # Spacing and indentation do not count as a change.
                code_id=fingerprint(" ".join(finding.code.split()), key),
                code=_hide(code, longest_first),
                message=_hide(finding.message, longest_first),
            )
        )
    return protected


def _hide(text: str, values: list[str]) -> str:
    for value in values:
        if len(value) >= 4:
            text = text.replace(value, HIDDEN)
        else:
            # Hiding every "a" would ruin the text, so look for the quotes too.
            for quote in "'\"":
                text = text.replace(f"{quote}{value}{quote}", f"{quote}{HIDDEN}{quote}")
    return text


def _same_line_endings(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")
