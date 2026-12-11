#!/usr/bin/env python3
# =============================================================================
# Location: protocol/earshot_protocol/enrollment.py
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: Enrollment token encoding and console certificate pinning.
#
#          An enrollment token is one string the operator copies from the
#          console and pastes into the sensor. It carries the console URL, the
#          SHA-256 of the console CA certificate, a token id and a single use
#          secret. The CA hash is what makes first contact safe. The sensor has
#          no trust in the console before enrolling, so it pins the CA named in
#          the token and refuses any server certificate that does not chain to
#          it. An attacker who can intercept the enrollment request still cannot
#          present a certificate under that CA, and so cannot capture the token
#          secret or hand the sensor a forged identity.
#
#          Standard library only, so the sensor can parse a token before its
#          dependencies are installed.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and
#             non-infringement. In no event shall the authors or copyright
#             holders be liable for any claim, damages, or other liability,
#             whether in an action of contract, tort, or otherwise, arising
#             from, out of, or in connection with the software or the use or
#             other dealings in the software.
#
# =============================================================================

"""Enrollment token format and CA fingerprint helpers."""

import base64
import hashlib
import hmac
import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

TOKEN_PREFIX = "earshot1."

# 32 bytes of secret is far beyond brute force within any token lifetime. The
# console stores only a hash of it.
SECRET_BYTES = 32

DEFAULT_TOKEN_TTL_S = 24 * 3600

_TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class TokenError(ValueError):
    """Raised for any malformed, expired or unsafe enrollment token."""


@dataclass(frozen=True)
class EnrollmentToken:
    console_url: str
    ca_sha256: str
    token_id: str
    secret: str
    expires_at: int

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at

    def encode(self) -> str:
        body = json.dumps(
            {"u": self.console_url, "h": self.ca_sha256, "i": self.token_id,
             "s": self.secret, "x": int(self.expires_at)},
            separators=(",", ":"), sort_keys=True,
        ).encode("utf-8")
        return TOKEN_PREFIX + base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")


def _validate_url(url: str) -> str:
    parsed = urlparse(url)
    # HTTPS only. A token naming a plain HTTP console would send the secret in
    # the clear and the CA pin would protect nothing.
    if parsed.scheme != "https" or not parsed.hostname:
        raise TokenError("console URL must be https with a hostname")
    if parsed.username or parsed.password:
        raise TokenError("console URL must not carry credentials")
    return url.rstrip("/")


def issue_token(console_url: str, ca_pem: str, token_id: Optional[str] = None,
                ttl_s: int = DEFAULT_TOKEN_TTL_S) -> EnrollmentToken:
    """Create a new token. Called on the console when an operator adds a sensor."""
    return EnrollmentToken(
        console_url=_validate_url(console_url),
        ca_sha256=ca_fingerprint(ca_pem),
        token_id=token_id or secrets.token_urlsafe(12),
        secret=secrets.token_urlsafe(SECRET_BYTES),
        expires_at=int(time.time()) + int(ttl_s),
    )


def decode_token(text: str, allow_expired: bool = False) -> EnrollmentToken:
    """Parse and validate a pasted token. Called on the sensor."""
    text = (text or "").strip()
    if not text.startswith(TOKEN_PREFIX):
        raise TokenError("not an Earshot enrollment token")
    payload = text[len(TOKEN_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenError("token is corrupt, copy it again from the console") from exc

    try:
        token = EnrollmentToken(
            console_url=_validate_url(str(body["u"])),
            ca_sha256=str(body["h"]).lower(),
            token_id=str(body["i"]),
            secret=str(body["s"]),
            expires_at=int(body["x"]),
        )
    except KeyError as exc:
        raise TokenError("token is missing field {0}".format(exc)) from exc

    if not _SHA256_RE.match(token.ca_sha256):
        raise TokenError("token CA hash is not a SHA-256 hex digest")
    if not _TOKEN_ID_RE.match(token.token_id):
        raise TokenError("token id is malformed")
    if len(token.secret) < 32:
        raise TokenError("token secret is too short")
    if token.expired and not allow_expired:
        raise TokenError("token expired, issue a new one from the console")
    return token


def ca_fingerprint(ca_pem: str) -> str:
    """SHA-256 over the DER encoding of the first certificate in a PEM bundle."""
    match = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
                      ca_pem or "", re.DOTALL)
    if match is None:
        raise ValueError("no PEM certificate found")
    der = ssl.PEM_cert_to_DER_cert(match.group(0))
    return hashlib.sha256(der).hexdigest()


def ca_matches(ca_pem: str, expected_sha256: str) -> bool:
    """Constant time comparison of a CA certificate against a pinned hash."""
    return hmac.compare_digest(ca_fingerprint(ca_pem), expected_sha256.lower())


def hash_secret(secret: str) -> str:
    """What the console stores in place of the token secret."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def verify_secret(secret: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_secret(secret), stored_hash)
