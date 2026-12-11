#!/usr/bin/env python3
# =============================================================================
# Location: earshot/managed/identity.py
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
# Purpose: Sensor identity and enrollment.
#
#          The private key is generated here and never leaves the sensor. It is
#          written with mode 0600 into the managed directory, which is itself
#          0700. Enrollment fetches the console CA certificate over an
#          unverified connection, then refuses to continue unless its SHA-256
#          matches the hash carried in the enrollment token. From that point the
#          pinned CA is the only trust anchor for every connection to the
#          console, and the system trust store plays no part.
#
# =============================================================================

"""Key generation, CSR, CA pinning, enrollment, renewal and unenrollment."""

import json
import logging
import os
import socket
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from earshot_protocol import enrollment, routes
from earshot_protocol.models import (
    EnrollRequest, EnrollResponse, HardwareInfo, Problem, RenewRequest, RenewResponse,
    SoftwareInfo,
)

LOG = logging.getLogger(__name__)

REQUEST_TIMEOUT_S = 20.0


class EnrollmentError(Exception):
    pass


@dataclass
class Identity:
    sensor_id: str
    site_id: str
    sensor_api_url: str
    cert_not_after: str
    heartbeat_interval_s: int
    desired_config_version: int
    key_path: Path
    cert_path: Path
    ca_path: Path

    @property
    def not_after(self) -> datetime:
        return datetime.fromisoformat(self.cert_not_after)


class IdentityStore:
    """Files under the managed directory."""

    def __init__(self, managed_dir: Path):
        self.dir = Path(managed_dir)
        self.key = self.dir / "client.key"
        self.cert = self.dir / "client.crt"
        self.ca = self.dir / "ca.pem"
        self.state = self.dir / "identity.json"
        self.config = self.dir / "active_config.json"

    @property
    def enrolled(self) -> bool:
        return self.state.exists() and self.key.exists() and self.cert.exists() and self.ca.exists()

    def load(self) -> Optional[Identity]:
        if not self.enrolled:
            return None
        data = json.loads(self.state.read_text(encoding="utf-8"))
        return Identity(key_path=self.key, cert_path=self.cert, ca_path=self.ca, **data)

    def save(self, response: EnrollResponse) -> Identity:
        data = {
            "sensor_id": str(response.sensor_id),
            "site_id": str(response.site_id),
            "sensor_api_url": response.sensor_api_url.rstrip("/"),
            "cert_not_after": response.cert_not_after.isoformat(),
            "heartbeat_interval_s": response.heartbeat_interval_s,
            "desired_config_version": response.desired_config_version,
        }
        _write_private(self.cert, response.client_cert_pem.encode("utf-8"), 0o644)
        _write_private(self.state, json.dumps(data, indent=2).encode("utf-8"), 0o600)
        return self.load()

    def update_cert(self, cert_pem: str, not_after: datetime) -> None:
        _write_private(self.cert, cert_pem.encode("utf-8"), 0o644)
        data = json.loads(self.state.read_text(encoding="utf-8"))
        data["cert_not_after"] = not_after.isoformat()
        _write_private(self.state, json.dumps(data, indent=2).encode("utf-8"), 0o600)

    def wipe(self) -> None:
        for path in (self.key, self.cert, self.state, self.config, Path(str(self.key) + ".new")):
            try:
                if path.exists():
                    # Overwrite the key before unlinking. Not a guarantee on
                    # flash storage, but it removes the trivial recovery case.
                    if path.name.startswith("client.key"):
                        path.write_bytes(os.urandom(max(64, path.stat().st_size)))
                    path.unlink()
            except OSError as exc:
                LOG.warning("could not remove %s: %s", path, exc)


def _write_private(path: Path, data: bytes, mode: int) -> None:
    tmp = Path(str(path) + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(str(tmp), mode)
    os.replace(tmp, path)


def generate_key(path: Path) -> ec.EllipticCurvePrivateKey:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    _write_private(path, pem, 0o600)
    return key


def load_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def build_csr(key, common_name: str) -> str:
    """The console sets the certificate subject to the sensor UUID. The CN here
    is the hostname, for the operator's benefit while the request is pending."""
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64])]))
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def cert_not_after(cert_pem: str) -> datetime:
    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    return cert.not_valid_after_utc


def _problem(response: requests.Response) -> str:
    try:
        problem = Problem.model_validate(response.json())
        return "{0} {1}: {2}".format(problem.status, problem.title, problem.detail)
    except Exception:
        return "HTTP {0}: {1}".format(response.status_code, response.text[:300])


def fetch_pinned_ca(console_url: str, expected_sha256: str) -> str:
    """Download the console CA and accept it only if it matches the pinned hash.

    The download itself is unverified, because nothing is trusted yet. That is
    safe because the result is discarded unless its hash matches the value the
    operator copied out of the console.
    """
    url = console_url.rstrip("/") + routes.CA_CERT
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            response = requests.get(url, verify=False, timeout=REQUEST_TIMEOUT_S)
        except requests.RequestException as exc:
            raise EnrollmentError("could not reach {0}: {1}".format(url, exc)) from exc
    if response.status_code != 200:
        raise EnrollmentError("CA download failed, {0}".format(_problem(response)))
    ca_pem = response.text
    try:
        matches = enrollment.ca_matches(ca_pem, expected_sha256)
    except ValueError as exc:
        raise EnrollmentError("console returned no CA certificate") from exc
    if not matches:
        raise EnrollmentError(
            "console CA does not match the hash in the token. Either the token is for a "
            "different console or the connection is being intercepted. Enrollment stopped.")
    return ca_pem


def enroll(token_text: str, ids: IdentityStore, hardware: HardwareInfo,
           software: SoftwareInfo, hostname: Optional[str] = None) -> Identity:
    token = enrollment.decode_token(token_text)
    ca_pem = fetch_pinned_ca(token.console_url, token.ca_sha256)
    ids.dir.mkdir(parents=True, exist_ok=True)
    _write_private(ids.ca, ca_pem.encode("ascii"), 0o644)

    key = generate_key(ids.key)
    host = hostname or socket.gethostname()
    request = EnrollRequest(token_id=token.token_id, token_secret=token.secret,
                            csr_pem=build_csr(key, host), hostname=host,
                            hardware=hardware, software=software)
    try:
        response = requests.post(
            token.console_url + routes.ENROLL, data=request.model_dump_json(),
            headers={"Content-Type": "application/json",
                     routes.HEADER_PROTOCOL: software.protocol_version,
                     routes.HEADER_SENSOR_VERSION: software.sensor_version},
            verify=str(ids.ca), timeout=REQUEST_TIMEOUT_S)
    except requests.exceptions.SSLError as exc:
        ids.wipe()
        raise EnrollmentError("TLS verification against the pinned CA failed: {0}".format(exc)) from exc
    except requests.RequestException as exc:
        ids.wipe()
        raise EnrollmentError("enrollment request failed: {0}".format(exc)) from exc
    if response.status_code != 200:
        ids.wipe()
        raise EnrollmentError("console refused enrollment, {0}".format(_problem(response)))
    result = EnrollResponse.model_validate(response.json())
    identity = ids.save(result)
    LOG.info("enrolled as sensor %s in site %s, certificate valid until %s",
             identity.sensor_id, identity.site_id, identity.cert_not_after)
    return identity


def renew(session: requests.Session, identity: Identity, ids: IdentityStore) -> Identity:
    """Rotate the key and certificate over the existing mTLS session.

    The new key is written beside the old one and only swapped in once the
    console has returned a certificate for it, so a failed renewal leaves the
    sensor with a working identity.
    """
    staged = Path(str(ids.key) + ".new")
    key = generate_key(staged)
    body = RenewRequest(csr_pem=build_csr(key, socket.gethostname()))
    response = session.post(identity.sensor_api_url + routes.RENEW, data=body.model_dump_json(),
                            timeout=REQUEST_TIMEOUT_S)
    if response.status_code != 200:
        staged.unlink(missing_ok=True)
        raise EnrollmentError("renewal refused, {0}".format(_problem(response)))
    result = RenewResponse.model_validate(response.json())
    os.replace(staged, ids.key)
    _write_private(ids.ca, result.ca_chain_pem.encode("ascii"), 0o644)
    ids.update_cert(result.client_cert_pem, result.cert_not_after)
    LOG.info("certificate renewed, valid until %s", result.cert_not_after.isoformat())
    return ids.load()
