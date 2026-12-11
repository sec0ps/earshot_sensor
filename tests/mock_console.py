#!/usr/bin/env python3
# =============================================================================
# Location: tests/mock_console.py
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
# Purpose: A minimal Earshot console implementing the sensor side of protocol
#          1.0, for integration tests and for developing the sensor without the
#          real console. It runs its own CA, issues enrollment tokens, signs
#          client certificates and serves every sensor route on one TLS
#          listener with client certificates optional, exactly as the protocol
#          specifies for nginx in front of the real console.
#
#          Standard library HTTP server plus cryptography. Not for production.
#
# =============================================================================

"""In-process mock console for sensor integration tests."""

import datetime as dt
import gzip
import ipaddress
import json
import ssl
import threading
import uuid
from email.parser import BytesParser
from email.policy import default as email_policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from earshot_protocol import enrollment, routes
from earshot_protocol.models import (
    ArtifactAck, ArtifactMeta, CommandResult, EnrollRequest, EnrollResponse, EventBatch,
    EventBatchAck, Heartbeat, HeartbeatAck, Problem, RenewRequest, RenewResponse, SensorConfig,
)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class MockConsole:
    def __init__(self, workdir: Path, host: str = "localhost", cert_days: int = 90):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.host = host
        self.cert_days = cert_days
        now = dt.datetime.now(dt.timezone.utc)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca_cert = (x509.CertificateBuilder().subject_name(_name("Earshot Mock CA"))
                        .issuer_name(_name("Earshot Mock CA")).public_key(self.ca_key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(now - dt.timedelta(minutes=5))
                        .not_valid_after(now + dt.timedelta(days=3650))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                        .add_extension(x509.KeyUsage(
                            digital_signature=False, content_commitment=False, key_encipherment=False,
                            data_encipherment=False, key_agreement=False, key_cert_sign=True,
                            crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                        .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                            self.ca_key.public_key()), critical=False)
                        .sign(self.ca_key, hashes.SHA256()))
        # Python 3.13 verifies with VERIFY_X509_STRICT, which requires the
        # authority and subject key identifier extensions on every certificate.
        # The real console CA has to issue them too.
        self._aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key())
        server_key = ec.generate_private_key(ec.SECP256R1())
        server_cert = (x509.CertificateBuilder().subject_name(_name(host))
                       .issuer_name(self.ca_cert.subject).public_key(server_key.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(now - dt.timedelta(minutes=5))
                       .not_valid_after(now + dt.timedelta(days=365))
                       .add_extension(x509.SubjectAlternativeName(
                           [x509.DNSName(host), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
                       .add_extension(self._aki, critical=False)
                       .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
                                      critical=False)
                       .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
                                      critical=False)
                       .sign(self.ca_key, hashes.SHA256()))
        self.ca_pem = _pem(self.ca_cert)
        (self.workdir / "ca.pem").write_text(self.ca_pem)
        (self.workdir / "server.pem").write_text(_pem(server_cert))
        (self.workdir / "server.key").write_bytes(server_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))

        self.lock = threading.Lock()
        self.tokens: Dict[str, str] = {}
        self.sensors: Dict[str, Dict] = {}
        self.revoked: set = set()
        self.events: Dict[str, Dict] = {}
        self.batches: List[EventBatch] = []
        self.heartbeats: List[Heartbeat] = []
        self.configs: Dict[int, SensorConfig] = {}
        self.desired_version = 0
        self.pending_commands: List = []
        self.results: List[CommandResult] = []
        self.artifacts: List[Dict] = []
        self.renewals = 0
        self.renew_after: Optional[dt.datetime] = None
        self.reject_seqs: set = set()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(str(self.workdir / "server.pem"), str(self.workdir / "server.key"))
        context.load_verify_locations(cadata=self.ca_pem)
        context.verify_mode = ssl.CERT_OPTIONAL
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = "https://{0}:{1}".format(host, self.port)
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "MockConsole":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # -- operator actions ----------------------------------------------------

    def issue_token(self, ttl_s: int = 3600) -> str:
        token = enrollment.issue_token(self.url, self.ca_pem, ttl_s=ttl_s)
        self.tokens[token.token_id] = enrollment.hash_secret(token.secret)
        return token.encode()

    def push_config(self, config: SensorConfig) -> None:
        with self.lock:
            self.configs[config.version] = config
            self.desired_version = config.version

    def queue_command(self, command) -> None:
        with self.lock:
            self.pending_commands.append(command)

    def sign(self, csr_pem: str, sensor_id: str) -> x509.Certificate:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        if not csr.is_signature_valid:
            raise ValueError("CSR signature invalid")
        now = dt.datetime.now(dt.timezone.utc)
        return (x509.CertificateBuilder().subject_name(_name(sensor_id))
                .issuer_name(self.ca_cert.subject).public_key(csr.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(days=self.cert_days))
                .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(self._aki, critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
                .sign(self.ca_key, hashes.SHA256()))

    # -- HTTP ----------------------------------------------------------------

    def _handler(self):
        console = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status: int, body=None, content_type="application/json"):
                data = b""
                if body is not None:
                    data = (body.model_dump_json() if hasattr(body, "model_dump_json")
                            else body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _problem(self, status: int, title: str, detail: str = ""):
                self._reply(status, Problem(title=title, status=status, detail=detail))

            def _body(self) -> bytes:
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                return data

            def _sensor_id(self) -> Optional[str]:
                cert = self.connection.getpeercert()
                if not cert:
                    return None
                for rdn in cert.get("subject", ()):
                    for key, value in rdn:
                        if key == "commonName":
                            return value
                return None

            def _authorized(self) -> Optional[str]:
                sensor_id = self._sensor_id()
                if sensor_id is None:
                    self._problem(401, "client certificate required")
                    return None
                if sensor_id in console.revoked or sensor_id not in console.sensors:
                    self._problem(403, "sensor revoked")
                    return None
                return sensor_id

            def do_GET(self):
                if self.path == routes.CA_CERT:
                    return self._reply(200, console.ca_pem, "application/x-pem-file")
                sensor_id = self._authorized()
                if sensor_id is None:
                    return
                prefix = routes.API_PREFIX + "/sensor/config/"
                if self.path.startswith(prefix):
                    version = int(self.path[len(prefix):])
                    config = console.configs.get(version)
                    if config is None:
                        return self._problem(404, "no such configuration")
                    return self._reply(200, config)
                self._problem(404, "not found")

            def do_POST(self):
                if self.path == routes.ENROLL:
                    return self._enroll()
                sensor_id = self._authorized()
                if sensor_id is None:
                    return
                if self.path == routes.HEARTBEAT:
                    hb = Heartbeat.model_validate_json(self._body())
                    with console.lock:
                        console.heartbeats.append(hb)
                        commands, console.pending_commands = console.pending_commands, []
                    return self._reply(200, HeartbeatAck(
                        desired_config_version=console.desired_version, heartbeat_interval_s=10,
                        renew_after=console.renew_after, commands=commands))
                if self.path == routes.EVENTS:
                    raw = self._body()
                    batch = EventBatch.model_validate_json(raw)
                    accepted = duplicates = 0
                    rejected = []
                    with console.lock:
                        console.batches.append(batch)
                        for event in batch.events:
                            if event.seq in console.reject_seqs:
                                rejected.append({"event_id": str(event.event_id), "seq": event.seq,
                                                 "error": "test rejection"})
                                continue
                            key = str(event.event_id)
                            if key in console.events:
                                duplicates += 1
                            else:
                                console.events[key] = event.model_dump(mode="json")
                                accepted += 1
                    return self._reply(200, EventBatchAck(
                        batch_id=batch.batch_id, accepted=accepted, duplicates=duplicates,
                        rejected=rejected, ack_seq=max(e.seq for e in batch.events)))
                if self.path == routes.RENEW:
                    request = RenewRequest.model_validate_json(self._body())
                    cert = console.sign(request.csr_pem, sensor_id)
                    console.renewals += 1
                    console.renew_after = None
                    return self._reply(200, RenewResponse(
                        client_cert_pem=_pem(cert), ca_chain_pem=console.ca_pem,
                        cert_not_after=cert.not_valid_after_utc))
                if self.path.startswith(routes.API_PREFIX + "/sensor/commands/"):
                    result = CommandResult.model_validate_json(self._body())
                    with console.lock:
                        console.results.append(result)
                    return self._reply(204)
                if self.path == routes.ARTIFACTS:
                    raw = self._body()
                    message = BytesParser(policy=email_policy).parsebytes(
                        b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + raw)
                    parts = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True)
                             for p in message.iter_parts()}
                    meta = ArtifactMeta.model_validate_json(parts["meta"])
                    import hashlib
                    ok = hashlib.sha256(parts["file"]).hexdigest() == meta.sha256
                    with console.lock:
                        console.artifacts.append({"meta": meta, "size": len(parts["file"]), "ok": ok,
                                                  "data": parts["file"]})
                    return self._reply(200, ArtifactAck(artifact_id=meta.artifact_id, stored=ok))
                self._problem(404, "not found")

            def _enroll(self):
                request = EnrollRequest.model_validate_json(self._body())
                stored = console.tokens.pop(request.token_id, None)
                if stored is None or not enrollment.verify_secret(request.token_secret, stored):
                    return self._problem(401, "invalid or used token")
                sensor_id = str(uuid.uuid4())
                cert = console.sign(request.csr_pem, sensor_id)
                console.sensors[sensor_id] = {"hostname": request.hostname,
                                              "hardware": request.hardware.model_dump()}
                self._reply(200, EnrollResponse(
                    sensor_id=sensor_id, site_id=uuid.uuid4(), client_cert_pem=_pem(cert),
                    ca_chain_pem=console.ca_pem, cert_not_after=cert.not_valid_after_utc,
                    sensor_api_url=console.url, heartbeat_interval_s=10,
                    desired_config_version=console.desired_version))

        return Handler
