#!/usr/bin/env python3
# =============================================================================
# Location: earshot/alerts.py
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
# Purpose: Local alert output. Every alert goes to the log and to alerts.jsonl
#          in the data directory. When a syslog target is configured, alerts at
#          or above its minimum severity are also sent as CEF (Common Event
#          Format) so they reach a local SIEM even when the console link is
#          down. This runs in both standalone and managed mode.
#
# =============================================================================

"""Local alert log, JSON lines file and CEF syslog forwarding."""

import json
import logging
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Dict, Optional

from earshot_protocol.models import Severity, SyslogTarget

from . import SENSOR_VERSION
from .rules import severity_rank

LOG = logging.getLogger("earshot.alert")

CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}


def _cef_escape_header(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|")


def _cef_escape_ext(value) -> str:
    return (str(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", " ").replace("\n", " "))


def to_cef(alert: Dict, host: str) -> str:
    """One alert as a CEF 0 record."""
    signature = alert.get("rule_id") or alert.get("kind") or "emission"
    name = alert.get("message") or alert.get("kind") or "RF alert"
    extension = {
        "rt": int(alert["timestamp"] * 1000),
        "dvchost": host,
        "cfp1": round(alert.get("center_hz", 0.0) / 1e6, 6),
        "cfp1Label": "frequencyMHz",
        "cs1": alert.get("band", ""),
        "cs1Label": "band",
        "cs2": alert.get("rule_id", ""),
        "cs2Label": "ruleId",
        "cs3": alert.get("id", ""),
        "cs3Label": "emissionId",
        "cs4": alert.get("baseline", ""),
        "cs4Label": "baselineStatus",
        "msg": alert.get("detail", ""),
    }
    ext = " ".join("{0}={1}".format(k, _cef_escape_ext(v)) for k, v in extension.items() if v != "")
    return "CEF:0|Red Cell Security|Earshot|{0}|{1}|{2}|{3}|{4}".format(
        SENSOR_VERSION, _cef_escape_header(signature), _cef_escape_header(name),
        CEF_SEVERITY.get(alert.get("severity", "info"), 1), ext)


class SyslogForwarder:
    """Sends CEF over UDP, TCP or TCP with TLS, reconnecting as needed."""

    def __init__(self, target: SyslogTarget, host: str):
        self.target = target
        self.host = host
        self._sock = None
        self._lock = threading.Lock()

    def _connect(self):
        if self.target.transport == "udp":
            return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw = socket.create_connection((self.target.host, self.target.port), timeout=5.0)
        if self.target.transport == "tcp+tls":
            context = ssl.create_default_context()
            return context.wrap_socket(raw, server_hostname=self.target.host)
        return raw

    def send(self, alert: Dict) -> None:
        if severity_rank(Severity(alert["severity"])) < severity_rank(self.target.min_severity):
            return
        # RFC 5424 header with the CEF record as the message.
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(alert["timestamp"]))
        line = "<{0}>1 {1} {2} earshot - - - {3}".format(
            8 * 4 + 4, stamp, self.host, to_cef(alert, self.host))
        payload = line.encode("utf-8")
        with self._lock:
            try:
                if self._sock is None:
                    self._sock = self._connect()
                if self.target.transport == "udp":
                    self._sock.sendto(payload, (self.target.host, self.target.port))
                else:
                    # Octet counting framing, RFC 6587.
                    self._sock.sendall(str(len(payload)).encode("ascii") + b" " + payload)
            except OSError as exc:
                LOG.warning("syslog forward to %s:%d failed: %s",
                            self.target.host, self.target.port, exc)
                try:
                    if self._sock is not None:
                        self._sock.close()
                except OSError:
                    pass
                self._sock = None


class Alerter:
    def __init__(self, log_dir: Path, host: str):
        self.path = Path(log_dir) / "alerts.jsonl"
        self.host = host
        self.syslog: Optional[SyslogForwarder] = None
        self._lock = threading.Lock()

    def configure(self, target: Optional[SyslogTarget]) -> None:
        self.syslog = SyslogForwarder(target, self.host) if target is not None else None

    def raise_alert(self, alert: Dict) -> None:
        severity = alert["severity"]
        LOG.warning("[%s] %s %.6f MHz %s%s", severity.upper(), alert.get("band", ""),
                    alert.get("center_hz", 0.0) / 1e6, alert.get("message", ""),
                    " ({0})".format(alert["detail"]) if alert.get("detail") else "")
        with self._lock:
            try:
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(alert, default=str) + "\n")
            except OSError as exc:
                LOG.error("could not write %s: %s", self.path, exc)
        if self.syslog is not None:
            self.syslog.send(alert)
