#!/usr/bin/env python3
# =============================================================================
# Location: earshot/managed/agent.py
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
# Purpose: The managed mode agent. Heartbeats, ships spooled events, fetches
#          and applies configuration, runs commands, uploads artifacts and
#          renews the client certificate.
#
#          One thread, one loop, every connection opened by the sensor. Each
#          duty has its own due time, and a failure in one backs off that duty
#          alone with capped exponential backoff and full jitter. A console
#          outage therefore costs nothing but spool growth, and a fleet that
#          lost the console together does not return together.
#
#          A 403 means the console revoked this sensor. Upstream traffic stops
#          and does not resume without re-enrollment, while local detection and
#          alerting carry on.
#
# =============================================================================

"""Heartbeat, event shipping, configuration, commands and renewal."""

import gzip
import hashlib
import json
import logging
import queue
import random
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import requests

from earshot_protocol import routes
from earshot_protocol.models import (
    ArtifactAck, ArtifactKind, ArtifactMeta, CommandResult, CommandStatus, ConfigState,
    EventBatchAck, Heartbeat, HeartbeatAck, MAX_EVENTS_PER_BATCH, SensorConfig,
    SensorEventKind, SensorMode, Severity, SoftwareInfo, SpoolStats, PROTOCOL_VERSION,
)
from pydantic import TypeAdapter

from .. import SENSOR_VERSION
from ..health import clock_status, host_stats
from . import identity as ident
from .commands import CommandRunner

LOG = logging.getLogger(__name__)

TIMEOUT_S = 20.0
CLOCK_SKEW_WARN_S = 2.0


class _Backoff:
    def __init__(self):
        self.failures = 0
        self.not_before = 0.0

    def ok(self) -> None:
        self.failures = 0
        self.not_before = 0.0

    def fail(self, retry_after: Optional[float] = None) -> None:
        self.failures += 1
        ceiling = min(routes.RETRY_CAP_S, routes.RETRY_BASE_S * (2 ** min(self.failures, 10)))
        delay = random.uniform(0.0, ceiling)
        if retry_after is not None:
            delay = max(delay, float(retry_after))
        self.not_before = time.time() + delay

    @property
    def ready(self) -> bool:
        return time.time() >= self.not_before


def _retry_after(response: requests.Response) -> Optional[float]:
    value = response.headers.get("Retry-After")
    try:
        return float(value) if value is not None else None
    except ValueError:
        return None


class Revoked(Exception):
    pass


class PinnedSession(requests.Session):
    """A session that always verifies against the pinned console CA.

    requests lets REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE in the environment
    override a session's verify setting, which on a host behind a corporate
    proxy would silently swap the pinned CA for the proxy's bundle. Passing
    verify on every request is the only setting the environment cannot
    override. Proxy variables are still honoured, so a sensor behind an
    egress proxy keeps working.
    """

    def __init__(self, ca_path: str):
        super().__init__()
        self.ca_path = ca_path

    def request(self, method, url, **kwargs):
        kwargs["verify"] = self.ca_path
        return super().request(method, url, **kwargs)


class Agent:
    def __init__(self, sensor, ids: ident.IdentityStore, data_dir: Path):
        self.sensor = sensor
        self.store = sensor.store
        self.ids = ids
        self.data_dir = Path(data_dir)
        self.identity = ids.load()
        self.session = self._session()
        self.interval = max(10, int(self.identity.heartbeat_interval_s))
        self.desired_config = int(self.identity.desired_config_version)
        self.renew_after: Optional[datetime] = None
        self.revoked = bool(self.store.get("revoked", False))
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._uploads: "queue.Queue[Dict]" = queue.Queue()
        for item in self.store.get("pending_artifacts", []):
            self._uploads.put(item)
        self.runner = CommandRunner(self)
        self._hb = _Backoff()
        self._events = _Backoff()
        self._config = _Backoff()
        self._artifacts = _Backoff()
        self._results = _Backoff()
        self._next_hb = 0.0
        self._next_batch = 0.0
        self.config_state = ConfigState(self.store.get("config_state", "applied"))
        self.config_error = self.store.get("config_error", "")
        self.restart_requested: Optional[int] = None
        self.unenroll_requested = False

    # -- session ---------------------------------------------------------------

    def _session(self) -> requests.Session:
        session = PinnedSession(str(self.ids.ca))
        session.cert = (str(self.ids.cert), str(self.ids.key))
        session.headers.update({routes.HEADER_PROTOCOL: PROTOCOL_VERSION,
                                routes.HEADER_SENSOR_VERSION: SENSOR_VERSION})
        return session

    def url(self, path: str) -> str:
        return self.identity.sensor_api_url + path

    def _check(self, response: requests.Response) -> None:
        if response.status_code == 403:
            raise Revoked(response.text[:300])
        if response.status_code == 426:
            raise Revoked("console no longer serves protocol {0}".format(PROTOCOL_VERSION))

    # -- lifecycle -------------------------------------------------------------

    def start(self) -> None:
        self.store.upstream_enabled = not self.revoked
        self._thread = threading.Thread(target=self._run, name="managed-agent", daemon=True)
        self._thread.start()
        self.runner.start()

    def stop(self) -> None:
        self._stop.set()
        self.runner.stop()
        if self._thread is not None:
            self._thread.join(timeout=10.0)

    def queue_artifact(self, item: Dict) -> None:
        pending = self.store.get("pending_artifacts", [])
        pending.append(item)
        self.store.set("pending_artifacts", pending)
        self._uploads.put(item)

    def _run(self) -> None:
        if self.revoked:
            LOG.error("this sensor was revoked by the console, upstream traffic is disabled. "
                      "Re-enroll with a new token to resume.")
            return
        while not self._stop.is_set():
            try:
                now = time.time()
                if now >= self._next_hb and self._hb.ready:
                    self._heartbeat()
                if (self._config.ready and self.desired_config > self._applied_version()
                        and self.desired_config != self.store.get("rejected_config_version")):
                    self._fetch_config()
                if now >= self._next_batch and self._events.ready:
                    self._ship_events()
                if self._artifacts.ready and not self._uploads.empty():
                    self._upload_next()
                if self._results.ready:
                    self.runner.flush_results()
                if self.renew_after is not None and datetime.now(timezone.utc) >= self.renew_after:
                    self._renew()
            except Revoked as exc:
                self._revoke(str(exc))
                return
            except Exception:
                LOG.exception("managed agent loop error")
            if self.restart_requested is not None or self.unenroll_requested:
                return
            self._stop.wait(0.5)

    def _revoke(self, detail: str) -> None:
        LOG.critical("console revoked this sensor (%s). Upstream traffic stopped. Local "
                     "detection continues. Re-enroll to resume.", detail)
        self.revoked = True
        self.store.set("revoked", True)
        self.store.upstream_enabled = False

    def _applied_version(self) -> int:
        return int(self.store.get("config_version", 0))

    # -- heartbeat -------------------------------------------------------------

    def build_heartbeat(self) -> Heartbeat:
        spool = self.store.spool_stats()
        oldest = (datetime.fromtimestamp(spool["oldest"], timezone.utc)
                  if spool["oldest"] else None)
        from ..hackrf_backend import library_version
        return Heartbeat(
            uptime_s=time.time() - self.sensor.started_at, mode=SensorMode.MANAGED,
            config_version=self._applied_version(), config_state=self.config_state,
            config_error=self.config_error, clock=clock_status(),
            position=self.sensor.position(), sweep=self.sensor.sweep_stats(),
            sdr=self.sensor.sdr_status(), host=host_stats(self.data_dir),
            spool=SpoolStats(depth=spool["depth"], oldest_at=oldest,
                             dropped_total=spool["dropped_total"], last_seq=spool["last_seq"]),
            software=SoftwareInfo(sensor_version=SENSOR_VERSION, sdr_library=library_version(),
                                  python_version=".".join(map(str, __import__("sys").version_info[:3]))),
            cert_not_after=self.identity.not_after)

    def _heartbeat(self) -> None:
        body = self.build_heartbeat().model_dump_json()
        try:
            response = self.session.post(self.url(routes.HEARTBEAT), data=body, timeout=TIMEOUT_S,
                                         headers={"Content-Type": "application/json"})
        except requests.RequestException as exc:
            LOG.warning("heartbeat failed: %s", exc)
            self._hb.fail()
            return
        self._check(response)
        if response.status_code != 200:
            LOG.warning("heartbeat refused, HTTP %d", response.status_code)
            self._hb.fail(_retry_after(response))
            return
        self._hb.ok()
        ack = HeartbeatAck.model_validate(response.json())
        self.interval = ack.heartbeat_interval_s
        self._next_hb = time.time() + self.interval
        self.desired_config = ack.desired_config_version
        self.renew_after = ack.renew_after
        skew = abs((ack.server_time - datetime.now(timezone.utc)).total_seconds())
        if skew > CLOCK_SKEW_WARN_S and not self.store.get("clock_skew_reported", False):
            self.store.set("clock_skew_reported", True)
            self.sensor.sensor_event(SensorEventKind.CLOCK_UNSYNCED, Severity.MEDIUM,
                                     "sensor clock differs from console by {0:.1f} s".format(skew),
                                     {"skew_s": round(skew, 3)})
        elif skew <= CLOCK_SKEW_WARN_S and self.store.get("clock_skew_reported", False):
            self.store.set("clock_skew_reported", False)
            self.sensor.sensor_event(SensorEventKind.CLOCK_RESYNCED, Severity.INFO,
                                     "sensor clock back within {0:.0f} s of console".format(
                                         CLOCK_SKEW_WARN_S))
        for command in ack.commands:
            self.runner.submit(command)

    # -- events ----------------------------------------------------------------

    def _ship_events(self) -> None:
        policy = self.sensor.config.reporting
        self._next_batch = time.time() + policy.batch_interval_s
        rows = self.store.spool_batch(MAX_EVENTS_PER_BATCH)
        if not rows:
            return
        body = '{{"batch_id":"{0}","sent_at":"{1}","events":[{2}]}}'.format(
            uuid.uuid4(), datetime.now(timezone.utc).isoformat(), ",".join(r[1] for r in rows))
        data = body.encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if len(data) > routes.GZIP_THRESHOLD_BYTES:
            data = gzip.compress(data)
            headers["Content-Encoding"] = "gzip"
        try:
            response = self.session.post(self.url(routes.EVENTS), data=data, headers=headers,
                                         timeout=TIMEOUT_S)
        except requests.RequestException as exc:
            LOG.warning("event upload failed: %s", exc)
            self._events.fail()
            return
        self._check(response)
        if response.status_code == 200:
            ack = EventBatchAck.model_validate(response.json())
            removed = self.store.spool_ack(ack.ack_seq)
            for item in ack.rejected:
                LOG.error("console rejected event seq %d: %s", item.seq, item.error)
            LOG.debug("batch of %d acknowledged to seq %d", removed, ack.ack_seq)
            self._events.ok()
            if len(rows) == MAX_EVENTS_PER_BATCH:
                self._next_batch = 0.0
            return
        if response.status_code in (400, 413, 422):
            # The console refused the batch as a whole, which only a protocol
            # mismatch causes. Sending it again fails the same way and would
            # block everything behind it, so it is kept locally and skipped.
            LOG.error("console refused event batch, HTTP %d: %s", response.status_code,
                      response.text[:300])
            self.store.spool_dead_letter([r[0] for r in rows],
                                         "HTTP {0} {1}".format(response.status_code, response.text[:200]))
            return
        self._events.fail(_retry_after(response))

    # -- configuration ---------------------------------------------------------

    def _fetch_config(self) -> None:
        version = self.desired_config
        try:
            response = self.session.get(self.url(routes.config_path(version)), timeout=TIMEOUT_S)
        except requests.RequestException as exc:
            LOG.warning("configuration fetch failed: %s", exc)
            self._config.fail()
            return
        self._check(response)
        if response.status_code != 200:
            self._config.fail(_retry_after(response))
            return
        self._config.ok()
        try:
            config = SensorConfig.model_validate(response.json())
            if config.version != version:
                raise ValueError("console returned version {0} for {1}".format(config.version, version))
            self.sensor.validate_config(config)
            self.sensor.apply_config(config)
        except Exception as exc:
            self.config_state, self.config_error = ConfigState.REJECTED, str(exc)[:500]
            self.store.set("config_state", self.config_state.value)
            self.store.set("config_error", self.config_error)
            # Remembered so the agent does not refetch the same broken document
            # every loop. The console sees the rejection in the heartbeat and
            # issues a corrected version, which carries a new number.
            self.store.set("rejected_config_version", version)
            self.sensor.sensor_event(SensorEventKind.CONFIG_REJECTED, Severity.HIGH,
                                     "configuration {0} rejected: {1}".format(version, exc),
                                     {"version": version})
            return
        tmp = Path(str(self.ids.config) + ".tmp")
        tmp.write_text(config.model_dump_json(indent=2), encoding="utf-8")
        tmp.replace(self.ids.config)
        self.store.set("config_version", version)
        self.config_state, self.config_error = ConfigState.APPLIED, ""
        self.store.set("config_state", "applied")
        self.store.set("config_error", "")
        self.sensor.sensor_event(SensorEventKind.CONFIG_APPLIED, Severity.INFO,
                                 "configuration {0} applied".format(version), {"version": version})

    # -- artifacts and renewal ------------------------------------------------

    def _upload_next(self) -> None:
        item = self._uploads.queue[0]
        path = Path(item["path"])
        if not path.exists():
            self._uploads.get()
            self._drop_pending(item)
            return
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        meta = ArtifactMeta(artifact_id=item["artifact_id"], kind=ArtifactKind(item["kind"]),
                            sha256=digest.hexdigest(), size_bytes=path.stat().st_size,
                            emission_id=item.get("emission_id"), command_id=item.get("command_id"))
        try:
            with open(path, "rb") as handle:
                response = self.session.post(
                    self.url(routes.ARTIFACTS), timeout=300,
                    files={"meta": (None, meta.model_dump_json(), "application/json"),
                           "file": (path.name, handle, "application/octet-stream")})
        except requests.RequestException as exc:
            LOG.warning("artifact upload failed: %s", exc)
            self._artifacts.fail()
            return
        self._check(response)
        if response.status_code == 200 and ArtifactAck.model_validate(response.json()).stored:
            self._artifacts.ok()
            self._uploads.get()
            self._drop_pending(item)
            LOG.info("artifact %s uploaded", item["artifact_id"])
            return
        self._artifacts.fail(_retry_after(response))

    def _drop_pending(self, item: Dict) -> None:
        pending = [p for p in self.store.get("pending_artifacts", [])
                   if p["artifact_id"] != item["artifact_id"]]
        self.store.set("pending_artifacts", pending)

    def _renew(self) -> None:
        try:
            self.identity = ident.renew(self.session, self.identity, self.ids)
        except Exception as exc:
            LOG.warning("certificate renewal failed, retrying later: %s", exc)
            self.renew_after = datetime.fromtimestamp(time.time() + 3600, timezone.utc)
            return
        self.renew_after = None
        self.session.close()
        self.session = self._session()

    def post_result(self, result: CommandResult) -> bool:
        try:
            response = self.session.post(self.url(routes.command_result_path(result.command_id)),
                                         data=result.model_dump_json(), timeout=TIMEOUT_S,
                                         headers={"Content-Type": "application/json"})
        except requests.RequestException as exc:
            LOG.warning("command result upload failed: %s", exc)
            self._results.fail()
            return False
        self._check(response)
        if response.status_code in (200, 204):
            self._results.ok()
            return True
        if 400 <= response.status_code < 500 and response.status_code != 429:
            LOG.error("console refused result for %s, HTTP %d", result.command_id, response.status_code)
            return True
        self._results.fail(_retry_after(response))
        return False
