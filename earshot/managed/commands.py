#!/usr/bin/env python3
# =============================================================================
# Location: earshot/managed/commands.py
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
# Purpose: Runs console commands one at a time on a worker thread.
#
#          Only the command types the protocol defines can run. Each command id
#          runs at most once, even if the console repeats it in later heartbeat
#          replies before it has seen the result. A command past its expiry is
#          reported expired and not run. Results that cannot be delivered are
#          kept in the store and retried, so a result is never lost to an
#          outage.
#
# =============================================================================

"""Command execution and result delivery."""

import logging
import queue
import tarfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

from earshot_protocol.models import (
    CalibratePpmCommand, CaptureIqCommand, CommandResult, CommandStatus, RebaselineCommand,
    RestartSweepCommand, UnenrollCommand, UpdateSoftwareCommand, UploadLogsCommand,
)

LOG = logging.getLogger(__name__)

SEEN_LIMIT = 500


class CommandRunner:
    def __init__(self, agent):
        self.agent = agent
        self.store = agent.store
        self._queue: "queue.Queue" = queue.Queue()
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="commands", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._queue.put(None)

    def submit(self, command) -> None:
        with self._lock:
            seen = self.store.get("commands_seen", [])
            key = str(command.command_id)
            if key in seen:
                return
            seen = (seen + [key])[-SEEN_LIMIT:]
            self.store.set("commands_seen", seen)
        if command.expires_at < datetime.now(timezone.utc):
            self._finish(command, CommandStatus.EXPIRED, "command expired before it was received")
            return
        self._queue.put(command)

    def _run(self) -> None:
        while not self._stop.is_set():
            command = self._queue.get()
            if command is None:
                return
            if command.expires_at < datetime.now(timezone.utc):
                self._finish(command, CommandStatus.EXPIRED, "command expired while queued")
                continue
            LOG.info("running command %s (%s)", command.type.value, command.command_id)
            try:
                status, message, artifacts = self._execute(command)
            except Exception as exc:
                LOG.exception("command %s failed", command.command_id)
                status, message, artifacts = CommandStatus.FAILED, str(exc)[:500], []
            if status is not None:
                self._finish(command, status, message, artifacts=artifacts)

    def _finish(self, command, status: CommandStatus, message: str, artifacts=None) -> None:
        result = CommandResult(command_id=command.command_id, status=status, message=message,
                               artifact_ids=artifacts or [])
        pending = self.store.get("pending_results", [])
        pending.append(result.model_dump(mode="json"))
        self.store.set("pending_results", pending)
        self.flush_results()

    def flush_results(self) -> None:
        with self._lock:
            pending = self.store.get("pending_results", [])
            if not pending:
                return
            remaining = []
            for item in pending:
                result = CommandResult.model_validate(item)
                try:
                    delivered = self.agent.post_result(result)
                except Exception as exc:
                    LOG.warning("result delivery stopped: %s", exc)
                    delivered = False
                if not delivered:
                    remaining.append(item)
            self.store.set("pending_results", remaining)

    # -- execution -------------------------------------------------------------

    def _execute(self, command):
        sensor = self.agent.sensor
        if isinstance(command, CaptureIqCommand):
            artifact_id = uuid.uuid4()
            item = sensor.capture_iq(command.center_hz, command.sample_rate_hz, command.duration_s,
                                     artifact_id=artifact_id, emission_id=command.emission_id,
                                     command_id=command.command_id)
            return CommandStatus.SUCCEEDED, "captured {0:.1f} s at {1:.6f} MHz".format(
                command.duration_s, command.center_hz / 1e6), [artifact_id]

        if isinstance(command, RebaselineCommand):
            def done(result: Dict) -> None:
                artifact_id = uuid.uuid4()
                self.agent.queue_artifact({"artifact_id": str(artifact_id), "kind": "baseline_survey",
                                           "path": result["path"], "command_id": str(command.command_id)})
                self._finish(command, CommandStatus.SUCCEEDED,
                             "survey complete, {0} emitters".format(len(result["emitters"])),
                             artifacts=[artifact_id])
            sensor.start_survey(command.duration_s, done, command_id=command.command_id)
            self._finish(command, CommandStatus.RUNNING,
                         "survey running for {0} s".format(command.duration_s))
            return None, "", []

        if isinstance(command, RestartSweepCommand):
            sensor.engine.stop()
            sensor.engine.start()
            return CommandStatus.SUCCEEDED, "sweep restarted", []

        if isinstance(command, CalibratePpmCommand):
            result = sensor.calibrate_ppm(reference_hz=command.reference_hz)
            if not result["ok"]:
                return CommandStatus.FAILED, result.get("message", "calibration failed"), []
            config = sensor.config.model_copy(deep=True)
            config.capture.ppm_correction = result["ppm"]
            sensor.apply_config(config)
            self.store.set("ppm_override", result["ppm"])
            return CommandStatus.SUCCEEDED, "oscillator correction {0:+.3f} ppm applied".format(
                result["ppm"]), []

        if isinstance(command, UploadLogsCommand):
            artifact_id = uuid.uuid4()
            logs = Path(sensor.paths.logs)
            bundle = Path(sensor.paths.artifacts) / "logs_{0}.tar.gz".format(artifact_id)
            since = command.since.timestamp() if command.since else 0.0
            with tarfile.open(bundle, "w:gz") as archive:
                for path in sorted(logs.glob("*")):
                    if path.is_file() and path.stat().st_mtime >= since:
                        archive.add(path, arcname=path.name)
            self.agent.queue_artifact({"artifact_id": str(artifact_id), "kind": "log_bundle",
                                       "path": str(bundle), "command_id": str(command.command_id)})
            return CommandStatus.SUCCEEDED, "log bundle queued for upload", [artifact_id]

        if isinstance(command, UpdateSoftwareCommand):
            from .update import RESTART_EXIT_CODE, apply_update
            apply_update(command.target)
            self._finish(command, CommandStatus.SUCCEEDED,
                         "release {0} installed, restarting".format(command.target.version))
            self.agent.restart_requested = RESTART_EXIT_CODE
            return None, "", []

        if isinstance(command, UnenrollCommand):
            self._finish(command, CommandStatus.SUCCEEDED, "unenrolling")
            self.agent.unenroll_requested = True
            return None, "", []

        return CommandStatus.REJECTED, "unsupported command type", []
