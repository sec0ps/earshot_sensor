#!/usr/bin/env python3
# =============================================================================
# Location: tests/test_sensor.py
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
# Purpose: Sensor tests that need no radio. The synthetic source places tones
#          on known frequencies, so detections can be checked against a
#          published assignment. The managed mode test runs the real agent
#          against the mock console over mutual TLS with a real CA.
#
#          Run from the repository root with: python3 -m pytest -q tests
#
# =============================================================================

"""Store, rules, detection, jamming and managed mode tests."""

import io
import json
import os
import sys
import tarfile
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "protocol"), str(ROOT / "tests")]

from earshot import SENSOR_VERSION  # noqa: E402
from earshot import config as cfg  # noqa: E402
from earshot.capture import SyntheticSource  # noqa: E402
from earshot.rules import RuleSet  # noqa: E402
from earshot.sensor import Sensor  # noqa: E402
from earshot.store import Store  # noqa: E402
from earshot_protocol.models import (  # noqa: E402
    Baseline, BaselineEmitter, BaselineStatus, CaptureIqCommand, FrequencyFlag, ReportingMode,
    ReportingPolicy, Rule, RuleMatch, SensorEvent, SensorEventKind, Severity, SoftwareInfo,
    UploadLogsCommand,
)

TONES = (151_820_000, 462_562_500, 433_920_000, 915_000_000)


def _sensor(tmp_path, source=None, **updates):
    paths = cfg.DataPaths(tmp_path / "sensor").ensure()
    config = cfg.load_or_create_standalone(paths)
    if updates:
        config = config.model_copy(update=updates)
    store = Store(paths.database)
    store.upstream_enabled = True
    sensor = Sensor(paths, store, source or SyntheticSource(tones_hz=TONES, burst_period_s=1.2,
                                                            burst_duty=0.35), "test")
    return sensor, store, config


def _sensor_event(seq):
    return SensorEvent(seq=seq, observed_at=datetime.now(timezone.utc),
                       kind=SensorEventKind.STARTED, detail="x" * 200)


# -- store ------------------------------------------------------------------------

def test_store_sequences_acks_and_sheds(tmp_path):
    store = Store(tmp_path / "s.db")
    store.upstream_enabled = True
    for _ in range(10):
        store.emit(_sensor_event)
    rows = store.spool_batch(500)
    assert [r[0] for r in rows] == list(range(1, 11))
    assert store.spool_ack(6) == 6
    assert [r[0] for r in store.spool_batch(500)] == [7, 8, 9, 10]
    store.spool_max_bytes = 1
    store.emit(_sensor_event)
    # Sensor events are never shed, however full the spool.
    assert store.spool_stats()["depth"] == 5


def test_local_only_events_do_not_consume_sequence(tmp_path):
    store = Store(tmp_path / "s.db")
    store.upstream_enabled = True
    store.emit(_sensor_event)
    store.emit(_sensor_event, upstream=False)
    store.emit(_sensor_event)
    assert [r[0] for r in store.spool_batch(10)] == [1, 2]
    assert len(store.recent(0)) == 3


def test_store_reset_restarts_numbering_but_keeps_history(tmp_path):
    store = Store(tmp_path / "s.db")
    store.upstream_enabled = True
    store.emit(_sensor_event)
    store.reset_sequence()
    store.emit(_sensor_event)
    assert store.last_seq() == 1
    assert len(store.recent(0)) == 2


# -- rules ------------------------------------------------------------------------

def test_rules_flags_and_baseline():
    baseline = Baseline(version=4, approved_at=datetime.now(timezone.utc), emitters=[
        BaselineEmitter(emitter_id="rep", center_hz=461_250_000, occupied_bw_hz=11_000,
                        typical_peak_dbfs=-40.0, active_hours=[])])
    rules = [Rule(rule_id="unknown", rev=1, name="Unknown in band", severity=Severity.HIGH,
                  match=RuleMatch(ranges_hz=[[450_000_000, 470_000_000]],
                                  baseline_status=[BaselineStatus.UNKNOWN])),
             Rule(rule_id="quiet", rev=1, name="Suppress weak", severity=Severity.LOW,
                  action="suppress", match=RuleMatch(max_bw_hz=100.0))]
    flags = [FrequencyFlag(kind="watch", center_hz=467_000_000, label="ops channel"),
             FrequencyFlag(kind="ignore", center_hz=462_000_000)]
    rs = RuleSet(rules, flags, baseline)
    now = time.time()
    assert rs.match_baseline(461_251_000, 10_000, -42.0, now).status is BaselineStatus.KNOWN
    assert rs.match_baseline(461_251_000, 40_000, -42.0, now).status is BaselineStatus.DEVIATION
    unknown = rs.match_baseline(465_000_000, 10_000, -42.0, now)
    record = {"band": "UHF", "center_hz": 465_000_000.0, "snr_db": 20.0, "duration_s": 1.0,
              "occupied_bw_hz": 10_000.0, "occupancy": "new",
              "baseline_status": unknown.status.value, "family": ""}
    hits, suppressed = rs.evaluate_emission(record, now)
    assert [h.rule_id for h in hits] == ["unknown"] and not suppressed
    watched, _ = rs.evaluate_emission(dict(record, center_hz=467_000_000.0), now)
    assert "flag.watch" in [h.rule_id for h in watched]
    assert rs.ignored(462_003_000)
    _, suppressed = rs.evaluate_emission(dict(record, occupied_bw_hz=50.0), now)
    assert suppressed


# -- detection ----------------------------------------------------------------------

def test_tones_detected_including_segment_center(tmp_path):
    """433.92 MHz sits at the middle of the ISM 433 band, where the tuner center
    lands. Without the DC offset it falls in the DC mask and is never seen."""
    sensor, store, config = _sensor(
        tmp_path, reporting=ReportingPolicy(mode=ReportingMode.ALL_EMISSIONS))
    sensor.start(config)
    time.sleep(6)
    sensor.stop()
    centers = Counter(round(e["center_mean_hz"] / 1e3) for e in store.recent(0, ["emission"]))
    for tone in TONES:
        assert any(abs(k - tone / 1e3) <= 10 for k in centers), "tone {0} not detected".format(tone)


class _Jammer(SyntheticSource):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.jam_from = time.time() + 4
        self.jam_until = time.time() + 9

    def read(self, n):
        iq, overruns = super().read(n)
        if self.jam_from <= time.time() < self.jam_until and self._segment.band_name.startswith("ISM 915"):
            rng = np.random.default_rng()
            amp = 10 ** (-50 / 20)
            iq = iq + (rng.normal(0, amp / np.sqrt(2), n)
                       + 1j * rng.normal(0, amp / np.sqrt(2), n)).astype(np.complex64)
        return iq, overruns


def test_jamming_detected_without_false_emissions(tmp_path):
    sensor, store, config = _sensor(tmp_path, source=_Jammer(tones_hz=(462_562_500,)))
    sensor.start(config)
    time.sleep(13)
    sensor.stop()
    anomalies = [(a["phase"], a["kind"]) for a in store.recent(0, ["anomaly"]) if a["band"] == "ISM 915"]
    assert ("open", "jamming") in anomalies and ("close", "jamming") in anomalies
    assert ("open", "floor_rise") not in anomalies
    assert not [e for e in store.recent(0, ["emission"]) if e["band"] == "ISM 915"]


# -- managed mode ---------------------------------------------------------------------

def test_managed_mode_end_to_end(tmp_path):
    from mock_console import MockConsole
    from earshot.health import hardware_info
    from earshot.managed.agent import Agent
    from earshot.managed.identity import EnrollmentError, IdentityStore, enroll

    console = MockConsole(tmp_path / "console").start()
    try:
        sensor, store, config = _sensor(tmp_path)
        ids = IdentityStore(sensor.paths.managed)
        token = console.issue_token()
        identity = enroll(token, ids, hardware_info([]), SoftwareInfo(sensor_version=SENSOR_VERSION))
        with pytest.raises(EnrollmentError):
            enroll(token, IdentityStore(tmp_path / "other"), hardware_info([]),
                   SoftwareInfo(sensor_version=SENSOR_VERSION))
        assert oct(os.stat(ids.key).st_mode & 0o777) == "0o600"

        pushed = config.model_copy(update={
            "version": 2,
            "reporting": ReportingPolicy(mode=ReportingMode.ALL_EMISSIONS, batch_interval_s=2),
            "rules": [Rule(rule_id="site.unknown", rev=1, name="Unknown emitter", severity=Severity.HIGH,
                           match=RuleMatch(baseline_status=[BaselineStatus.NO_BASELINE]))]})
        console.push_config(pushed)

        holder = {}
        sensor.on_artifact = lambda item: holder["agent"].queue_artifact(item)
        sensor.start(config)
        agent = Agent(sensor, ids, sensor.paths.root)
        holder["agent"] = agent
        agent.start()
        time.sleep(3)
        soon = datetime.now(timezone.utc) + timedelta(minutes=5)
        console.queue_command(CaptureIqCommand(expires_at=soon, center_hz=433_920_000,
                                               sample_rate_hz=2_000_000, duration_s=0.5))
        console.queue_command(UploadLogsCommand(expires_at=soon))
        console.queue_command(CaptureIqCommand(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
                                               center_hz=433_920_000, sample_rate_hz=2_000_000,
                                               duration_s=0.5))
        console.renew_after = datetime.now(timezone.utc)
        time.sleep(22)

        last = console.heartbeats[-1]
        assert last.config_version == 2 and last.config_state.value == "applied"
        assert last.sweep.state.value == "running"
        events = list(console.events.values())
        seqs = sorted(e["seq"] for e in events)
        assert seqs == list(range(1, seqs[-1] + 1))
        assert any(e["type"] == "emission" and e["rule_hits"] for e in events)
        statuses = sorted(r.status.value for r in console.results)
        assert statuses == ["expired", "succeeded", "succeeded"]
        kinds = sorted(a["meta"].kind.value for a in console.artifacts)
        assert kinds == ["iq_sigmf", "log_bundle"] and all(a["ok"] for a in console.artifacts)
        sigmf = next(a for a in console.artifacts if a["meta"].kind.value == "iq_sigmf")
        archive = tarfile.open(fileobj=io.BytesIO(sigmf["data"]))
        meta_name = next(n for n in archive.getnames() if n.endswith(".sigmf-meta"))
        meta = json.load(archive.extractfile(meta_name))
        assert meta["global"]["core:datatype"] == "ci8"
        assert meta["captures"][0]["core:frequency"] == 433_920_000.0
        assert console.renewals == 1

        console.revoked.add(identity.sensor_id)
        time.sleep(12)
        assert agent.revoked and store.get("revoked") is True
        agent.stop()
        sensor.stop()
    finally:
        console.stop()
