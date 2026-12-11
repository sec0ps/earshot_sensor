#!/usr/bin/env python3
# =============================================================================
# Location: earshot/sensor.py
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
# Purpose: The sensor runtime. Owns the sweep engine and the processing thread
#          that turns capture blocks into emissions and anomalies, enriches them
#          with channel, identification, baseline match and rule hits, decides
#          what goes upstream and raises local alerts.
#
#          Processing and configuration changes share one lock, so a new band
#          plan never meets a frame captured under the old one. Frames still
#          queued from the old plan are discarded on arrival rather than
#          measured against segments they were not captured for.
#
# =============================================================================

"""Sensor runtime: capture, detection, enrichment, alerting and reporting."""

import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from earshot_protocol.models import (
    AnomalyEvent, AnomalyKind, BaselineStatus, EmissionEvent, EmissionPhase,
    GainProfile as WireGain, Identification, IdentificationMethod, Occupancy,
    Position, ReportingMode, RfContext, RuleHit, SensorConfig, SensorEvent,
    SensorEventKind, Severity, SdrStatus, SweepState, SweepStats,
)

from . import band_plan, calibrate
from . import config as cfg
from .alerts import Alerter
from .anomaly import AnomalyTracker
from .capture import SweepEngine
from .detector import BurstDetector
from .psd import PSDEstimator
from .rules import DEFAULT_ANOMALY_SEVERITY, RuleSet, max_severity, severity_rank
from .sigmf import write_archive
from .store import Store
from .survey import SurveyBuilder

LOG = logging.getLogger(__name__)

MODULATION_FAMILY = {"NBFM": "FM voice", "AM": "AM voice", "WFM": "FM broadcast"}

# Confidence given to an identification that rests only on the band plan. Low,
# because the plan says what a band is allocated to and not what is actually
# transmitting in it.
BAND_PLAN_CONFIDENCE = 0.3

# Sample rate for rule triggered captures. Wide enough for any narrowband
# emission and the channels either side, small enough to keep files modest.
TRIGGER_CAPTURE_RATE_HZ = 2_000_000

HISTORY_PURGE_INTERVAL_S = 3600.0


def _dt(ts: float) -> datetime:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc)


@dataclass
class _Emission:
    emission_id: uuid.UUID
    sent: bool = False
    alerted: bool = False
    ignored: bool = False
    captured: bool = False
    last_sent: float = 0.0
    artifact_ids: List[uuid.UUID] = field(default_factory=list)


class Sensor:
    def __init__(self, paths: cfg.DataPaths, store: Store, source, sensor_name: str,
                 gps=None, on_artifact: Optional[Callable[[Dict], None]] = None):
        self.paths = paths
        self.store = store
        self.source = source
        self.sensor_name = sensor_name
        self.gps = gps
        self.on_artifact = on_artifact
        self.alerter = Alerter(paths.logs, sensor_name)
        self.started_at = time.time()

        self.config: Optional[SensorConfig] = None
        self.bands: List[band_plan.Band] = []
        self.segments: List[band_plan.Segment] = []
        self.metrics: Optional[band_plan.SweepMetrics] = None
        self._segment_index: Dict[int, band_plan.Segment] = {}
        self.ruleset = RuleSet([], [], None)
        self.detector = BurstDetector()
        self.anomalies = AnomalyTracker()
        self.engine: Optional[SweepEngine] = None
        self._estimators: Dict[int, PSDEstimator] = {}

        self._lock = threading.RLock()
        self._emissions: Dict[int, _Emission] = {}
        self._anomaly_sent: Dict[uuid.UUID, float] = {}
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

        self.frames_processed = 0
        self._fps_mark = (time.time(), 0)
        self.fps = 0.0
        self._last_purge = 0.0

        self.survey: Optional[SurveyBuilder] = None
        self._survey_done: Optional[Callable[[Dict], None]] = None
        self._calibration: Optional[Dict] = None

    # -- lifecycle -------------------------------------------------------------

    def start(self, config: SensorConfig) -> None:
        bands, segments, metrics = cfg.plan(config.capture, config.detection.open_frames)
        self.engine = SweepEngine(self.source, segments,
                                  ppm_correction=config.capture.ppm_correction)
        self.apply_config(config, initial=True)
        self.engine.start()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="processing", daemon=True)
        self._thread.start()
        self.sensor_event(SensorEventKind.STARTED, Severity.INFO,
                          "sensor started, {0} segments, revisit {1:.0f} ms".format(
                              metrics.segment_count, metrics.revisit_ms))

    def stop(self) -> None:
        self.sensor_event(SensorEventKind.STOPPING, Severity.INFO, "sensor stopping")
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        if self.engine is not None:
            self.engine.stop()

    # -- configuration ---------------------------------------------------------

    def validate_config(self, config: SensorConfig) -> None:
        """Raise ValueError when this sensor cannot run the configuration."""
        cfg.plan(config.capture, config.detection.open_frames)

    def apply_config(self, config: SensorConfig, initial: bool = False) -> None:
        # A locally measured oscillator correction survives configurations that
        # do not set one, since the console cannot know this radio's crystal.
        override = self.store.get("ppm_override")
        if override is not None and not config.capture.ppm_correction:
            config = config.model_copy(deep=True)
            config.capture.ppm_correction = float(override)
        bands, segments, metrics = cfg.plan(config.capture, config.detection.open_frames)
        with self._lock:
            previous = self.config
            if not initial:
                self._close_all("configuration change")
            self.config = config
            self.bands = bands
            self.segments = segments
            self.metrics = metrics
            self._segment_index = {s.segment_id: s for s in segments}
            d = config.detection
            self.detector = BurstDetector(
                threshold_on_db=d.threshold_db, threshold_off_db=max(1.0, d.threshold_db - 2.0),
                open_frames=d.open_frames, close_frames=d.close_frames, min_bins=d.min_bins,
                reject_persistent=d.reject_spurs)
            self.detector.antenna_notes = {b.name: b.antenna_note for b in bands}
            self.anomalies = AnomalyTracker(d.jamming_floor_rise_db, d.jamming_band_fraction)
            self.anomalies.set_plan(segments)
            self.ruleset = RuleSet(config.rules, config.flags, config.baseline, config.timezone)
            self.alerter.configure(config.syslog)
            self.store.spool_max_bytes = config.reporting.spool_max_mb * 1024 * 1024
            self._estimators = {}
            gain = cfg.capture_gain(config)
            self.engine.set_ppm(config.capture.ppm_correction)
            self.engine.set_gain(gain)
            self.engine.set_segments(segments)
        for warning in metrics.warnings:
            LOG.warning("%s", warning)
        LOG.info("configuration %d applied, %d segments, revisit %.0f ms, shortest "
                 "reliable burst %.0f ms", config.version, metrics.segment_count,
                 metrics.revisit_ms, metrics.min_reliable_burst_ms)

    # -- processing ------------------------------------------------------------

    def _run(self) -> None:
        import queue as _queue
        while not self._stop.is_set():
            try:
                block = self.engine.queue.get(timeout=0.5)
            except _queue.Empty:
                self._housekeeping()
                continue
            try:
                self._process(block)
            except Exception:
                LOG.exception("frame processing failed")
            self._housekeeping()

    def _process(self, block) -> None:
        with self._lock:
            if self._calibration is not None:
                self._process_calibration(block)
                return
            segment = self._segment_index.get(block.segment.segment_id)
            if segment is None or segment != block.segment:
                return
            estimator = self._estimators.get(segment.fft_size)
            if estimator is None:
                estimator = self._estimators[segment.fft_size] = PSDEstimator(segment.fft_size)
            frame = estimator.compute(block.iq, segment, overruns=block.overruns,
                                      timestamp=block.timestamp)
            result = self.detector.process(frame)
            for phase, key in ((EmissionPhase.OPEN, "opened"), (EmissionPhase.UPDATE, "updated"),
                               (EmissionPhase.CLOSE, "closed")):
                for event in result[key]:
                    self._handle_emission(phase, event)
            for transition in self.anomalies.observe(
                    segment, self.detector.floor_for_segment(segment.segment_id),
                    self.detector.overload_frames_for_segment(segment.segment_id),
                    block.timestamp):
                self._handle_anomaly(transition)
            self.frames_processed += 1

    def _position(self) -> Optional[Position]:
        if self.gps is not None:
            fix = self.gps.fix()
            if fix is not None:
                return Position(latitude=fix["latitude"], longitude=fix["longitude"], source="gps")
        return self.config.position if self.config is not None else None

    def _rf_context(self, segment_id: int, band_name: str) -> RfContext:
        segment = self._segment_index.get(segment_id)
        g = self.config.capture.gain
        band = cfg.find_band(self.bands, band_name)
        rate = segment.sample_rate_hz if segment else band_plan.HACKRF_SAMPLE_RATES_HZ[0]
        rbw = segment.rbw_hz if segment else rate / float(band_plan.DEFAULT_FFT_SIZE)
        return RfContext(gain=WireGain(amp_db=g.amp_db, lna_db=g.lna_db, vga_db=g.vga_db),
                         antenna=band.antenna_note if band else "", sample_rate_hz=rate,
                         rbw_hz=rbw, ppm_correction=self.config.capture.ppm_correction)

    def _identify(self, band_name: str, channel: str) -> Optional[Identification]:
        band = cfg.find_band(self.bands, band_name)
        if band is None:
            return None
        modulation = band.modulation or band_plan.expected_modulation(band)
        family = MODULATION_FAMILY.get(modulation)
        if not family:
            return None
        return Identification(family=family, label=channel, modulation=modulation,
                              confidence=BAND_PLAN_CONFIDENCE, method=IdentificationMethod.BAND_PLAN)

    def _handle_emission(self, phase: EmissionPhase, event: Dict) -> None:
        detector_id = int(event["event_id"])
        state = self._emissions.get(detector_id)
        if state is None:
            state = self._emissions[detector_id] = _Emission(emission_id=uuid.uuid4())
        if phase is EmissionPhase.CLOSE:
            self._emissions.pop(detector_id, None)

        center = float(event.get("center_mean_hz") or event["center_hz"])
        if state.ignored or self.ruleset.ignored(center):
            state.ignored = True
            return
        if not state.sent and self.anomalies.band_disturbed(event.get("band_name") or "",
                                                             float(event["last_seen"])):
            state.ignored = True
            return

        now = float(event["last_seen"])
        band = event.get("band_name") or ""
        channel = band_plan.channel_name(center, self.bands)
        identification = self._identify(band, channel)
        baseline = self.ruleset.match_baseline(center, float(event["occupied_bw_hz"]),
                                               float(event["peak_dbfs"]), now)
        record = {
            "band": band, "channel": channel, "center_hz": center,
            "snr_db": float(event["snr_db"]), "duration_s": float(event["duration_s"]),
            "occupied_bw_hz": float(event["occupied_bw_hz"]),
            "peak_dbfs": float(event["peak_dbfs"]),
            "occupancy": event.get("classification") or "unknown",
            "baseline_status": baseline.status.value,
            "family": identification.family if identification else "",
        }
        hits, suppressed = self.ruleset.evaluate_emission(record, now)
        top = max_severity(hits)
        reporting = self.config.reporting
        alerting = (not suppressed and top is not None and
                    severity_rank(top) >= severity_rank(reporting.min_severity))

        if self.survey is not None:
            self.survey.add(record, phase.value, record["duration_s"], now)

        newly_alerting = alerting and not state.alerted
        if newly_alerting:
            state.alerted = True
            self.alerter.raise_alert({
                "timestamp": now, "id": str(state.emission_id), "type": "emission",
                "severity": top.value, "band": band, "center_hz": center,
                "rule_id": ",".join(h.rule_id for h in hits),
                "message": "; ".join(h.message for h in hits),
                "baseline": baseline.status.value, "detail": baseline.detail,
                "snr_db": record["snr_db"], "channel": channel})
            self._maybe_capture(state, hits, center)

        survey_mode = self.survey is not None
        report_all = reporting.mode == ReportingMode.ALL_EMISSIONS or survey_mode
        if phase is EmissionPhase.OPEN:
            send = report_all or alerting
        elif phase is EmissionPhase.UPDATE:
            due = time.time() - state.last_sent >= reporting.update_interval_s
            send = (report_all or alerting) and (due or newly_alerting)
        else:
            send = state.sent or report_all or alerting

        if not send and phase is EmissionPhase.UPDATE:
            return
        if suppressed and not report_all:
            send = False
        if send:
            state.sent = True
            state.last_sent = time.time()

        position = self._position()
        rf = self._rf_context(int(event["segment_id"]), band)
        occupancy = record["occupancy"] if record["occupancy"] in {o.value for o in Occupancy} else "unknown"
        artifact_ids = list(state.artifact_ids)

        def build(seq: int) -> EmissionEvent:
            return EmissionEvent(
                seq=seq, observed_at=_dt(now), position=position, phase=phase,
                emission_id=state.emission_id, band=band, channel=channel,
                center_hz=float(event["center_hz"]), center_mean_hz=center,
                occupied_bw_hz=record["occupied_bw_hz"], peak_dbfs=record["peak_dbfs"],
                floor_dbfs=float(event["floor_dbfs"]), snr_db=record["snr_db"],
                first_seen=_dt(event["first_seen"]), last_seen=_dt(now),
                duration_s=record["duration_s"], frame_count=max(1, int(event["frame_count"])),
                occupancy=occupancy, baseline=baseline, identification=identification,
                rule_hits=hits, rf=rf, artifact_ids=artifact_ids)

        self.store.emit(build, upstream=send)

    def _handle_anomaly(self, transition: Dict) -> None:
        phase = EmissionPhase(transition["phase"])
        kind = transition["kind"]
        anomaly_id = transition["anomaly_id"]
        now = float(transition["last_seen"])
        hits, suppressed = self.ruleset.evaluate_anomaly(
            kind, transition["band"], transition["start_hz"], transition["stop_hz"], now)
        if suppressed:
            return
        if not hits:
            hits = [RuleHit(rule_id="default." + kind, rule_rev=1,
                            severity=DEFAULT_ANOMALY_SEVERITY[kind],
                            message="{0} on {1}".format(kind.replace("_", " "), transition["band"]))]
        if phase is EmissionPhase.UPDATE:
            last = self._anomaly_sent.get(anomaly_id, 0.0)
            if time.time() - last < self.config.reporting.update_interval_s:
                return
        if phase is EmissionPhase.OPEN:
            top = max_severity(hits)
            self.alerter.raise_alert({
                "timestamp": now, "id": str(anomaly_id), "type": "anomaly", "kind": kind,
                "severity": top.value, "band": transition["band"],
                "center_hz": (transition["start_hz"] + transition["stop_hz"]) / 2.0,
                "rule_id": ",".join(h.rule_id for h in hits),
                "message": "; ".join(h.message for h in hits),
                "detail": "floor up {0:.1f} dB".format(transition["magnitude_db"])
                          if kind != "overload" else "converter overload"})
        if phase is EmissionPhase.CLOSE:
            self._anomaly_sent.pop(anomaly_id, None)
        else:
            self._anomaly_sent[anomaly_id] = time.time()
        rf = self._rf_context(-1, transition["band"])
        position = self._position()

        def build(seq: int) -> AnomalyEvent:
            return AnomalyEvent(
                seq=seq, observed_at=_dt(now), position=position, phase=phase,
                anomaly_id=anomaly_id, kind=AnomalyKind(kind), band=transition["band"],
                start_hz=transition["start_hz"], stop_hz=transition["stop_hz"],
                magnitude_db=transition["magnitude_db"], first_seen=_dt(transition["first_seen"]),
                last_seen=_dt(now), rule_hits=hits, rf=rf)

        self.store.emit(build, upstream=True)

    def _close_all(self, reason: str) -> None:
        """Close open emissions before the detector state is discarded."""
        for event in self.detector.active_events():
            event = dict(event, active=False)
            try:
                self._handle_emission(EmissionPhase.CLOSE, event)
            except Exception:
                LOG.exception("closing emission on %s failed", reason)
        self._emissions.clear()

    def sensor_event(self, kind: SensorEventKind, severity: Severity, detail: str,
                     data: Optional[Dict] = None) -> None:
        log = LOG.warning if severity_rank(severity) >= severity_rank(Severity.MEDIUM) else LOG.info
        log("sensor event %s: %s", kind.value, detail)
        position = self._position() if self.config is not None else None
        self.store.emit(lambda seq: SensorEvent(
            seq=seq, observed_at=_dt(time.time()), position=position, kind=kind,
            severity=severity, detail=detail, data=data or {}), upstream=True)

    # -- rule triggered capture -------------------------------------------------

    def _maybe_capture(self, state: _Emission, hits: List[RuleHit], center_hz: float) -> None:
        policy = self.config.iq_capture
        wants = any(r.capture_iq for r in self.config.rules
                    if any(h.rule_id == r.rule_id for h in hits))
        if state.captured or not (policy.on_rule_hit or wants):
            return
        day = time.strftime("%Y%m%d", time.gmtime())
        used = self.store.get("iq_bytes_" + day, 0)
        projected = int(TRIGGER_CAPTURE_RATE_HZ * policy.duration_s * 2)
        if used + projected > policy.max_mb_per_day * 1024 * 1024:
            LOG.info("IQ capture skipped, daily budget of %d MB reached", policy.max_mb_per_day)
            return
        state.captured = True
        self.store.set("iq_bytes_" + day, used + projected)
        artifact_id = uuid.uuid4()
        state.artifact_ids.append(artifact_id)
        threading.Thread(target=self.capture_iq, name="iq-capture", daemon=True,
                         args=(int(center_hz), TRIGGER_CAPTURE_RATE_HZ, policy.duration_s),
                         kwargs={"artifact_id": artifact_id, "emission_id": state.emission_id}
                         ).start()

    def capture_iq(self, center_hz: int, sample_rate_hz: int, duration_s: float,
                   artifact_id: Optional[uuid.UUID] = None, emission_id=None,
                   command_id=None, timeout_s: float = 120.0) -> Dict:
        """Run a raw capture on the sweep thread and package it as SigMF."""
        artifact_id = artifact_id or uuid.uuid4()
        data_path = str(self.paths.artifacts / "{0}.ci8".format(artifact_id))
        job = self.engine.request_capture(center_hz, sample_rate_hz, duration_s, data_path)
        if not job.done.wait(timeout_s + duration_s):
            raise RuntimeError("capture did not complete in time")
        if job.error:
            raise RuntimeError(job.error)
        fix = self._position()
        archive = write_archive(
            data_path, str(self.paths.artifacts / "{0}.sigmf".format(artifact_id)),
            sample_rate_hz, center_hz, job.started_at, job.samples, job.overruns,
            description="Earshot capture at {0:.6f} MHz".format(center_hz / 1e6),
            position=fix.model_dump() if fix else None,
            extra={"sensor": self.sensor_name, "emission_id": str(emission_id or "")})
        os.remove(data_path)
        item = {"artifact_id": str(artifact_id), "kind": "iq_sigmf", "path": archive,
                "emission_id": str(emission_id) if emission_id else None,
                "command_id": str(command_id) if command_id else None}
        LOG.info("IQ capture saved to %s", archive)
        if self.on_artifact is not None:
            self.on_artifact(item)
        return item

    # -- survey and calibration ------------------------------------------------

    def start_survey(self, duration_s: float, on_complete: Callable[[Dict], None],
                     command_id=None) -> None:
        with self._lock:
            self.survey = SurveyBuilder(duration_s, self.config.timezone, command_id)
            self._survey_done = on_complete
        LOG.info("baseline survey started for %.0f s", duration_s)

    def _finish_survey(self) -> None:
        with self._lock:
            survey, callback = self.survey, self._survey_done
            self.survey, self._survey_done = None, None
        result = survey.result()
        path = self.paths.surveys / "survey_{0}.json".format(
            time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        self.sensor_event(SensorEventKind.BASELINE_COMPLETE, Severity.INFO,
                          "baseline survey complete, {0} emitters".format(len(result["emitters"])),
                          {"path": str(path), "emitters": len(result["emitters"])})
        if callback is not None:
            try:
                callback(dict(result, path=str(path),
                              command_id=str(survey.command_id) if survey.command_id else None))
            except Exception:
                LOG.exception("survey completion handler failed")

    def calibrate_ppm(self, duration_s: float = 60.0, reference_hz: Optional[int] = None,
                      raster: str = "fm_us") -> Dict:
        """Measure oscillator error against broadcast carriers and apply it.

        The sweep is switched to the FM broadcast band, or to a narrow span
        around a given reference, with a detector that keeps persistent
        carriers, since those are exactly what calibration measures against.
        """
        if reference_hz:
            band = band_plan.Band("Calibration", int(reference_hz) - 500_000, int(reference_hz) + 500_000)
        else:
            band = band_plan.Band("Calibration", 88_000_000, 108_000_000)
        segments = band_plan.plan_segments([band])
        with self._lock:
            self._calibration = {"detector": BurstDetector(reject_persistent=False),
                                 "segments": {s.segment_id: s for s in segments}, "estimators": {}}
            self.engine.set_ppm(0.0)
            self.engine.set_segments(segments)
        try:
            time.sleep(duration_s)
        finally:
            with self._lock:
                detector = self._calibration["detector"]
                self._calibration = None
                events = detector.active_events()
                self.engine.set_ppm(self.config.capture.ppm_correction)
                self.engine.set_segments(self.segments)
        if reference_hz:
            strong = [e for e in events if e["frame_count"] >= 100]
            if not strong:
                return {"ok": False, "message": "reference carrier not detected"}
            best = max(strong, key=lambda e: e["snr_db"])
            ppm = (best["center_mean_hz"] - reference_hz) / float(reference_hz) * 1e6
            return {"ok": True, "ppm": round(ppm, 3), "stations": 1}
        result = calibrate.estimate_ppm(events, raster)
        return {"ok": bool(result.confident),
                "ppm": round(result.ppm, 3) if result.confident else None,
                "stations": result.station_count, "message": result.summary()}

    def _process_calibration(self, block) -> None:
        cal = self._calibration
        segment = cal["segments"].get(block.segment.segment_id)
        if segment is None or segment != block.segment:
            return
        estimator = cal["estimators"].get(segment.fft_size)
        if estimator is None:
            estimator = cal["estimators"][segment.fft_size] = PSDEstimator(segment.fft_size)
        cal["detector"].process(estimator.compute(block.iq, segment, block.overruns, block.timestamp))

    # -- housekeeping and status -----------------------------------------------

    def _housekeeping(self) -> None:
        now = time.time()
        if now - self._fps_mark[0] >= 5.0:
            self.fps = (self.frames_processed - self._fps_mark[1]) / (now - self._fps_mark[0])
            self._fps_mark = (now, self.frames_processed)
        if self.survey is not None and self.survey.finished:
            self._finish_survey()
        notice = self.store.take_overflow_notice()
        if notice:
            self.sensor_event(SensorEventKind.SPOOL_OVERFLOW, Severity.MEDIUM,
                              "outbound spool full, {0} events dropped".format(notice["dropped"]),
                              notice)
        if self.config is not None and now - self._last_purge > HISTORY_PURGE_INTERVAL_S:
            self._last_purge = now
            removed = self.store.purge_history(self.config.retention_days)
            if removed:
                LOG.info("purged %d events past %d day retention", removed, self.config.retention_days)

    def sweep_stats(self) -> SweepStats:
        engine = self.engine
        if engine is None:
            state = SweepState.STOPPED
        elif engine.capturing or self._calibration is not None:
            state = SweepState.PARKED
        elif engine.connected:
            state = SweepState.RUNNING
        elif engine.frames_emitted:
            state = SweepState.FAULT
        else:
            state = SweepState.STOPPED
        m = self.metrics
        return SweepStats(
            state=state, segments=len(self.segments),
            revisit_ms=m.revisit_ms if m else 0.0,
            min_reliable_burst_ms=m.min_reliable_burst_ms if m else 0.0,
            frames_per_s=round(self.fps, 1),
            overruns_total=engine.total_overruns if engine else 0,
            dropped_blocks_total=engine.dropped_frames if engine else 0,
            active_emissions=len(self._emissions))

    def sdr_status(self) -> SdrStatus:
        g = self.config.capture.gain
        return SdrStatus(connected=bool(self.engine and self.engine.connected),
                         serial=getattr(self.source, "serial", "") or "",
                         gain=WireGain(amp_db=g.amp_db, lna_db=g.lna_db, vga_db=g.vga_db),
                         ppm_correction=self.config.capture.ppm_correction,
                         bias_tee=self.config.capture.bias_tee)

    def position(self) -> Optional[Position]:
        return self._position()
