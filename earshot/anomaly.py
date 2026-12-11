#!/usr/bin/env python3
# =============================================================================
# Location: earshot/anomaly.py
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
# Purpose: Detects conditions across spans of spectrum rather than single
#          transmissions. Jamming, a sustained floor rise and converter
#          overload.
#
#          The burst detector re-converges its noise floor quickly after a
#          level shift, which is right for finding transmissions and wrong for
#          finding a jammer, because the jammer becomes the new floor within a
#          second. This module keeps a second, slow reference floor per segment
#          that is frozen while a rise is in progress. The difference between
#          the detector's current floor and that reference is the rise. When
#          most segments of a band rise together by the jamming threshold, the
#          band is being jammed. A smaller sustained rise is reported as a floor
#          rise, which is what a new interferer or a failing antenna looks like.
#
# =============================================================================

"""Band level floor rise, jamming and overload tracking."""

import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import numpy as np

# Visits before the reference floor of a segment is trusted.
REFERENCE_WARMUP_VISITS = 50

# Reference tracking rate while no rise is in progress. Slow, so that a
# jammer ramping up over minutes is still measured against the quiet floor.
REFERENCE_ALPHA = 0.005

# Consecutive evaluations a condition must hold to open, and be absent to close.
OPEN_EVALUATIONS = 3
CLOSE_EVALUATIONS = 5

# Overload opens when this many of the last OVERLOAD_WINDOW visits of a segment
# were judged a level shift by the detector.
OVERLOAD_WINDOW = 5
OVERLOAD_HITS = 3

# Seconds after jamming or overload clears during which the band is still
# treated as disturbed. The detector floor takes a moment to settle back, and
# during that settle it produces both false emissions and a passing floor rise.
DISTURBANCE_HOLDOFF_S = 10.0


@dataclass
class _SegmentRef:
    reference_db: Optional[float] = None
    visits: int = 0
    rise_db: float = 0.0
    last_overload_count: int = 0
    overload_history: deque = field(default_factory=lambda: deque(maxlen=OVERLOAD_WINDOW))


@dataclass
class _Condition:
    anomaly_id: uuid.UUID
    kind: str
    band: str
    start_hz: int
    stop_hz: int
    first_seen: float
    last_seen: float
    magnitude_db: float
    active: bool = False
    hold: int = 0
    miss: int = 0


class AnomalyTracker:
    """Fed once per processed frame. Returns anomaly transitions."""

    def __init__(self, jamming_rise_db: float = 10.0, jamming_fraction: float = 0.6):
        self.jamming_rise_db = float(jamming_rise_db)
        self.floor_rise_db = max(3.0, self.jamming_rise_db / 2.0)
        self.jamming_fraction = float(jamming_fraction)
        self._segments: Dict[int, _SegmentRef] = {}
        self._band_segments: Dict[str, List] = {}
        self._conditions: Dict[tuple, _Condition] = {}
        self._disturbed_until: Dict[str, float] = {}

    def band_disturbed(self, band: str, now: float) -> bool:
        """True while a band is jammed or overloaded, and briefly afterwards.

        Detections in a disturbed band describe the disturbance rather than any
        transmitter, so the sensor drops them instead of reporting hundreds of
        false emissions during a jamming event.
        """
        for (kind, key), cond in self._conditions.items():
            if not cond.active or kind not in ("jamming", "overload"):
                continue
            if cond.band == band:
                return True
        return now < self._disturbed_until.get(band, 0.0)

    def set_plan(self, segments) -> None:
        self._segments = {}
        self._band_segments = {}
        for seg in segments:
            self._band_segments.setdefault(seg.band_name, []).append(seg)
        self._conditions = {}

    def open_conditions(self) -> List[_Condition]:
        return [c for c in self._conditions.values() if c.active]

    def observe(self, segment, floor: Optional[np.ndarray], overload_count: int,
                timestamp: float) -> List[Dict]:
        if floor is None or floor.size == 0:
            return []
        ref = self._segments.setdefault(segment.segment_id, _SegmentRef())
        current = float(np.median(floor))
        ref.visits += 1
        if ref.reference_db is None:
            ref.reference_db = current
        rise = current - ref.reference_db
        ref.rise_db = rise if ref.visits > REFERENCE_WARMUP_VISITS else 0.0
        # Frozen while risen, so the jammer is never learned as quiet.
        if ref.visits <= REFERENCE_WARMUP_VISITS or rise < self.floor_rise_db / 2.0:
            ref.reference_db += REFERENCE_ALPHA * (current - ref.reference_db) \
                if ref.visits > REFERENCE_WARMUP_VISITS else (current - ref.reference_db) / ref.visits

        overloaded = overload_count > ref.last_overload_count
        ref.last_overload_count = overload_count
        ref.overload_history.append(1 if overloaded else 0)

        transitions: List[Dict] = []
        band = segment.band_name
        members = self._band_segments.get(band, [segment])
        rises = [self._segments[s.segment_id].rise_db for s in members if s.segment_id in self._segments]
        if len(rises) == len(members):
            jam_fraction = sum(1 for r in rises if r >= self.jamming_rise_db) / float(len(members))
            rise_fraction = sum(1 for r in rises if r >= self.floor_rise_db) / float(len(members))
            span = (min(s.usable_start_hz for s in members), max(s.usable_stop_hz for s in members))
            magnitude = float(max(rises)) if rises else 0.0
            transitions += self._step(("jamming", band), "jamming", band, span,
                                      jam_fraction >= self.jamming_fraction, magnitude, timestamp)
            jam_active = self._conditions.get(("jamming", band))
            rise_present = (rise_fraction >= self.jamming_fraction and
                            not (jam_active is not None and jam_active.active) and
                            timestamp >= self._disturbed_until.get(band, 0.0))
            transitions += self._step(("floor_rise", band), "floor_rise", band, span,
                                      rise_present, magnitude, timestamp)

        seg_span = (segment.usable_start_hz, segment.usable_stop_hz)
        transitions += self._step(("overload", segment.segment_id), "overload", band, seg_span,
                                  sum(ref.overload_history) >= OVERLOAD_HITS,
                                  float(sum(ref.overload_history)), timestamp)
        return transitions

    def _step(self, key, kind, band, span, present: bool, magnitude: float,
              timestamp: float) -> List[Dict]:
        cond = self._conditions.get(key)
        if cond is None:
            if not present:
                return []
            cond = _Condition(anomaly_id=uuid.uuid4(), kind=kind, band=band,
                              start_hz=int(span[0]), stop_hz=int(span[1]),
                              first_seen=timestamp, last_seen=timestamp, magnitude_db=magnitude)
            self._conditions[key] = cond
        out: List[Dict] = []
        if present:
            cond.miss = 0
            cond.last_seen = timestamp
            cond.magnitude_db = max(cond.magnitude_db, magnitude)
            cond.hold += 1
            if not cond.active and cond.hold >= OPEN_EVALUATIONS:
                cond.active = True
                out.append(self._as_dict(cond, "open"))
            elif cond.active:
                out.append(self._as_dict(cond, "update"))
        else:
            cond.miss += 1
            if not cond.active:
                del self._conditions[key]
            elif cond.miss >= CLOSE_EVALUATIONS:
                out.append(self._as_dict(cond, "close"))
                del self._conditions[key]
                if kind in ("jamming", "overload"):
                    self._disturbed_until[band] = timestamp + DISTURBANCE_HOLDOFF_S
        return out

    @staticmethod
    def _as_dict(cond: _Condition, phase: str) -> Dict:
        return {"phase": phase, "anomaly_id": cond.anomaly_id, "kind": cond.kind,
                "band": cond.band, "start_hz": cond.start_hz, "stop_hz": cond.stop_hz,
                "magnitude_db": round(cond.magnitude_db, 2), "first_seen": cond.first_seen,
                "last_seen": cond.last_seen}
