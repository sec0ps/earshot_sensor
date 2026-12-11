#!/usr/bin/env python3
# =============================================================================
# Location: earshot/survey.py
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
# Purpose: Builds a baseline survey, the inventory of every emitter heard at a
#          site over a survey period.
#
#          Emissions fold into one record per emitter, by named channel where
#          the band plan gives one and otherwise by frequency within half a
#          12.5 kHz channel. Each record keeps hits, airtime, bandwidth, typical
#          and peak level and the local hours it was heard in. That is what an
#          analyst needs to decide whether an emitter belongs, and what the
#          baseline matcher needs to tell normal from deviation later.
#
# =============================================================================

"""Baseline survey accumulation and export."""

import time
from typing import Dict, List, Optional

from earshot_protocol.models import Baseline, BaselineEmitter

from .rules import local_hour

MATCH_HZ = 6250.0


class SurveyBuilder:
    def __init__(self, duration_s: float, tz_name: str, command_id=None):
        self.started = time.time()
        self.ends = self.started + float(duration_s)
        self.tz_name = tz_name
        self.command_id = command_id
        self.records: List[Dict] = []

    @property
    def finished(self) -> bool:
        return time.time() >= self.ends

    def add(self, record: Dict, phase: str, duration_s: float, timestamp: float) -> None:
        hz = float(record["center_hz"])
        channel = record.get("channel") or ""
        entry = None
        for candidate in self.records:
            if channel and candidate["channel"] == channel:
                entry = candidate
                break
            if not channel and not candidate["channel"] and abs(candidate["center_hz"] - hz) <= MATCH_HZ:
                entry = candidate
                break
        if entry is None:
            entry = {"center_hz": hz, "channel": channel, "band": record.get("band", ""),
                     "family": record.get("family", ""), "hits": 0, "airtime_s": 0.0,
                     "occupied_bw_hz": 0.0, "peak_dbfs": -200.0, "level_sum": 0.0,
                     "hours": set(), "first_seen": timestamp, "last_seen": timestamp,
                     "occupancy": record.get("occupancy", "")}
            self.records.append(entry)
        if phase == "open":
            entry["hits"] += 1
            entry["center_hz"] += (hz - entry["center_hz"]) / float(entry["hits"])
            entry["level_sum"] += float(record["peak_dbfs"])
        if phase == "close":
            entry["airtime_s"] += float(duration_s)
        entry["occupied_bw_hz"] = max(entry["occupied_bw_hz"], float(record["occupied_bw_hz"]))
        entry["peak_dbfs"] = max(entry["peak_dbfs"], float(record["peak_dbfs"]))
        entry["hours"].add(local_hour(timestamp, self.tz_name))
        entry["last_seen"] = max(entry["last_seen"], timestamp)
        if record.get("occupancy"):
            entry["occupancy"] = record["occupancy"]

    def result(self) -> Dict:
        elapsed = max(1.0, time.time() - self.started)
        emitters = []
        for i, e in enumerate(sorted(self.records, key=lambda r: r["center_hz"]), start=1):
            hits = max(1, e["hits"])
            emitters.append({
                "emitter_id": "e{0:04d}".format(i),
                "center_hz": int(round(e["center_hz"])),
                "channel": e["channel"], "band": e["band"], "family": e["family"],
                "hits": e["hits"], "airtime_s": round(e["airtime_s"], 1),
                "duty_cycle": round(min(1.0, e["airtime_s"] / elapsed), 4),
                "occupied_bw_hz": round(e["occupied_bw_hz"], 1),
                "typical_peak_dbfs": round(e["level_sum"] / hits, 1) if e["hits"] else round(e["peak_dbfs"], 1),
                "max_peak_dbfs": round(e["peak_dbfs"], 1),
                "active_hours": sorted(e["hours"]),
                "occupancy": e["occupancy"],
                "first_seen": e["first_seen"], "last_seen": e["last_seen"],
            })
        return {"started_at": self.started, "ended_at": time.time(), "duration_s": round(elapsed, 1),
                "timezone": self.tz_name, "emitters": emitters}


def baseline_from_survey(survey: Dict, version: int, approved_by: str = "",
                         all_hours: bool = False) -> Baseline:
    """Turn a survey into an approved baseline. Used by standalone mode.

    In managed mode an analyst reviews the survey in the console first. A
    standalone operator approves the whole survey with --apply-baseline.
    Active hours are only kept for surveys long enough to have seen a full day.
    """
    from datetime import datetime, timezone
    keep_hours = (not all_hours) and survey.get("duration_s", 0) >= 86400
    return Baseline(
        version=version,
        approved_at=datetime.now(timezone.utc),
        approved_by=approved_by,
        emitters=[BaselineEmitter(
            emitter_id=e["emitter_id"], center_hz=e["center_hz"],
            occupied_bw_hz=e["occupied_bw_hz"] or None,
            typical_peak_dbfs=e["typical_peak_dbfs"], family=e.get("family", ""),
            label=e.get("channel", ""),
            active_hours=e["active_hours"] if keep_hours else [])
            for e in survey["emitters"]],
    )
