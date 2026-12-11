#!/usr/bin/env python3
# =============================================================================
# Location: earshot/rules.py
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
# Purpose: Rule evaluation, watch and ignore lists and baseline matching.
#
#          A rule is an AND of simple predicates and every predicate left empty
#          matches anything, so a rule with nothing set matches everything. A
#          rule that names predicates only an emission can have, such as SNR or
#          identified family, never matches an anomaly, and a rule naming
#          anomaly kinds never matches an emission.
#
#          Times of day are the site's local hours, because "after hours" is a
#          local idea and a sensor clock runs in UTC.
#
# =============================================================================

"""Rule, flag and baseline evaluation for emissions and anomalies."""

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from earshot_protocol.models import (
    Baseline, BaselineMatch, BaselineStatus, FrequencyFlag, Rule, RuleHit, Severity,
)

LOG = logging.getLogger(__name__)

SEVERITY_ORDER = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
                  Severity.HIGH: 3, Severity.CRITICAL: 4}

WATCH_RULE_ID = "flag.watch"

# Deviation thresholds against a baseline emitter.
DEVIATION_BW_FACTOR = 2.0
DEVIATION_LEVEL_DB = 10.0


def severity_rank(severity: Severity) -> int:
    return SEVERITY_ORDER.get(Severity(severity), 0)


def max_severity(hits: List[RuleHit]) -> Optional[Severity]:
    if not hits:
        return None
    return max((h.severity for h in hits), key=severity_rank)


def local_hour(timestamp: float, tz_name: str) -> int:
    try:
        from zoneinfo import ZoneInfo
        zone = ZoneInfo(tz_name)
    except Exception:
        zone = timezone.utc
    return datetime.fromtimestamp(timestamp, tz=zone).hour


class RuleSet:
    """Compiled rules, flags and baseline for one configuration version."""

    def __init__(self, rules: List[Rule], flags: List[FrequencyFlag],
                 baseline: Optional[Baseline], tz_name: str = "UTC"):
        self.rules = [r for r in rules if r.enabled]
        self.watch = [f for f in flags if f.kind == "watch"]
        self.ignore = [f for f in flags if f.kind == "ignore"]
        self.baseline = baseline
        self.tz_name = tz_name or "UTC"

    # -- flags ---------------------------------------------------------------

    @staticmethod
    def _flag_hit(flags: List[FrequencyFlag], hz: float) -> Optional[FrequencyFlag]:
        for flag in flags:
            if abs(hz - flag.center_hz) <= flag.tolerance_hz:
                return flag
        return None

    def ignored(self, hz: float) -> bool:
        return self._flag_hit(self.ignore, hz) is not None

    def watched(self, hz: float) -> Optional[FrequencyFlag]:
        return self._flag_hit(self.watch, hz)

    # -- baseline --------------------------------------------------------------

    def match_baseline(self, hz: float, bw_hz: float, peak_dbfs: float,
                       timestamp: float) -> BaselineMatch:
        if self.baseline is None:
            return BaselineMatch(status=BaselineStatus.NO_BASELINE)
        best = None
        best_distance = None
        for emitter in self.baseline.emitters:
            distance = abs(hz - emitter.center_hz)
            if distance <= emitter.tolerance_hz and (best_distance is None or distance < best_distance):
                best, best_distance = emitter, distance
        if best is None:
            return BaselineMatch(status=BaselineStatus.UNKNOWN,
                                 baseline_version=self.baseline.version)

        reasons = []
        if best.occupied_bw_hz and bw_hz > best.occupied_bw_hz * DEVIATION_BW_FACTOR:
            reasons.append("bandwidth {0:.1f} kHz against {1:.1f} kHz baseline".format(
                bw_hz / 1e3, best.occupied_bw_hz / 1e3))
        if best.typical_peak_dbfs is not None and peak_dbfs > best.typical_peak_dbfs + DEVIATION_LEVEL_DB:
            reasons.append("level {0:.1f} dBFS against {1:.1f} dBFS baseline".format(
                peak_dbfs, best.typical_peak_dbfs))
        if best.active_hours:
            hour = local_hour(timestamp, self.tz_name)
            if hour not in best.active_hours:
                reasons.append("heard at {0:02d}00 local, outside its normal hours".format(hour))
        status = BaselineStatus.DEVIATION if reasons else BaselineStatus.KNOWN
        return BaselineMatch(status=status, baseline_version=self.baseline.version,
                             emitter_id=best.emitter_id, detail="; ".join(reasons))

    # -- rules ---------------------------------------------------------------

    def evaluate_emission(self, record: Dict, timestamp: float) -> Tuple[List[RuleHit], bool]:
        """Rule hits for an emission, and whether a suppress rule matched.

        record carries band, center_hz, snr_db, duration_s, occupied_bw_hz,
        occupancy, baseline_status and family.
        """
        hour = local_hour(timestamp, self.tz_name)
        hits: List[RuleHit] = []
        suppressed = False
        for rule in self.rules:
            m = rule.match
            if m.anomaly_kinds:
                continue
            if m.bands and record.get("band") not in m.bands:
                continue
            if m.ranges_hz and not any(lo <= record["center_hz"] <= hi for lo, hi in m.ranges_hz):
                continue
            if m.min_snr_db is not None and record["snr_db"] < m.min_snr_db:
                continue
            if m.min_duration_s is not None and record["duration_s"] < m.min_duration_s:
                continue
            if m.max_duration_s is not None and record["duration_s"] > m.max_duration_s:
                continue
            if m.min_bw_hz is not None and record["occupied_bw_hz"] < m.min_bw_hz:
                continue
            if m.max_bw_hz is not None and record["occupied_bw_hz"] > m.max_bw_hz:
                continue
            if m.occupancy and record.get("occupancy") not in [o.value for o in m.occupancy]:
                continue
            if m.baseline_status and record.get("baseline_status") not in [b.value for b in m.baseline_status]:
                continue
            if m.families and (record.get("family") or "") not in m.families:
                continue
            if m.hours and hour not in m.hours:
                continue
            if rule.action == "suppress":
                suppressed = True
                continue
            hits.append(RuleHit(rule_id=rule.rule_id, rule_rev=rule.rev, severity=rule.severity,
                                message=rule.message or rule.name))

        flag = self.watched(record["center_hz"])
        if flag is not None:
            hits.append(RuleHit(rule_id=WATCH_RULE_ID, rule_rev=1, severity=Severity.HIGH,
                                message="watched frequency {0}".format(
                                    flag.label or "{0:.4f} MHz".format(flag.center_hz / 1e6))))
        return hits, suppressed

    def evaluate_anomaly(self, kind: str, band: str, start_hz: int, stop_hz: int,
                         timestamp: float) -> Tuple[List[RuleHit], bool]:
        hour = local_hour(timestamp, self.tz_name)
        hits: List[RuleHit] = []
        suppressed = False
        for rule in self.rules:
            m = rule.match
            if not m.anomaly_kinds or kind not in [k.value for k in m.anomaly_kinds]:
                continue
            emission_only = (m.min_snr_db, m.min_duration_s, m.max_duration_s,
                             m.min_bw_hz, m.max_bw_hz)
            if any(v is not None for v in emission_only) or m.occupancy or m.baseline_status or m.families:
                continue
            if m.bands and band not in m.bands:
                continue
            if m.ranges_hz and not any(lo < stop_hz and hi > start_hz for lo, hi in m.ranges_hz):
                continue
            if m.hours and hour not in m.hours:
                continue
            if rule.action == "suppress":
                suppressed = True
                continue
            hits.append(RuleHit(rule_id=rule.rule_id, rule_rev=rule.rev, severity=rule.severity,
                                message=rule.message or rule.name))
        return hits, suppressed


# Default severity for an anomaly no rule covers. Jamming is reported even with
# an empty rule set, since a sensor that is being jammed is not detecting
# anything else and the operator needs to know that regardless of configuration.
DEFAULT_ANOMALY_SEVERITY = {"jamming": Severity.HIGH, "floor_rise": Severity.MEDIUM,
                            "overload": Severity.MEDIUM}
