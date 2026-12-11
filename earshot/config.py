#!/usr/bin/env python3
# =============================================================================
# Location: earshot/config.py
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
# Purpose: Sensor configuration and the data directory layout.
#
#          Standalone and managed mode use the same configuration schema, the
#          SensorConfig model from the protocol package. In standalone mode it
#          is read from earshot_sensor.json in the data directory. In managed
#          mode it arrives from the console and is kept in managed/ so the
#          sensor restarts on the last applied version when the console is
#          unreachable. One schema means one code path for applying it.
#
# =============================================================================

"""Configuration loading, defaults and band plan conversion."""

import dataclasses
import json
import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from earshot_protocol.models import (
    BandSpec, BaselineStatus, CaptureConfig, ChannelBlock, GainProfile, Occupancy, Rule,
    RuleMatch, SensorConfig, Severity,
)

from . import band_plan

LOG = logging.getLogger(__name__)

STANDALONE_CONFIG_NAME = "earshot_sensor.json"

# Bands in the generated default configuration. The US handheld allocations
# carry the most common unlicensed and lightly licensed voice traffic, and the
# two ISM bands carry keyfobs, alarm sensors, telemetry and most low power data
# links. Together they plan to a handful of segments and revisit in well under
# 100 ms, so short bursts are caught.
DEFAULT_PRESET_KEYS = ("us_handheld",)
DEFAULT_EXTRA_BANDS = (
    BandSpec(name="ISM 433", start_hz=433_050_000, stop_hz=434_790_000,
             antenna="UHF whip"),
    BandSpec(name="ISM 915", start_hz=902_000_000, stop_hz=928_000_000,
             antenna="900 MHz whip"),
)


# Rules in a generated configuration. Before a baseline exists, a transmitter
# the detector has not seen on that frequency before alerts at low severity.
# Once a baseline is approved, anything not in it alerts at medium, and a known
# emitter behaving differently alerts at medium too. Operators raise severity
# for their own protected ranges with rules of their own.
DEFAULT_RULES = (
    Rule(rule_id="default.new_emitter", rev=1, name="New emitter, no baseline yet",
         severity=Severity.LOW,
         match=RuleMatch(occupancy=[Occupancy.NEW], baseline_status=[BaselineStatus.NO_BASELINE])),
    Rule(rule_id="default.unknown_emitter", rev=1, name="Emitter not in site baseline",
         severity=Severity.MEDIUM, match=RuleMatch(baseline_status=[BaselineStatus.UNKNOWN])),
    Rule(rule_id="default.deviation", rev=1, name="Known emitter outside its normal profile",
         severity=Severity.MEDIUM, match=RuleMatch(baseline_status=[BaselineStatus.DEVIATION])),
)


@dataclass
class DataPaths:
    """Every file the sensor writes, rooted in one data directory."""

    root: Path

    @property
    def database(self) -> Path:
        return self.root / "earshot.db"

    @property
    def standalone_config(self) -> Path:
        return self.root / STANDALONE_CONFIG_NAME

    @property
    def managed(self) -> Path:
        return self.root / "managed"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def artifacts(self) -> Path:
        return self.root / "artifacts"

    @property
    def surveys(self) -> Path:
        return self.root / "surveys"

    def ensure(self) -> "DataPaths":
        for directory in (self.root, self.managed, self.logs, self.artifacts, self.surveys):
            directory.mkdir(parents=True, exist_ok=True)
        # The managed directory holds the client private key.
        try:
            os.chmod(self.managed, 0o700)
        except OSError:
            pass
        return self


def _band_to_spec(band: band_plan.Band) -> BandSpec:
    return BandSpec(
        name=band.name,
        start_hz=band.start_hz,
        stop_hz=band.stop_hz,
        channel_spacing_hz=band.channel_spacing_hz,
        channels=[ChannelBlock(prefix=b.prefix, first_hz=b.first_hz, spacing_hz=b.spacing_hz,
                               count=b.count, first_number=b.first_number)
                  for b in band.channels],
        antenna=band.antenna_note,
        modulation=band.modulation or band_plan.expected_modulation(band),
    )


def bands_from_presets(keys) -> List[BandSpec]:
    specs: List[BandSpec] = []
    for key in keys:
        preset = band_plan.get_preset(key)
        specs.extend(_band_to_spec(band) for band in preset.bands)
    return specs


def default_config(preset_keys=DEFAULT_PRESET_KEYS, extra=DEFAULT_EXTRA_BANDS) -> SensorConfig:
    """Configuration written on first standalone start."""
    bands = bands_from_presets(preset_keys) + list(extra)
    return SensorConfig(
        version=1,
        site_id=uuid.uuid4(),
        sensor_name=os.uname().nodename if hasattr(os, "uname") else "earshot",
        capture=CaptureConfig(bands=bands, gain=GainProfile()),
        rules=list(DEFAULT_RULES),
    )


def write_config(config: SensorConfig, path: Path) -> None:
    """Write atomically so a crash mid write never leaves a truncated file."""
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(config.model_dump_json(indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_config(path: Path) -> SensorConfig:
    with open(path, "r", encoding="utf-8") as handle:
        return SensorConfig.model_validate(json.load(handle))


def load_or_create_standalone(paths: DataPaths, preset_keys=None) -> SensorConfig:
    path = paths.standalone_config
    if path.exists():
        return load_config(path)
    config = default_config(preset_keys or DEFAULT_PRESET_KEYS)
    write_config(config, path)
    LOG.info("wrote default configuration to %s, edit it to change the band plan", path)
    return config


def to_bands(capture: CaptureConfig) -> List[band_plan.Band]:
    """Convert configured bands into the planner's Band type."""
    bands = []
    for spec in capture.bands:
        bands.append(band_plan.Band(
            name=spec.name,
            start_hz=int(spec.start_hz),
            stop_hz=int(spec.stop_hz),
            channel_spacing_hz=spec.channel_spacing_hz,
            antenna_note=spec.antenna,
            channels=tuple(band_plan.ChannelBlock(
                prefix=c.prefix, first_hz=int(c.first_hz), spacing_hz=int(c.spacing_hz),
                count=int(c.count), first_number=int(c.first_number)) for c in spec.channels),
            modulation=spec.modulation.upper(),
        ))
    return bands


# Offset applied to every tuner center. The HackRF's DC spike is masked over a
# few bins at the tuner center, which makes that exact frequency invisible. The
# planner centers a segment on the middle of its band, and many bands are
# symmetric around their busiest frequency, 433.92 MHz in the 433 MHz ISM band
# being the worst case. Moving the center half of a 12.5 kHz channel off puts
# the mask between raster points. At sample rates up to 8 MS/s the mask is
# narrower than that half channel, so no 12.5 or 25 kHz channel falls inside it.
DC_OFFSET_HZ = 6250


def plan(capture: CaptureConfig, open_frames: int = band_plan.DEFAULT_DETECT_DWELL_FRAMES
         ) -> Tuple[List[band_plan.Band], List[band_plan.Segment], band_plan.SweepMetrics]:
    """Bands, the segments the sweeper walks, and what that plan can observe."""
    bands = to_bands(capture)
    segments = [dataclasses.replace(s, center_hz=s.center_hz + DC_OFFSET_HZ)
                for s in band_plan.plan_segments(bands)]
    metrics = band_plan.sweep_metrics(segments, detect_dwell_frames=open_frames)
    return bands, segments, metrics


def capture_gain(config: SensorConfig):
    """Protocol gain profile as the capture layer's GainProfile."""
    from .capture import GainProfile as CaptureGain
    g = config.capture.gain
    return CaptureGain(amp_db=int(g.amp_db), lna_db=int(g.lna_db), vga_db=int(g.vga_db)).clamp()


def find_band(bands: List[band_plan.Band], name: str) -> Optional[band_plan.Band]:
    for band in bands:
        if band.name == name:
            return band
    return None
