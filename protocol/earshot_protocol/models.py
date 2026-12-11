#!/usr/bin/env python3
# =============================================================================
# Location: protocol/earshot_protocol/models.py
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
# Purpose: Wire format of the sensor to console protocol. Every message that
#          crosses between an Earshot sensor and the Earshot console
#          is defined here and nowhere else. The sensor and the console both
#          import this module, so a field changed here changes on both sides at
#          once and the two cannot drift apart.
#
#          Receivers ignore fields they do not know. A minor protocol version
#          may add optional fields and a sensor one minor version ahead of the
#          console still validates. Removing a field, renaming one or changing
#          its meaning is a major version change and moves the routes from /v1
#          to /v2.
#
#          Power is reported in dBFS, relative to converter full scale at the
#          gain in use. It is not dBm. A sensor that has been calibrated against
#          a reference carries the offset in RfContext and the console does the
#          conversion, so an uncalibrated level is never presented as absolute.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and
#             non-infringement. In no event shall the authors or copyright
#             holders be liable for any claim, damages, or other liability,
#             whether in an action of contract, tort, or otherwise, arising
#             from, out of, or in connection with the software or the use or
#             other dealings in the software.
#
# =============================================================================

"""Pydantic models for every message exchanged between sensor and console."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Dict, List, Literal, Optional, Union
from uuid import UUID, uuid4

from pydantic import (
    AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator,
)

PROTOCOL_VERSION = "1.0"

# Ceiling on events per batch. Large enough that a sensor draining a spool after
# an outage catches up in reasonable time, small enough that one batch never
# approaches the request body limit at the reverse proxy.
MAX_EVENTS_PER_BATCH = 500

# Longest on demand IQ capture a command may ask for. At 20 MS/s of 8 bit IQ this
# is roughly 1.2 GB, which is already more than a cellular backhaul should be
# asked to move.
MAX_IQ_CAPTURE_S = 30.0

# HackRF tuning range. Other front ends are narrower and the sensor rejects what
# its own hardware cannot reach, but nothing outside this range is ever valid.
MIN_FREQUENCY_HZ = 1_000_000
MAX_FREQUENCY_HZ = 6_000_000_000

FrequencyHz = Annotated[int, Field(ge=MIN_FREQUENCY_HZ, le=MAX_FREQUENCY_HZ)]
MeasuredHz = Annotated[float, Field(ge=MIN_FREQUENCY_HZ, le=MAX_FREQUENCY_HZ)]
Confidence = Annotated[float, Field(ge=0.0, le=1.0)]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class WireModel(BaseModel):
    """Base for every protocol message.

    Unknown fields are ignored rather than rejected, which is what lets a newer
    sensor talk to an older console within one major version.
    """

    model_config = ConfigDict(extra="ignore", populate_by_name=True,
                              use_enum_values=False)


# =============================================================================
# Enumerations
# =============================================================================

class SensorMode(str, Enum):
    STANDALONE = "standalone"
    MANAGED = "managed"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TimeSource(str, Enum):
    """Where the sensor clock is disciplined from.

    Cross sensor correlation weighs events by this. GPS gives tens of
    nanoseconds, NTP over a WAN gives milliseconds, and an undisciplined clock
    can be minutes out, which is enough to correlate the wrong transmissions.
    """

    GPS = "gps"
    PTP = "ptp"
    NTP = "ntp"
    RTC = "rtc"
    UNSYNCED = "unsynced"


class SweepState(str, Enum):
    RUNNING = "running"
    PARKED = "parked"
    STOPPED = "stopped"
    FAULT = "fault"


class ConfigState(str, Enum):
    APPLIED = "applied"
    PENDING = "pending"
    REJECTED = "rejected"


class EmissionPhase(str, Enum):
    """Lifecycle of one transmission.

    Open is sent when the detector first confirms a transmission, so an alert does
    not wait for the transmitter to key off. Update is sent while it stays up, at
    the interval the reporting policy sets, so a jammer or a stuck carrier that
    never closes is still visible. Close carries the final duration and the
    averaged measurement.
    """

    OPEN = "open"
    UPDATE = "update"
    CLOSE = "close"


class Occupancy(str, Enum):
    """How routinely this frequency is occupied, from the detector's own history."""

    UNKNOWN = "unknown"
    PERSISTENT = "persistent"
    INTERMITTENT = "intermittent"
    NEW = "new"


class BaselineStatus(str, Enum):
    """Result of matching an emission against the site baseline.

    Known matches an approved emitter. Deviation matches an emitter by frequency
    but differs from it in bandwidth, level or schedule. Unknown matches nothing.
    """

    KNOWN = "known"
    DEVIATION = "deviation"
    UNKNOWN = "unknown"
    NO_BASELINE = "no_baseline"


class IdentificationMethod(str, Enum):
    BAND_PLAN = "band_plan"
    RULE = "rule"
    DECODER = "decoder"
    CLASSIFIER = "classifier"
    OPERATOR = "operator"


class AnomalyKind(str, Enum):
    JAMMING = "jamming"
    FLOOR_RISE = "floor_rise"
    OVERLOAD = "overload"


class SensorEventKind(str, Enum):
    STARTED = "started"
    STOPPING = "stopping"
    SDR_DISCONNECTED = "sdr_disconnected"
    SDR_RECONNECTED = "sdr_reconnected"
    SWEEP_STALL = "sweep_stall"
    CLOCK_UNSYNCED = "clock_unsynced"
    CLOCK_RESYNCED = "clock_resynced"
    SPOOL_OVERFLOW = "spool_overflow"
    CONFIG_APPLIED = "config_applied"
    CONFIG_REJECTED = "config_rejected"
    BASELINE_COMPLETE = "baseline_complete"
    TAMPER = "tamper"


class CommandType(str, Enum):
    REBASELINE = "rebaseline"
    CAPTURE_IQ = "capture_iq"
    RESTART_SWEEP = "restart_sweep"
    CALIBRATE_PPM = "calibrate_ppm"
    UPLOAD_LOGS = "upload_logs"
    UPDATE_SOFTWARE = "update_software"
    UNENROLL = "unenroll"


class CommandStatus(str, Enum):
    ACCEPTED = "accepted"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ArtifactKind(str, Enum):
    IQ_SIGMF = "iq_sigmf"
    LOG_BUNDLE = "log_bundle"
    BASELINE_SURVEY = "baseline_survey"


class ReportingMode(str, Enum):
    """What the sensor sends upstream.

    Alerts only sends emissions that hit a rule, plus every anomaly and sensor
    event. All emissions sends every open and close the detector produces, which
    the console needs while building a baseline and for spectrum inventory.
    """

    ALERTS_ONLY = "alerts_only"
    ALL_EMISSIONS = "all_emissions"


# =============================================================================
# Shared structures
# =============================================================================

class Position(WireModel):
    latitude: float = Field(ge=-90.0, le=90.0)
    longitude: float = Field(ge=-180.0, le=180.0)
    altitude_m: Optional[float] = None
    # Horizontal accuracy. A fixed sensor whose position was typed in at
    # installation reports the surveyor's estimate here.
    accuracy_m: Optional[float] = Field(default=None, ge=0.0)
    source: Literal["gps", "configured"] = "configured"


class GainProfile(WireModel):
    """HackRF three stage gain. Other front ends map onto the nearest stages."""

    amp_db: Literal[0, 14] = 0
    lna_db: int = Field(default=16, ge=0, le=40, multiple_of=8)
    vga_db: int = Field(default=20, ge=0, le=62, multiple_of=2)


class SdrDevice(WireModel):
    driver: str = "hackrf"
    serial: str = ""
    board: str = ""
    firmware: str = ""


class HardwareInfo(WireModel):
    sdrs: List[SdrDevice] = Field(default_factory=list)
    cpu_model: str = ""
    arch: str = ""
    memory_mb: Optional[int] = None
    os: str = ""
    gps_present: bool = False


class SoftwareInfo(WireModel):
    sensor_version: str
    protocol_version: str = PROTOCOL_VERSION
    sdr_library: str = ""
    python_version: str = ""


class RfContext(WireModel):
    """Receiver state at the time of an observation.

    Without this a level reading cannot be interpreted later, since the same
    signal reads differently at a different gain or through a different antenna.
    """

    gain: GainProfile
    antenna: str = ""
    sample_rate_hz: int = Field(gt=0)
    rbw_hz: float = Field(gt=0.0)
    ppm_correction: float = 0.0
    # Added to dBFS to obtain dBm at the antenna port. Present only when the
    # sensor has been calibrated against a reference at this gain.
    dbfs_to_dbm_offset_db: Optional[float] = None


class RuleHit(WireModel):
    rule_id: str
    rule_rev: int = Field(ge=1)
    severity: Severity
    message: str = ""


class Identification(WireModel):
    """What the emission is believed to be.

    Family is the broad protocol or service (DMR, P25, POCSAG, LoRa, OOK, FM
    voice). Label is the specific identity where one is known (a named site
    repeater, a known keyfob). Decoded carries protocol fields lifted from the
    signal, such as a DMR color code or a POCSAG capcode, and is free form
    because every decoder reports different fields.
    """

    family: str
    label: str = ""
    modulation: str = ""
    confidence: Confidence
    method: IdentificationMethod
    decoder: str = ""
    decoded: Dict[str, Any] = Field(default_factory=dict)


class BaselineMatch(WireModel):
    status: BaselineStatus
    baseline_version: Optional[int] = None
    emitter_id: Optional[str] = None
    detail: str = ""


# =============================================================================
# Events (sensor to console)
# =============================================================================

class _EventBase(WireModel):
    # Generated on the sensor. Uniqueness makes resubmission after a lost
    # acknowledgement harmless, since the console discards a duplicate id.
    event_id: UUID = Field(default_factory=uuid4)
    # Monotonic per sensor, never reset while the sensor stays enrolled. The
    # console uses gaps in it to tell how many events were lost.
    seq: int = Field(ge=1)
    observed_at: AwareDatetime
    position: Optional[Position] = None


class EmissionEvent(_EventBase):
    type: Literal["emission"] = "emission"
    phase: EmissionPhase
    # Stable across the open, update and close of one transmission.
    emission_id: UUID
    band: str = ""
    channel: str = ""
    center_hz: MeasuredHz
    # Mean of the per visit centers. Use this for anything needing frequency
    # precision, since a single visit's centroid moves with the modulation.
    center_mean_hz: MeasuredHz
    occupied_bw_hz: float = Field(ge=0.0)
    peak_dbfs: float
    floor_dbfs: float
    snr_db: float
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    duration_s: float = Field(ge=0.0)
    frame_count: int = Field(ge=1)
    occupancy: Occupancy = Occupancy.UNKNOWN
    baseline: BaselineMatch = Field(
        default_factory=lambda: BaselineMatch(status=BaselineStatus.NO_BASELINE))
    identification: Optional[Identification] = None
    rule_hits: List[RuleHit] = Field(default_factory=list)
    rf: RfContext
    artifact_ids: List[UUID] = Field(default_factory=list)

    @model_validator(mode="after")
    def _times_ordered(self) -> "EmissionEvent":
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen precedes first_seen")
        return self


class AnomalyEvent(_EventBase):
    """A condition across a span of spectrum rather than one transmission.

    Jamming is a raised floor across most of a band. Floor rise is a smaller
    sustained lift that may be a new interferer or a failing antenna. Overload is
    the converter clipping, which makes every reading in the span untrustworthy.
    """

    type: Literal["anomaly"] = "anomaly"
    phase: EmissionPhase
    anomaly_id: UUID
    kind: AnomalyKind
    band: str = ""
    start_hz: FrequencyHz
    stop_hz: FrequencyHz
    magnitude_db: float
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    rule_hits: List[RuleHit] = Field(default_factory=list)
    rf: RfContext

    @model_validator(mode="after")
    def _span_ordered(self) -> "AnomalyEvent":
        if self.stop_hz <= self.start_hz:
            raise ValueError("stop_hz must exceed start_hz")
        return self


class SensorEvent(_EventBase):
    """Something that happened to the sensor itself.

    Tamper is raised for a lost SDR, a moved GPS position or an antenna port
    change the sensor can detect. A sensor that goes quiet is caught by the
    console from missed heartbeats, not from an event, since a dead sensor cannot
    report its own death.
    """

    type: Literal["sensor"] = "sensor"
    kind: SensorEventKind
    severity: Severity = Severity.INFO
    detail: str = ""
    data: Dict[str, Any] = Field(default_factory=dict)


Event = Annotated[Union[EmissionEvent, AnomalyEvent, SensorEvent],
                  Field(discriminator="type")]


class EventBatch(WireModel):
    batch_id: UUID = Field(default_factory=uuid4)
    sent_at: AwareDatetime = Field(default_factory=utc_now)
    events: List[Event] = Field(min_length=1, max_length=MAX_EVENTS_PER_BATCH)

    @model_validator(mode="after")
    def _seq_ascending(self) -> "EventBatch":
        seqs = [event.seq for event in self.events]
        if seqs != sorted(seqs) or len(set(seqs)) != len(seqs):
            raise ValueError("events must be in strictly ascending seq order")
        return self


class RejectedEvent(WireModel):
    event_id: UUID
    seq: int
    error: str


class EventBatchAck(WireModel):
    """Console reply to a batch.

    ack_seq is the highest seq the console has durably stored or deliberately
    discarded. The sensor deletes everything at or below it from its spool. A
    rejected event is acknowledged too and goes to the console's dead letter
    table, because resending an event that failed validation fails the same way
    forever and would wedge the spool behind it.
    """

    batch_id: UUID
    accepted: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    rejected: List[RejectedEvent] = Field(default_factory=list)
    ack_seq: int = Field(ge=0)


# =============================================================================
# Heartbeat
# =============================================================================

class ClockStatus(WireModel):
    source: TimeSource
    synced: bool
    # Estimated offset from true time, from chrony, gpsd or the PTP client.
    offset_ms: Optional[float] = None


class SweepStats(WireModel):
    state: SweepState
    segments: int = Field(ge=0)
    revisit_ms: float = Field(ge=0.0)
    min_reliable_burst_ms: float = Field(ge=0.0)
    frames_per_s: float = Field(ge=0.0)
    overruns_total: int = Field(ge=0)
    dropped_blocks_total: int = Field(ge=0)
    active_emissions: int = Field(ge=0)


class SdrStatus(WireModel):
    connected: bool
    serial: str = ""
    gain: Optional[GainProfile] = None
    ppm_correction: float = 0.0
    bias_tee: bool = False


class HostStats(WireModel):
    cpu_pct: float = Field(ge=0.0)
    memory_pct: float = Field(ge=0.0, le=100.0)
    disk_free_mb: int = Field(ge=0)
    temperature_c: Optional[float] = None
    load_1m: Optional[float] = None


class SpoolStats(WireModel):
    depth: int = Field(ge=0)
    oldest_at: Optional[AwareDatetime] = None
    dropped_total: int = Field(ge=0)
    last_seq: int = Field(ge=0)


class Heartbeat(WireModel):
    sent_at: AwareDatetime = Field(default_factory=utc_now)
    uptime_s: float = Field(ge=0.0)
    mode: SensorMode = SensorMode.MANAGED
    config_version: int = Field(ge=0)
    config_state: ConfigState
    config_error: str = ""
    clock: ClockStatus
    position: Optional[Position] = None
    sweep: SweepStats
    sdr: SdrStatus
    host: HostStats
    spool: SpoolStats
    software: SoftwareInfo
    cert_not_after: Optional[AwareDatetime] = None


class SoftwareTarget(WireModel):
    """A release the console wants installed.

    The signature is Ed25519 over the package SHA-256, made with the Red Cell
    Security release key. The sensor verifies it against the public key compiled
    into the sensor before installing. The console tells the sensor which release
    to run but cannot make it run one that was not signed for release.
    """

    version: str
    url: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str
    min_protocol: str = PROTOCOL_VERSION


# =============================================================================
# Commands (console to sensor, delivered in the heartbeat reply)
# =============================================================================

class _CommandBase(WireModel):
    command_id: UUID = Field(default_factory=uuid4)
    issued_at: AwareDatetime = Field(default_factory=utc_now)
    # A command past this time is reported expired and not run. Stops a sensor
    # that was offline for a day from replaying a stale capture request.
    expires_at: AwareDatetime
    issued_by: str = ""


class RebaselineCommand(_CommandBase):
    type: Literal[CommandType.REBASELINE] = CommandType.REBASELINE
    duration_s: int = Field(ge=600, le=7 * 86400)


class CaptureIqCommand(_CommandBase):
    type: Literal[CommandType.CAPTURE_IQ] = CommandType.CAPTURE_IQ
    center_hz: FrequencyHz
    sample_rate_hz: int = Field(ge=2_000_000, le=20_000_000)
    duration_s: float = Field(gt=0.0, le=MAX_IQ_CAPTURE_S)
    emission_id: Optional[UUID] = None


class RestartSweepCommand(_CommandBase):
    type: Literal[CommandType.RESTART_SWEEP] = CommandType.RESTART_SWEEP


class CalibratePpmCommand(_CommandBase):
    type: Literal[CommandType.CALIBRATE_PPM] = CommandType.CALIBRATE_PPM
    reference_hz: Optional[FrequencyHz] = None


class UploadLogsCommand(_CommandBase):
    type: Literal[CommandType.UPLOAD_LOGS] = CommandType.UPLOAD_LOGS
    since: Optional[AwareDatetime] = None


class UpdateSoftwareCommand(_CommandBase):
    type: Literal[CommandType.UPDATE_SOFTWARE] = CommandType.UPDATE_SOFTWARE
    target: SoftwareTarget


class UnenrollCommand(_CommandBase):
    """Return the sensor to standalone mode and destroy its client key."""

    type: Literal[CommandType.UNENROLL] = CommandType.UNENROLL


Command = Annotated[
    Union[RebaselineCommand, CaptureIqCommand, RestartSweepCommand,
          CalibratePpmCommand, UploadLogsCommand, UpdateSoftwareCommand,
          UnenrollCommand],
    Field(discriminator="type"),
]


class HeartbeatAck(WireModel):
    server_time: AwareDatetime = Field(default_factory=utc_now)
    desired_config_version: int = Field(ge=0)
    heartbeat_interval_s: int = Field(default=30, ge=10, le=600)
    renew_after: Optional[AwareDatetime] = None
    commands: List[Command] = Field(default_factory=list)


class CommandResult(WireModel):
    command_id: UUID
    status: CommandStatus
    finished_at: AwareDatetime = Field(default_factory=utc_now)
    message: str = ""
    artifact_ids: List[UUID] = Field(default_factory=list)


# =============================================================================
# Configuration (console to sensor)
# =============================================================================

class ChannelBlock(WireModel):
    prefix: str
    first_hz: FrequencyHz
    spacing_hz: int = Field(gt=0)
    count: int = Field(ge=1)
    first_number: int = 1


class BandSpec(WireModel):
    name: str = Field(min_length=1)
    start_hz: FrequencyHz
    stop_hz: FrequencyHz
    channel_spacing_hz: Optional[int] = Field(default=None, gt=0)
    channels: List[ChannelBlock] = Field(default_factory=list)
    antenna: str = ""
    # Expected modulation of the service on this band, AM, NBFM or WFM. Used for
    # band plan identification until a decoder confirms otherwise.
    modulation: str = ""

    @model_validator(mode="after")
    def _span_ordered(self) -> "BandSpec":
        if self.stop_hz <= self.start_hz:
            raise ValueError("band {0} stop_hz must exceed start_hz".format(self.name))
        return self


class CaptureConfig(WireModel):
    bands: List[BandSpec] = Field(min_length=1)
    gain: GainProfile = Field(default_factory=GainProfile)
    ppm_correction: float = Field(default=0.0, ge=-100.0, le=100.0)
    # Off unless explicitly set. The bias tee puts 3.3 V on the antenna port,
    # which damages a passive antenna or splitter not built for it.
    bias_tee: bool = False
    sdr_serial: str = ""


class DetectionConfig(WireModel):
    """Burst detector settings.

    threshold_db is the on threshold above the tracked floor. The off threshold
    sits 2 dB below it for hysteresis. The defaults are the detector's tested
    values. With four averaged periodograms a 6 dB on threshold is about 2.7
    standard deviations of a noise bin, and requiring three consecutive visits
    brings the false alarm rate across a sweep below one.
    """

    threshold_db: float = Field(default=6.0, ge=3.0, le=40.0)
    open_frames: int = Field(default=3, ge=1, le=20)
    close_frames: int = Field(default=4, ge=1, le=50)
    min_bins: int = Field(default=2, ge=1, le=64)
    reject_spurs: bool = True
    jamming_floor_rise_db: float = Field(default=10.0, ge=3.0, le=60.0)
    jamming_band_fraction: float = Field(default=0.6, gt=0.0, le=1.0)


class BaselineEmitter(WireModel):
    emitter_id: str
    center_hz: FrequencyHz
    tolerance_hz: int = Field(default=6250, gt=0)
    occupied_bw_hz: Optional[float] = Field(default=None, ge=0.0)
    typical_peak_dbfs: Optional[float] = None
    family: str = ""
    label: str = ""
    # Hours of the site's local day, 0 to 23, in which this emitter is normally
    # heard. Empty means any hour. Activity outside these hours reports as a
    # deviation rather than as known.
    active_hours: List[int] = Field(default_factory=list)

    @field_validator("active_hours")
    @classmethod
    def _hours_valid(cls, hours: List[int]) -> List[int]:
        if any(h < 0 or h > 23 for h in hours):
            raise ValueError("active_hours entries must be 0 to 23")
        return sorted(set(hours))


class Baseline(WireModel):
    version: int = Field(ge=1)
    approved_at: AwareDatetime
    approved_by: str = ""
    emitters: List[BaselineEmitter] = Field(default_factory=list)


class FrequencyFlag(WireModel):
    """A watch or ignore entry.

    Watch raises an alert whenever the frequency is heard. Ignore suppresses it
    entirely, upstream and in local alerting.
    """

    kind: Literal["watch", "ignore"]
    center_hz: FrequencyHz
    tolerance_hz: int = Field(default=6250, gt=0)
    label: str = ""


class RuleMatch(WireModel):
    """Conditions an emission must meet, all of them, for a rule to fire.

    Every field is optional and an absent field matches anything. The rule
    language is deliberately an AND of simple predicates so that it evaluates in
    constant time per emission on a small sensor. Anything needing correlation
    across sensors or over long windows is evaluated on the console instead.
    """

    bands: List[str] = Field(default_factory=list)
    ranges_hz: List[List[int]] = Field(default_factory=list)
    min_snr_db: Optional[float] = None
    min_duration_s: Optional[float] = Field(default=None, ge=0.0)
    max_duration_s: Optional[float] = Field(default=None, ge=0.0)
    min_bw_hz: Optional[float] = Field(default=None, ge=0.0)
    max_bw_hz: Optional[float] = Field(default=None, ge=0.0)
    occupancy: List[Occupancy] = Field(default_factory=list)
    baseline_status: List[BaselineStatus] = Field(default_factory=list)
    families: List[str] = Field(default_factory=list)
    anomaly_kinds: List[AnomalyKind] = Field(default_factory=list)
    # Site local hours, 0 to 23, in which the rule is armed. Empty means always.
    hours: List[int] = Field(default_factory=list)

    @field_validator("ranges_hz")
    @classmethod
    def _ranges_valid(cls, ranges: List[List[int]]) -> List[List[int]]:
        for pair in ranges:
            if len(pair) != 2 or not (MIN_FREQUENCY_HZ <= pair[0] < pair[1] <= MAX_FREQUENCY_HZ):
                raise ValueError("each range must be [start_hz, stop_hz] with start below stop")
        return ranges


class Rule(WireModel):
    rule_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    rev: int = Field(ge=1)
    name: str
    enabled: bool = True
    severity: Severity
    match: RuleMatch
    action: Literal["alert", "suppress"] = "alert"
    capture_iq: bool = False
    message: str = ""


class ReportingPolicy(WireModel):
    mode: ReportingMode = ReportingMode.ALERTS_ONLY
    min_severity: Severity = Severity.LOW
    update_interval_s: int = Field(default=30, ge=5, le=3600)
    # Flood ceiling. Beyond it the sensor aggregates and raises one spool
    # overflow event rather than burying the console during a band opening.
    max_events_per_min: int = Field(default=600, ge=10, le=60000)
    batch_interval_s: int = Field(default=5, ge=1, le=300)
    # Outbound spool ceiling. When it fills, emission updates are dropped first,
    # then the oldest emission and anomaly events. Sensor events are never dropped.
    spool_max_mb: int = Field(default=512, ge=16, le=65536)


class IqCapturePolicy(WireModel):
    on_rule_hit: bool = False
    pre_trigger_s: float = Field(default=0.5, ge=0.0, le=5.0)
    duration_s: float = Field(default=2.0, gt=0.0, le=MAX_IQ_CAPTURE_S)
    max_mb_per_day: int = Field(default=2048, ge=0)


class SyslogTarget(WireModel):
    """Optional direct forwarding from the sensor to a local SIEM.

    For sites that want detections in their own SIEM even when the WAN link to
    the console is down. Uses CEF over syslog.
    """

    host: str
    port: int = Field(default=6514, ge=1, le=65535)
    transport: Literal["tcp+tls", "tcp", "udp"] = "tcp+tls"
    min_severity: Severity = Severity.MEDIUM


class SensorConfig(WireModel):
    version: int = Field(ge=1)
    issued_at: AwareDatetime = Field(default_factory=utc_now)
    site_id: UUID
    sensor_name: str = ""
    timezone: str = "UTC"
    position: Optional[Position] = None
    capture: CaptureConfig
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    baseline: Optional[Baseline] = None
    flags: List[FrequencyFlag] = Field(default_factory=list)
    rules: List[Rule] = Field(default_factory=list)
    reporting: ReportingPolicy = Field(default_factory=ReportingPolicy)
    iq_capture: IqCapturePolicy = Field(default_factory=IqCapturePolicy)
    syslog: Optional[SyslogTarget] = None
    retention_days: int = Field(default=30, ge=1, le=3650)

    @model_validator(mode="after")
    def _rule_ids_unique(self) -> "SensorConfig":
        ids = [rule.rule_id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule_id values must be unique within a config")
        return self


# =============================================================================
# Enrollment and certificate renewal
# =============================================================================

class EnrollRequest(WireModel):
    token_id: str
    token_secret: str
    # PKCS#10 request for the key the sensor just generated. The private key
    # never leaves the sensor.
    csr_pem: str
    hostname: str
    hardware: HardwareInfo
    software: SoftwareInfo

    @field_validator("csr_pem")
    @classmethod
    def _looks_like_csr(cls, value: str) -> str:
        if "BEGIN CERTIFICATE REQUEST" not in value:
            raise ValueError("csr_pem is not a PEM certificate request")
        return value


class EnrollResponse(WireModel):
    sensor_id: UUID
    site_id: UUID
    client_cert_pem: str
    ca_chain_pem: str
    cert_not_after: AwareDatetime
    sensor_api_url: str
    heartbeat_interval_s: int = Field(default=30, ge=10, le=600)
    desired_config_version: int = Field(ge=0)


class RenewRequest(WireModel):
    csr_pem: str


class RenewResponse(WireModel):
    client_cert_pem: str
    ca_chain_pem: str
    cert_not_after: AwareDatetime


# =============================================================================
# Artifacts
# =============================================================================

class ArtifactMeta(WireModel):
    """Sent as the first part of a multipart upload, ahead of the file.

    IQ is uploaded as a SigMF recording, a tar of the .sigmf-meta and
    .sigmf-data pair, so any SigMF aware tool can open it without this project's
    code.
    """

    artifact_id: UUID = Field(default_factory=uuid4)
    kind: ArtifactKind
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(gt=0)
    emission_id: Optional[UUID] = None
    command_id: Optional[UUID] = None
    created_at: AwareDatetime = Field(default_factory=utc_now)


class ArtifactAck(WireModel):
    artifact_id: UUID
    stored: bool
    message: str = ""


# =============================================================================
# Errors
# =============================================================================

class Problem(WireModel):
    """Error body, following RFC 9457 problem details."""

    type: str = "about:blank"
    title: str
    status: int = Field(ge=400, le=599)
    detail: str = ""
    # Seconds the sensor should wait before retrying. Set with 429 and 503.
    retry_after_s: Optional[int] = Field(default=None, ge=0)
