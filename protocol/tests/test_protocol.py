#!/usr/bin/env python3
# =============================================================================
# Location: protocol/tests/test_protocol.py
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
# Purpose: Contract tests for the sensor to console protocol. Every message is
#          built the way a sensor or console would build it, serialized to
#          JSON, parsed back and compared. Forward compatibility, the rejection
#          rules and the enrollment token format are checked explicitly, since
#          those are what break silently between two separately released
#          codebases.
#
# =============================================================================

"""Protocol contract tests. Run with pytest from the protocol directory."""

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import TypeAdapter, ValidationError

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from earshot_protocol import enrollment, export_schema, routes  # noqa: E402
from earshot_protocol.models import (  # noqa: E402
    AnomalyEvent, AnomalyKind, BandSpec, Baseline, BaselineEmitter, BaselineMatch,
    BaselineStatus, CaptureConfig, CaptureIqCommand, ClockStatus, Command,
    ConfigState, EmissionEvent, EmissionPhase, EnrollRequest, EventBatch,
    EventBatchAck, GainProfile, HardwareInfo, Heartbeat, HeartbeatAck, HostStats,
    Identification, IdentificationMethod, Occupancy, RfContext, Rule, RuleHit,
    RuleMatch, SdrDevice, SdrStatus, SensorConfig, SensorEvent, SensorEventKind,
    Severity, SoftwareInfo, SpoolStats, SweepState, SweepStats, TimeSource,
    UpdateSoftwareCommand, SoftwareTarget,
)

TEST_CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBgjCCASmgAwIBAgIUIppcuZx1pi2ZSev9UPOxiU+5LzswCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLcmZzLXRlc3QtY2EwIBcNMjYxMjExMjEwMjE1WhgPMjEyNjEx
MTcyMTAyMTVaMBYxFDASBgNVBAMMC3Jmcy10ZXN0LWNhMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAELiPEn6oX4STxA6PHel9tkiGtl+xS4F7sEddMwrSmh+ERztvy
Mm6f3IfKGCShsl3bRKekdAmx9U4WutscURnmpKNTMFEwHQYDVR0OBBYEFL6NgeBE
61vnpmPyuww5etBNWstkMB8GA1UdIwQYMBaAFL6NgeBE61vnpmPyuww5etBNWstk
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgEbK0fLPbtwDtknih
0Jx5gxp7grqUCgqwhCfbI7q/SC0CIHoWU0otXPfmfN3fphTgIeWGt07S+DRaM5t3
jHvpAy+S
-----END CERTIFICATE-----
"""
# openssl x509 -in ca.pem -outform DER | sha256sum
TEST_CA_SHA256 = "c0ee8d87b7185518b8e46e78179bedfda49403c7609fe0ab2701f8e070158ae1"

NOW = datetime(2026, 12, 11, 21, 0, 0, tzinfo=timezone.utc)


def _rf() -> RfContext:
    return RfContext(gain=GainProfile(amp_db=0, lna_db=24, vga_db=20),
                     antenna="UHF whip", sample_rate_hz=10_000_000, rbw_hz=9765.625)


def _emission(seq: int, phase=EmissionPhase.OPEN) -> EmissionEvent:
    return EmissionEvent(
        seq=seq, observed_at=NOW, phase=phase, emission_id=uuid4(),
        band="UHF business", channel="", center_hz=462_562_500.0,
        center_mean_hz=462_562_480.0, occupied_bw_hz=11_000.0,
        peak_dbfs=-38.2, floor_dbfs=-71.0, snr_db=32.8,
        first_seen=NOW, last_seen=NOW + timedelta(seconds=4), duration_s=4.0,
        frame_count=12, occupancy=Occupancy.NEW,
        baseline=BaselineMatch(status=BaselineStatus.UNKNOWN, baseline_version=3),
        identification=Identification(family="FM voice", modulation="NBFM",
                                      confidence=0.7, method=IdentificationMethod.BAND_PLAN),
        rule_hits=[RuleHit(rule_id="site.unknown-uhf", rule_rev=2, severity=Severity.HIGH,
                           message="unknown UHF emitter")],
        rf=_rf(),
    )


def _roundtrip(model_type, instance):
    text = instance.model_dump_json()
    return TypeAdapter(model_type).validate_json(text), json.loads(text)


# -- events ------------------------------------------------------------------

def test_mixed_event_batch_roundtrips():
    batch = EventBatch(events=[
        _emission(1),
        AnomalyEvent(seq=2, observed_at=NOW, phase=EmissionPhase.OPEN, anomaly_id=uuid4(),
                     kind=AnomalyKind.JAMMING, band="ISM 900", start_hz=902_000_000,
                     stop_hz=928_000_000, magnitude_db=18.5, first_seen=NOW,
                     last_seen=NOW, rf=_rf()),
        SensorEvent(seq=3, observed_at=NOW, kind=SensorEventKind.SPOOL_OVERFLOW,
                    severity=Severity.MEDIUM, data={"dropped": 120, "first_seq": 400}),
    ])
    parsed, raw = _roundtrip(EventBatch, batch)
    assert [type(e).__name__ for e in parsed.events] == [
        "EmissionEvent", "AnomalyEvent", "SensorEvent"]
    assert [e["type"] for e in raw["events"]] == ["emission", "anomaly", "sensor"]
    assert parsed.events[0].rule_hits[0].severity is Severity.HIGH


def test_batch_rejects_out_of_order_and_duplicate_seq():
    with pytest.raises(ValidationError):
        EventBatch(events=[_emission(5), _emission(4)])
    with pytest.raises(ValidationError):
        EventBatch(events=[_emission(5), _emission(5)])


def test_batch_size_ceiling():
    with pytest.raises(ValidationError):
        EventBatch(events=[_emission(i) for i in range(1, 502)])


def test_emission_rejects_reversed_times_and_naive_timestamps():
    data = _emission(1).model_dump(mode="json")
    data["last_seen"] = "2026-12-11T20:59:00Z"
    with pytest.raises(ValidationError):
        EmissionEvent.model_validate(data)
    data = _emission(1).model_dump(mode="json")
    data["observed_at"] = "2026-12-11T21:00:00"
    with pytest.raises(ValidationError):
        EmissionEvent.model_validate(data)


def test_unknown_fields_are_ignored_for_forward_compatibility():
    data = _emission(1).model_dump(mode="json")
    data["field_from_protocol_1_1"] = {"anything": True}
    data["rf"]["new_rf_field"] = 5
    parsed = EmissionEvent.model_validate(data)
    assert parsed.center_hz == 462_562_500.0


def test_anomaly_span_must_be_ordered():
    with pytest.raises(ValidationError):
        AnomalyEvent(seq=1, observed_at=NOW, phase=EmissionPhase.OPEN, anomaly_id=uuid4(),
                     kind=AnomalyKind.FLOOR_RISE, start_hz=928_000_000,
                     stop_hz=902_000_000, magnitude_db=6.0, first_seen=NOW,
                     last_seen=NOW, rf=_rf())


def test_ack_shape():
    ack = EventBatchAck(batch_id=uuid4(), accepted=498, duplicates=1,
                        rejected=[{"event_id": str(uuid4()), "seq": 77, "error": "bad"}],
                        ack_seq=812)
    parsed, _ = _roundtrip(EventBatchAck, ack)
    assert parsed.ack_seq == 812 and parsed.rejected[0].seq == 77


# -- heartbeat and commands ---------------------------------------------------

def _heartbeat() -> Heartbeat:
    return Heartbeat(
        uptime_s=86400.0, config_version=7, config_state=ConfigState.APPLIED,
        clock=ClockStatus(source=TimeSource.GPS, synced=True, offset_ms=0.002),
        sweep=SweepStats(state=SweepState.RUNNING, segments=14, revisit_ms=310.0,
                         min_reliable_burst_ms=620.0, frames_per_s=45.0,
                         overruns_total=3, dropped_blocks_total=0, active_emissions=2),
        sdr=SdrStatus(connected=True, serial="0000000000000000a06063c8234e925f",
                      gain=GainProfile()),
        host=HostStats(cpu_pct=38.0, memory_pct=41.0, disk_free_mb=51200, temperature_c=58.0),
        spool=SpoolStats(depth=0, dropped_total=0, last_seq=812),
        software=SoftwareInfo(sensor_version="2.0.0"),
    )


def test_heartbeat_roundtrips():
    parsed, raw = _roundtrip(Heartbeat, _heartbeat())
    assert parsed.clock.source is TimeSource.GPS
    assert raw["software"]["protocol_version"] == "1.0"


def test_heartbeat_ack_carries_typed_commands():
    ack = HeartbeatAck(desired_config_version=8, commands=[
        CaptureIqCommand(expires_at=NOW + timedelta(minutes=10), center_hz=433_920_000,
                         sample_rate_hz=2_000_000, duration_s=5.0),
        UpdateSoftwareCommand(expires_at=NOW + timedelta(days=1), target=SoftwareTarget(
            version="2.0.1", url="https://releases.example/earshot_sensor-2.0.1.tar.gz",
            sha256="a" * 64, signature="sig")),
    ])
    parsed, raw = _roundtrip(HeartbeatAck, ack)
    assert isinstance(parsed.commands[0], CaptureIqCommand)
    assert isinstance(parsed.commands[1], UpdateSoftwareCommand)
    assert raw["commands"][0]["type"] == "capture_iq"


def test_capture_command_limits():
    with pytest.raises(ValidationError):
        TypeAdapter(Command).validate_python({
            "type": "capture_iq", "expires_at": NOW.isoformat(),
            "center_hz": 433_920_000, "sample_rate_hz": 2_000_000, "duration_s": 120})
    with pytest.raises(ValidationError):
        TypeAdapter(Command).validate_python({"type": "format_disk",
                                              "expires_at": NOW.isoformat()})


# -- configuration -----------------------------------------------------------

def _config(**overrides) -> SensorConfig:
    values = dict(
        version=8, site_id=uuid4(), timezone="America/Chicago",
        capture=CaptureConfig(bands=[
            BandSpec(name="UHF business", start_hz=450_000_000, stop_hz=470_000_000,
                     channel_spacing_hz=12_500),
            BandSpec(name="ISM 433", start_hz=433_050_000, stop_hz=434_790_000),
        ]),
        baseline=Baseline(version=3, approved_at=NOW, emitters=[
            BaselineEmitter(emitter_id="site-repeater", center_hz=461_250_000,
                            family="FM voice", active_hours=[17, 6, 7, 7])]),
        rules=[Rule(rule_id="site.unknown-uhf", rev=2, name="Unknown UHF emitter",
                    severity=Severity.HIGH,
                    match=RuleMatch(bands=["UHF business"],
                                    baseline_status=[BaselineStatus.UNKNOWN],
                                    min_snr_db=10.0))],
    )
    values.update(overrides)
    return SensorConfig(**values)


def test_config_roundtrips_and_normalizes_hours():
    parsed, _ = _roundtrip(SensorConfig, _config())
    assert parsed.baseline.emitters[0].active_hours == [6, 7, 17]
    assert parsed.capture.bias_tee is False


def test_config_rejects_bad_values():
    with pytest.raises(ValidationError):
        BandSpec(name="backwards", start_hz=470_000_000, stop_hz=450_000_000)
    with pytest.raises(ValidationError):
        GainProfile(lna_db=13)
    with pytest.raises(ValidationError):
        RuleMatch(ranges_hz=[[470_000_000, 450_000_000]])
    duplicate = Rule(rule_id="dup", rev=1, name="a", severity=Severity.LOW, match=RuleMatch())
    with pytest.raises(ValidationError):
        _config(rules=[duplicate, duplicate])


# -- enrollment --------------------------------------------------------------

def test_ca_fingerprint_matches_openssl():
    assert enrollment.ca_fingerprint(TEST_CA_PEM) == TEST_CA_SHA256
    assert enrollment.ca_matches(TEST_CA_PEM, TEST_CA_SHA256.upper())


def test_token_roundtrip():
    token = enrollment.issue_token("https://console.example.com/", TEST_CA_PEM)
    text = token.encode()
    assert text.startswith("earshot1.") and "=" not in text
    decoded = enrollment.decode_token(text)
    assert decoded == token
    assert decoded.console_url == "https://console.example.com"
    assert enrollment.verify_secret(decoded.secret, enrollment.hash_secret(token.secret))


def test_token_rejections():
    with pytest.raises(enrollment.TokenError):
        enrollment.issue_token("http://console.example.com", TEST_CA_PEM)
    expired = enrollment.issue_token("https://c.example.com", TEST_CA_PEM, ttl_s=-1).encode()
    with pytest.raises(enrollment.TokenError):
        enrollment.decode_token(expired)
    assert enrollment.decode_token(expired, allow_expired=True).expired
    with pytest.raises(enrollment.TokenError):
        enrollment.decode_token("earshot1.not-base64-json")
    with pytest.raises(enrollment.TokenError):
        enrollment.decode_token("something else entirely")


def test_enroll_request_requires_csr():
    with pytest.raises(ValidationError):
        EnrollRequest(token_id="abcdefgh", token_secret="x" * 43, csr_pem="nope",
                      hostname="sensor-01", hardware=HardwareInfo(),
                      software=SoftwareInfo(sensor_version="2.0.0"))
    EnrollRequest(token_id="abcdefgh", token_secret="x" * 43,
                  csr_pem="-----BEGIN CERTIFICATE REQUEST-----\n...",
                  hostname="sensor-01",
                  hardware=HardwareInfo(sdrs=[SdrDevice(serial="a06063c8234e925f")]),
                  software=SoftwareInfo(sensor_version="2.0.0"))


# -- routes and schema export ------------------------------------------------

def test_routes():
    assert routes.config_path(8) == "/v1/sensor/config/8"
    command_id = uuid4()
    assert routes.command_result_path(command_id).endswith("/{0}/result".format(command_id))


def test_schema_export():
    with tempfile.TemporaryDirectory() as directory:
        count = export_schema.export(directory)
        assert count == len(os.listdir(directory))
        with open(os.path.join(directory, "event_batch.json")) as handle:
            schema = json.load(handle)
        assert schema["$id"].endswith("/event_batch.json")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
