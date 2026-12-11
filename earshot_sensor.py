#!/usr/bin/env python3
# =============================================================================
# Location: earshot_sensor.py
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
# Purpose: Earshot sensor entry point.
#
#          Sweeps a band plan on a HackRF, detects transmissions against a
#          learned noise floor and alerts on what is new, out of place or
#          matches a rule. Runs standalone with a local configuration file, or
#          enrolled with an Earshot console that manages its configuration and
#          collects its events.
#
#          The bootstrap runs before any third party import, because a missing
#          dependency would otherwise raise before the code able to install it
#          had run.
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
# LEGAL NOTICE: Passive receive only. Users must ensure compliance with local
#               laws and regulations on radio monitoring before deployment.
#
# =============================================================================

"""Earshot sensor command line."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "protocol"))

import earshot_bootstrap  # noqa: E402


def _take_flag(flag: str) -> bool:
    present = flag in sys.argv
    if present:
        sys.argv.remove(flag)
    return present


_SKIP_BOOTSTRAP = _take_flag("--no-bootstrap")
if _take_flag("--build-wheels"):
    sys.exit(earshot_bootstrap.build_wheelhouse())
earshot_bootstrap.ensure_environment(skip=_SKIP_BOOTSTRAP, verbose=False)

import argparse  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import logging.handlers  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402
from pathlib import Path  # noqa: E402

from earshot import SENSOR_VERSION, band_plan  # noqa: E402
from earshot import config as cfg  # noqa: E402
from earshot.capture import HACKRF_AVAILABLE, HackRFSource, SyntheticSource, enumerate_devices  # noqa: E402
from earshot.store import Store  # noqa: E402

LOG = logging.getLogger("earshot")

DEFAULT_DATA_DIR = os.environ.get("EARSHOT_DATA", os.path.join(HERE, "data"))

# Tones the synthetic source places on real FRS, GMRS, MURS and ISM frequencies,
# so a detected frequency can be checked against a published assignment.
SYNTHETIC_TONES = (151_820_000, 462_562_500, 467_612_500, 433_920_000, 915_000_000)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Earshot sensor {0}. Passive RF intrusion detection on a HackRF.".format(
            SENSOR_VERSION))
    parser.add_argument("--data-dir", default=DEFAULT_DATA_DIR,
                        help="data directory, default {0}".format(DEFAULT_DATA_DIR))
    parser.add_argument("--name", default=None, help="sensor name, default the hostname")
    parser.add_argument("--verbose", action="store_true", help="debug logging")

    source = parser.add_argument_group("capture source")
    source.add_argument("--synthetic", action="store_true",
                        help="generated IQ with known tones, no radio required")
    source.add_argument("--replay", metavar="FILE", help="replay a recorded IQ capture")
    source.add_argument("--replay-fast", action="store_true", help="replay without pacing")
    source.add_argument("--serial", default=None, help="HackRF serial when several are attached")
    source.add_argument("--gps", action="store_true", help="read position from gpsd on localhost")

    managed = parser.add_argument_group("console enrollment")
    managed.add_argument("--enroll", metavar="TOKEN", help="enroll with an Earshot console and exit")
    managed.add_argument("--unenroll", action="store_true",
                         help="delete the console identity and return to standalone mode")
    managed.add_argument("--status", action="store_true", help="print mode and identity and exit")

    standalone = parser.add_argument_group("standalone configuration")
    standalone.add_argument("--preset", action="append", default=None, metavar="KEY",
                            help="band plan preset for a newly generated configuration, repeatable")
    standalone.add_argument("--survey", type=float, metavar="HOURS",
                            help="run a baseline survey for this many hours, then keep monitoring")
    standalone.add_argument("--apply-baseline", metavar="SURVEY_JSON",
                            help="approve a survey file as the standalone baseline and exit")

    info = parser.add_argument_group("information")
    info.add_argument("--list-devices", action="store_true", help="list attached HackRFs and exit")
    info.add_argument("--list-presets", action="store_true", help="list band plan presets and exit")
    info.add_argument("--show-plan", action="store_true",
                      help="print the sweep plan for the active configuration and exit")
    return parser.parse_args()


def setup_logging(paths: cfg.DataPaths, verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = logging.Formatter("%(asctime)s %(levelname)-8s %(name)s  %(message)s")
    root = logging.getLogger()
    root.setLevel(level)
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root.addHandler(console)
    logfile = logging.handlers.RotatingFileHandler(
        str(paths.logs / "earshot.log"), maxBytes=20 * 1024 * 1024, backupCount=5)
    logfile.setFormatter(fmt)
    root.addHandler(logfile)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


def build_source(args):
    if args.replay:
        from earshot.replay import ReplaySource
        source = ReplaySource(args.replay, loop=True, realtime=not args.replay_fast)
        source.open()
        return source, "replay"
    if args.synthetic:
        return SyntheticSource(tones_hz=SYNTHETIC_TONES, burst_period_s=1.2, burst_duty=0.35), "synthetic"
    if not HACKRF_AVAILABLE:
        raise SystemExit("libhackrf could not be loaded. Install the hackrf package, or use "
                         "--synthetic to run without a radio.")
    if not enumerate_devices():
        raise SystemExit("no HackRF found. Check the cable and that hackrf_info sees the device.")
    return HackRFSource(serial=args.serial), "hardware"


def cmd_enroll(args, paths, ids) -> int:
    from earshot.health import hardware_info
    from earshot.managed.identity import EnrollmentError, enroll
    from earshot_protocol.models import SoftwareInfo
    from earshot.hackrf_backend import library_version
    if ids.enrolled:
        print("already enrolled. Run --unenroll first to enroll with a different console.")
        return 1
    try:
        identity = enroll(args.enroll, ids,
                          hardware_info(enumerate_devices(), gps_present=args.gps),
                          SoftwareInfo(sensor_version=SENSOR_VERSION, sdr_library=library_version()),
                          hostname=args.name)
    except (EnrollmentError, ValueError) as exc:
        print("enrollment failed: {0}".format(exc))
        return 1
    store = Store(paths.database)
    store.reset_sequence()
    store.set("revoked", False)
    store.set("config_version", 0)
    store.delete("rejected_config_version")
    store.close()
    print("enrolled as sensor {0} with {1}".format(identity.sensor_id, identity.sensor_api_url))
    print("start or restart the sensor to begin reporting to the console")
    return 0


def cmd_unenroll(paths, ids) -> int:
    ids.wipe()
    store = Store(paths.database)
    store.reset_sequence()
    for key in ("revoked", "config_version", "config_state", "config_error",
                "rejected_config_version", "pending_results", "pending_artifacts",
                "commands_seen", "ppm_override"):
        store.delete(key)
    store.close()
    print("console identity removed, the sensor runs standalone from {0}".format(
        paths.standalone_config))
    return 0


def active_config(paths, ids):
    """Managed sensors run the last configuration the console applied, else the
    local file until the console sends one."""
    if ids.enrolled and ids.config.exists():
        return cfg.load_config(ids.config)
    return cfg.load_or_create_standalone(paths)


def main() -> int:
    args = parse_args()
    paths = cfg.DataPaths(Path(args.data_dir).resolve()).ensure()
    from earshot.managed.identity import IdentityStore
    ids = IdentityStore(paths.managed)

    if args.list_presets:
        for preset in band_plan.list_presets():
            print("{0:<24} {1:<6} {2}".format(preset.key, preset.region, preset.name))
        return 0
    if args.list_devices:
        devices = enumerate_devices()
        for d in devices:
            print("[{0}] {1}  serial {2}".format(d["index"], d["board"], d["serial"]))
        if not devices:
            print("no HackRF devices found")
        return 0 if devices else 1
    if args.enroll:
        return cmd_enroll(args, paths, ids)
    if args.unenroll:
        return cmd_unenroll(paths, ids)
    if args.status:
        identity = ids.load()
        print(json.dumps({"version": SENSOR_VERSION, "mode": "managed" if identity else "standalone",
                          "data_dir": str(paths.root),
                          "sensor_id": identity.sensor_id if identity else None,
                          "console": identity.sensor_api_url if identity else None,
                          "cert_not_after": identity.cert_not_after if identity else None}, indent=2))
        return 0
    if args.apply_baseline:
        from earshot.survey import baseline_from_survey
        config = cfg.load_or_create_standalone(paths)
        survey = json.loads(Path(args.apply_baseline).read_text(encoding="utf-8"))
        version = (config.baseline.version + 1) if config.baseline else 1
        config = config.model_copy(update={"baseline": baseline_from_survey(survey, version, "local operator"),
                                           "version": config.version + 1})
        cfg.write_config(config, paths.standalone_config)
        print("baseline version {0} with {1} emitters written to {2}".format(
            version, len(survey["emitters"]), paths.standalone_config))
        return 0

    if args.preset and not paths.standalone_config.exists():
        cfg.write_config(cfg.default_config(tuple(args.preset), extra=()), paths.standalone_config)
    config = active_config(paths, ids)
    if args.show_plan:
        _, segments, metrics = cfg.plan(config.capture, config.detection.open_frames)
        for s in segments:
            print("{0:>3} {1:<24} center {2:>12.6f} MHz  rate {3:>5.1f} MS/s  {4:.4f}-{5:.4f} MHz".format(
                s.segment_id, s.band_name, s.center_hz / 1e6, s.sample_rate_hz / 1e6,
                s.usable_start_hz / 1e6, s.usable_stop_hz / 1e6))
        print("revisit {0:.0f} ms, shortest reliable burst {1:.0f} ms".format(
            metrics.revisit_ms, metrics.min_reliable_burst_ms))
        for w in metrics.warnings:
            print("warning: " + w)
        return 0

    setup_logging(paths, args.verbose)
    name = args.name or config.sensor_name or socket.gethostname()
    source, kind = build_source(args)
    if kind != "hardware":
        LOG.warning("%s source active, nothing detected is live spectrum", kind)

    gps = None
    if args.gps:
        from earshot.gps import GpsLink
        gps = GpsLink()
        gps.start()

    from earshot.sensor import Sensor
    store = Store(paths.database)
    agent = None
    identity = ids.load()

    def on_artifact(item):
        if agent is not None:
            agent.queue_artifact(item)

    sensor = Sensor(paths, store, source, name, gps=gps, on_artifact=on_artifact)
    store.upstream_enabled = identity is not None and not store.get("revoked", False)
    sensor.start(config)
    LOG.info("Earshot sensor %s running %s, data in %s", SENSOR_VERSION,
             "managed by " + identity.sensor_api_url if identity else "standalone", paths.root)

    if identity is not None:
        from earshot.managed.agent import Agent
        agent = Agent(sensor, ids, paths.root)
        agent.start()

    if args.survey:
        sensor.start_survey(args.survey * 3600.0, lambda result: LOG.info(
            "survey written to %s. Approve it with --apply-baseline %s", result["path"], result["path"]))

    stop = threading.Event()
    exit_code = [0]

    def handle_signal(signum, frame):
        stop.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    while not stop.wait(1.0):
        if agent is not None and agent.restart_requested is not None:
            exit_code[0] = agent.restart_requested
            break
        if agent is not None and agent.unenroll_requested:
            LOG.warning("console requested unenrollment")
            agent.stop()
            sensor.stop()
            store.close()
            cmd_unenroll(paths, ids)
            from earshot.managed.update import RESTART_EXIT_CODE
            return RESTART_EXIT_CODE

    if agent is not None:
        agent.stop()
    sensor.stop()
    if gps is not None:
        gps.stop()
    store.close()
    return exit_code[0]


if __name__ == "__main__":
    sys.exit(main())
