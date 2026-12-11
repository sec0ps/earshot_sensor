#!/usr/bin/env python3
# =============================================================================
# Location: earshot/health.py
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
# Purpose: Host and clock health for the heartbeat. Reads /proc and /sys
#          directly and asks chrony or systemd-timesyncd for clock state, so it
#          needs no third party package. Every reading degrades to "unknown"
#          rather than failing the heartbeat.
#
# =============================================================================

"""Host load, memory, disk, temperature, clock discipline and hardware inventory."""

import os
import platform
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from earshot_protocol.models import ClockStatus, HardwareInfo, HostStats, SdrDevice, TimeSource

_cpu_last: Optional[Tuple[int, int]] = None


def _cpu_pct() -> float:
    global _cpu_last
    try:
        with open("/proc/stat") as handle:
            fields = [int(v) for v in handle.readline().split()[1:]]
    except (OSError, ValueError):
        return 0.0
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    total = sum(fields)
    if _cpu_last is None:
        _cpu_last = (idle, total)
        return 0.0
    d_idle, d_total = idle - _cpu_last[0], total - _cpu_last[1]
    _cpu_last = (idle, total)
    return round(100.0 * (1.0 - d_idle / float(d_total)), 1) if d_total > 0 else 0.0


def _memory_pct() -> float:
    try:
        info = {}
        with open("/proc/meminfo") as handle:
            for line in handle:
                key, _, value = line.partition(":")
                info[key] = int(value.split()[0])
        return round(100.0 * (1.0 - info["MemAvailable"] / float(info["MemTotal"])), 1)
    except (OSError, KeyError, ValueError, ZeroDivisionError):
        return 0.0


def _temperature_c() -> Optional[float]:
    best = None
    for zone in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            value = int(zone.read_text().strip()) / 1000.0
        except (OSError, ValueError):
            continue
        best = value if best is None else max(best, value)
    return best


def host_stats(data_dir: Path) -> HostStats:
    try:
        free_mb = int(shutil.disk_usage(str(data_dir)).free // (1024 * 1024))
    except OSError:
        free_mb = 0
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        load = None
    return HostStats(cpu_pct=_cpu_pct(), memory_pct=_memory_pct(), disk_free_mb=free_mb,
                     temperature_c=_temperature_c(), load_1m=load)


def _run(argv) -> Optional[str]:
    if shutil.which(argv[0]) is None:
        return None
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=3, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def clock_status(gps_fix: bool = False) -> ClockStatus:
    """Clock discipline from chrony, then timesyncd, then nothing.

    chrony reports a GPS or PPS refclock by its reference name, which is how a
    GPS disciplined clock is told apart from plain NTP.
    """
    out = _run(["chronyc", "-c", "tracking"])
    if out:
        fields = out.strip().split(",")
        if len(fields) >= 14:
            refname = fields[1].upper()
            leap = fields[-1].strip().lower()
            synced = leap != "not synchronised" and fields[0] != "00000000"
            try:
                offset_ms = float(fields[4]) * 1000.0
            except ValueError:
                offset_ms = None
            source = TimeSource.GPS if refname.startswith(("GPS", "PPS", "NMEA")) else TimeSource.NTP
            return ClockStatus(source=source if synced else TimeSource.UNSYNCED,
                               synced=synced, offset_ms=offset_ms)
    out = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    if out is not None:
        synced = out.strip().lower() == "yes"
        return ClockStatus(source=TimeSource.NTP if synced else TimeSource.UNSYNCED, synced=synced)
    return ClockStatus(source=TimeSource.RTC, synced=False)


def hardware_info(sdrs, gps_present: bool = False) -> HardwareInfo:
    cpu = ""
    try:
        with open("/proc/cpuinfo") as handle:
            for line in handle:
                if line.lower().startswith(("model name", "hardware", "model")):
                    cpu = line.partition(":")[2].strip()
                    break
    except OSError:
        pass
    memory_mb = None
    try:
        with open("/proc/meminfo") as handle:
            memory_mb = int(handle.readline().split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    os_name = platform.platform()
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return HardwareInfo(
        sdrs=[SdrDevice(driver="hackrf", serial=str(d.get("serial", "")), board=str(d.get("board", "")))
              for d in sdrs],
        cpu_model=cpu, arch=platform.machine(), memory_mb=memory_mb, os=os_name,
        gps_present=gps_present)


def uptime_s(started: float) -> float:
    return max(0.0, time.time() - started)
