#!/usr/bin/env python3
# =============================================================================
# Location: earshot/__init__.py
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
# Purpose: Earshot sensor package. Passive RF monitoring that sweeps a band
#          plan on a HackRF, detects transmissions against a learned noise
#          floor, compares them with the site baseline and alerts on what is
#          new or out of place. Runs standalone or enrolled with an Earshot
#          console.
#
# =============================================================================

"""Earshot sensor."""

import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

# Name of the file that pins the commit in an installed release, which has no
# .git directory. Written by deploy/install.sh and tools/release.py.
COMMIT_FILE = "COMMIT"

# Length of the commit id used as the version, matching what GitHub shows.
SHORT_LENGTH = 7


def _git(*args: str) -> str:
    result = subprocess.run(["git", "-C", str(_ROOT)] + list(args), capture_output=True,
                            text=True, timeout=5, check=True)
    return result.stdout.strip()


def _version() -> str:
    """The commit this code was built from, as its short id.

    An installed release reads the COMMIT file stamped at install time. A git
    checkout asks git, and marks the version dirty when the working tree has
    uncommitted changes, so a sensor running edited code never reports itself
    as a published commit.
    """
    stamp = _ROOT / COMMIT_FILE
    if stamp.is_file():
        value = stamp.read_text(encoding="utf-8").strip()
        if value:
            return value[:SHORT_LENGTH]
    try:
        commit = _git("rev-parse", "--short={0}".format(SHORT_LENGTH), "HEAD")
        dirty = _git("status", "--porcelain", "--untracked-files=no")
        return commit + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


SENSOR_VERSION = _version()
