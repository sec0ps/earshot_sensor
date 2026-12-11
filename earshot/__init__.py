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

SENSOR_VERSION = "2.0.0"
