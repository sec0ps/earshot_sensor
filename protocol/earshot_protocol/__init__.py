#!/usr/bin/env python3
# =============================================================================
# Location: protocol/earshot_protocol/__init__.py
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
# Purpose: Shared protocol package for the Earshot sensor (earshot_sensor) and
#          the Earshot console (earshot_console). See docs/PROTOCOL.md for the behavior behind
#          these definitions.
#
# =============================================================================

"""Earshot sensor to console protocol."""

from .models import *  # noqa: F401,F403
from .models import PROTOCOL_VERSION
from . import enrollment, routes  # noqa: F401

__version__ = PROTOCOL_VERSION
