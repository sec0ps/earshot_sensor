#!/usr/bin/env python3
# =============================================================================
# Location: protocol/earshot_protocol/routes.py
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
# Purpose: Route table of the sensor API. The sensor builds its request URLs
#          from these constants and the console mounts its handlers on them, so
#          a path exists in exactly one place.
#
#          Every route is served on the sensor listener, whose server
#          certificate is issued by the console CA. The CA and enrollment
#          routes accept a connection without a client certificate, since a new
#          sensor has none yet. Every other route requires a client certificate
#          issued by the console CA. The sensor identity is taken from that
#          certificate and never from the request body.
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

"""Sensor API paths and HTTP conventions."""

API_PREFIX = "/v1"

# No client certificate required.
CA_CERT = API_PREFIX + "/ca.pem"
ENROLL = API_PREFIX + "/enroll"

# Client certificate required.
RENEW = API_PREFIX + "/sensor/renew"
HEARTBEAT = API_PREFIX + "/sensor/heartbeat"
EVENTS = API_PREFIX + "/sensor/events"
CONFIG = API_PREFIX + "/sensor/config/{version}"
COMMAND_RESULT = API_PREFIX + "/sensor/commands/{command_id}/result"
ARTIFACTS = API_PREFIX + "/sensor/artifacts"

# Sent on every sensor request. The console logs it and refuses a major version
# it does not serve with 426 Upgrade Required.
HEADER_PROTOCOL = "X-Earshot-Protocol"
HEADER_SENSOR_VERSION = "X-Earshot-Sensor-Version"

# Event batches above this size are gzip compressed with Content-Encoding gzip.
GZIP_THRESHOLD_BYTES = 8 * 1024

# Sensor side retry schedule for 5xx, 429 and connection failures, in seconds.
# Capped exponential backoff with full jitter applied by the client, so a fleet
# that lost the console together does not return together.
RETRY_BASE_S = 2.0
RETRY_CAP_S = 300.0


def config_path(version: int) -> str:
    return CONFIG.format(version=int(version))


def command_result_path(command_id) -> str:
    return COMMAND_RESULT.format(command_id=str(command_id))
