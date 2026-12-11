#!/usr/bin/env python3
# =============================================================================
# Location: protocol/earshot_protocol/export_schema.py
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
# Purpose: Writes a JSON Schema file for every top level protocol message, for
#          anyone integrating without Python. Run as
#          python -m earshot_protocol.export_schema OUTPUT_DIR
#
# =============================================================================

"""Export JSON Schema for the top level protocol messages."""

import json
import os
import sys

from pydantic import TypeAdapter

from . import models

TOP_LEVEL = {
    "enroll_request": models.EnrollRequest,
    "enroll_response": models.EnrollResponse,
    "renew_request": models.RenewRequest,
    "renew_response": models.RenewResponse,
    "heartbeat": models.Heartbeat,
    "heartbeat_ack": models.HeartbeatAck,
    "event_batch": models.EventBatch,
    "event_batch_ack": models.EventBatchAck,
    "sensor_config": models.SensorConfig,
    "command_result": models.CommandResult,
    "artifact_meta": models.ArtifactMeta,
    "artifact_ack": models.ArtifactAck,
    "problem": models.Problem,
}


def export(directory: str) -> int:
    os.makedirs(directory, exist_ok=True)
    for name, model in TOP_LEVEL.items():
        schema = TypeAdapter(model).json_schema()
        schema["$id"] = "https://redcellsecurity.org/earshot/v1/{0}.json".format(name)
        with open(os.path.join(directory, name + ".json"), "w", encoding="utf-8") as handle:
            json.dump(schema, handle, indent=2, sort_keys=True)
            handle.write("\n")
    return len(TOP_LEVEL)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "schema"
    print("wrote {0} schemas to {1}".format(export(target), target))
