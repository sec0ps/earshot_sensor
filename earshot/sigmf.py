#!/usr/bin/env python3
# =============================================================================
# Location: earshot/sigmf.py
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
# Purpose: Packages a raw IQ capture as a SigMF (Signal Metadata Format)
#          archive, a tar holding the .sigmf-meta and .sigmf-data pair, so the
#          recording opens in any SigMF aware tool such as inspectrum or
#          Universal Radio Hacker without this project's code.
#
# =============================================================================

"""SigMF archive writer for raw 8 bit IQ captures."""

import hashlib
import json
import os
import tarfile
import time
from typing import Dict, Optional

from . import SENSOR_VERSION

SIGMF_VERSION = "1.2.0"


def _sha512(path: str) -> str:
    digest = hashlib.sha512()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_archive(data_path: str, archive_path: str, sample_rate_hz: int, center_hz: int,
                  started_at: float, samples: int, overruns: int = 0,
                  description: str = "", position: Optional[Dict] = None,
                  extra: Optional[Dict] = None) -> str:
    """Wrap a ci8 data file in a SigMF archive. Returns the archive path."""
    stem = os.path.splitext(os.path.basename(archive_path))[0]
    meta = {
        "global": {
            "core:datatype": "ci8",
            "core:sample_rate": float(sample_rate_hz),
            "core:version": SIGMF_VERSION,
            "core:sha512": _sha512(data_path),
            "core:description": description,
            "core:recorder": "Earshot sensor {0}".format(SENSOR_VERSION),
            "core:hw": "HackRF",
        },
        "captures": [{
            "core:sample_start": 0,
            "core:frequency": float(center_hz),
            "core:datetime": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(started_at))
                             + ".{0:03d}Z".format(int((started_at % 1) * 1000)),
        }],
        "annotations": [],
    }
    if position:
        meta["global"]["core:geolocation"] = {
            "type": "Point",
            "coordinates": [position["longitude"], position["latitude"]],
        }
    if overruns:
        meta["annotations"].append({
            "core:sample_start": 0, "core:sample_count": int(samples),
            "core:comment": "{0} host overruns during capture, samples are not contiguous "
                            "across them".format(overruns)})
    if extra:
        meta["global"].update({"earshot:" + k: v for k, v in extra.items()})

    meta_path = data_path + ".meta.tmp"
    with open(meta_path, "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
    with tarfile.open(archive_path, "w") as archive:
        archive.add(meta_path, arcname="{0}/{0}.sigmf-meta".format(stem))
        archive.add(data_path, arcname="{0}/{0}.sigmf-data".format(stem))
    os.remove(meta_path)
    return archive_path
