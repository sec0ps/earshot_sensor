#!/usr/bin/env python3
# =============================================================================
# Location: earshot/managed/update.py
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
# Purpose: Signed software updates.
#
#          A release is a .tar.gz signed with the Red Cell Security Ed25519
#          release key. The signature covers the 32 byte SHA-256 digest of the
#          package. The public key is read from release_key.pub beside this
#          package and nowhere else, so neither the console nor anyone who
#          controls it can substitute a key. With no public key installed,
#          every update is refused.
#
#          Updates apply only to the installed layout, where /opt/earshot
#          holds releases/<version>/ and a current symlink. The new release is
#          extracted beside the running one, the symlink is swapped atomically
#          and the process exits so systemd restarts it on the new code. A git
#          checkout is never updated in place.
#
# =============================================================================

"""Download, verify and stage signed releases."""

import base64
import hashlib
import logging
import os
import tarfile
import tempfile
from pathlib import Path
from typing import Optional

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from earshot_protocol.models import SoftwareTarget

LOG = logging.getLogger(__name__)

PUBLIC_KEY_PATH = Path(__file__).resolve().parent.parent / "release_key.pub"
MAX_PACKAGE_BYTES = 200 * 1024 * 1024

# Exit code that tells the service wrapper a restart onto new code is wanted.
RESTART_EXIT_CODE = 75


class UpdateError(Exception):
    pass


def load_public_key(path: Path = PUBLIC_KEY_PATH) -> Optional[Ed25519PublicKey]:
    if not path.exists():
        return None
    data = path.read_bytes().strip()
    if data.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(data)
    else:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(data))
    if not isinstance(key, Ed25519PublicKey):
        raise UpdateError("release_key.pub is not an Ed25519 public key")
    return key


def verify_package(path: Path, target: SoftwareTarget, key: Ed25519PublicKey) -> None:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != target.sha256:
        raise UpdateError("package SHA-256 does not match the release record")
    try:
        key.verify(base64.b64decode(target.signature), digest.digest())
    except (InvalidSignature, ValueError) as exc:
        raise UpdateError("release signature is not valid for the built in release key") from exc


def install_root() -> Optional[Path]:
    """The /opt/earshot style root when running from an installed release."""
    here = Path(__file__).resolve().parents[2]
    if here.parent.name == "releases" and (here.parent.parent / "current").is_symlink():
        return here.parent.parent
    return None


def _safe_extract(archive: tarfile.TarFile, destination: Path) -> None:
    root = destination.resolve()
    for member in archive.getmembers():
        target = (destination / member.name).resolve()
        if not str(target).startswith(str(root) + os.sep) and target != root:
            raise UpdateError("package contains a path outside its root: {0}".format(member.name))
        if member.issym() or member.islnk():
            raise UpdateError("package contains a link, refused: {0}".format(member.name))
    archive.extractall(destination)


def apply_update(target: SoftwareTarget, session: Optional[requests.Session] = None) -> Path:
    """Download, verify and stage a release. Returns the new release directory.

    The caller exits with RESTART_EXIT_CODE afterwards.
    """
    key = load_public_key()
    if key is None:
        raise UpdateError("no release_key.pub installed, updates are disabled on this sensor")
    root = install_root()
    if root is None:
        raise UpdateError("not running from an installed release, update with git or the installer")

    getter = session or requests
    with tempfile.TemporaryDirectory(dir=str(root)) as scratch:
        package = Path(scratch) / "package.tar.gz"
        size = 0
        with getter.get(target.url, stream=True, timeout=60) as response:
            if response.status_code != 200:
                raise UpdateError("download failed with HTTP {0}".format(response.status_code))
            with open(package, "wb") as handle:
                for block in response.iter_content(1 << 20):
                    size += len(block)
                    if size > MAX_PACKAGE_BYTES:
                        raise UpdateError("package exceeds {0} MB".format(MAX_PACKAGE_BYTES >> 20))
                    handle.write(block)
        verify_package(package, target, key)

        release = root / "releases" / target.version
        if release.exists():
            raise UpdateError("release {0} is already installed".format(target.version))
        staging = root / "releases" / (".staging-" + target.version)
        staging.mkdir(parents=True)
        with tarfile.open(package, "r:gz") as archive:
            _safe_extract(archive, staging)
        os.replace(staging, release)

    link = root / "current"
    temp_link = root / ".current.new"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    temp_link.symlink_to(Path("releases") / target.version)
    os.replace(temp_link, link)
    LOG.info("release %s installed, restarting onto it", target.version)
    return release
