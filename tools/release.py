#!/usr/bin/env python3
# =============================================================================
# Location: tools/release.py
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
# Purpose: Release signing for the Earshot sensor.
#
#          keygen writes a new Ed25519 release key pair. The private key stays
#          offline with Red Cell Security. The public key is committed as
#          earshot/release_key.pub and ships inside every release, which is what
#          lets an installed sensor verify an update without trusting the
#          console that delivered it.
#
#          package builds the release tarball from the files git tracks at the
#          current commit, stamps the commit id into it as COMMIT, signs the
#          SHA-256 of it and prints the SoftwareTarget record the console needs
#          to offer the update. The release version is the short commit id.
#
# =============================================================================

"""Generate the release key, build and sign a release."""

import argparse
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def keygen(private_path: Path) -> int:
    if private_path.exists():
        print("{0} exists, refusing to overwrite a release key".format(private_path))
        return 1
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(str(private_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (ROOT / "earshot" / "release_key.pub").write_text(base64.b64encode(public).decode("ascii") + "\n")
    print("private key written to {0}, keep it offline".format(private_path))
    print("public key written to earshot/release_key.pub, commit it")
    return 0


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT)] + list(args), capture_output=True,
                          text=True, check=True).stdout.strip()


def tracked_files():
    return [line for line in _git("ls-files").splitlines()
            if line and not line.startswith(("tests/", "tools/"))]


def package(private_path: Path, url: str, out_dir: Path) -> int:
    """Package and sign the commit currently checked out.

    The release version is that commit's short id. A dirty working tree is
    refused, because the package would then contain code no commit describes.
    """
    if _git("status", "--porcelain", "--untracked-files=no"):
        print("the working tree has uncommitted changes, commit them first")
        return 1
    commit = _git("rev-parse", "HEAD")
    version = commit[:7]
    if not (ROOT / "earshot" / "release_key.pub").exists():
        print("earshot/release_key.pub is missing, run keygen first")
        return 1
    key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path = out_dir / "earshot_sensor-{0}.tar.gz".format(version)
    with tarfile.open(archive_path, "w:gz") as archive:
        for name in tracked_files():
            archive.add(str(ROOT / name), arcname=name, recursive=False)
        stamp = (commit + "\n").encode("ascii")
        info = tarfile.TarInfo("COMMIT")
        info.size = len(stamp)
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(stamp))
    digest = hashlib.sha256(archive_path.read_bytes()).digest()
    signature = base64.b64encode(key.sign(digest)).decode("ascii")
    record = {"version": version, "url": url or "https://REPLACE/earshot_sensor-{0}.tar.gz".format(version),
              "sha256": digest.hex(), "signature": signature, "min_protocol": "1.0"}
    (out_dir / "earshot_sensor-{0}.json".format(version)).write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Earshot sensor release signing")
    sub = parser.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--private", default="earshot_release.key")
    p = sub.add_parser("package")
    p.add_argument("--private", default="earshot_release.key")
    p.add_argument("--url", default="")
    p.add_argument("--out", default="dist")
    args = parser.parse_args()
    if args.command == "keygen":
        return keygen(Path(args.private))
    return package(Path(args.private), args.url, Path(args.out))


if __name__ == "__main__":
    sys.exit(main())
