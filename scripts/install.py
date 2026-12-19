"""Fetch the runner's hqs asset and expose only its verified executable."""

import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def release_target(system, machine, tag):
    asset = {
        ("Linux", "x86_64"): "hqs-linux-x86_64",
        ("Linux", "aarch64"): "hqs-linux-arm64",
        ("Linux", "arm64"): "hqs-linux-arm64",
        ("Darwin", "arm64"): "hqs-macos-arm64",
    }.get((system, machine))
    if not asset:
        raise ValueError("Expected Linux x86_64, Linux arm64 or macOS arm64")
    if tag == "":
        tag = "v0.2.1" if asset == "hqs-linux-arm64" else "v0.2.0"
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", tag):
        raise ValueError("Expected a release tag such as v0.2.1")
    if asset == "hqs-linux-arm64" and tag == "v0.2.0":
        raise ValueError("v0.2.0 has no Linux arm64 asset. Select a release with hqs-linux-arm64.")
    return asset, tag


def install(tag, dest):
    asset, tag = release_target(platform.system(), platform.machine(), tag)
    base = f"https://github.com/ANYCRUDE/pg_hqsphere/releases/download/{tag}"
    archive = dest / (asset + ".tar.gz")
    checksum = dest / (asset + ".sha256")
    for file in (archive, checksum):
        subprocess.run(
            ["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
             "--retry", "3", "--max-time", "120", f"{base}/{file.name}", "-o", file],
            check=True,
        )

    # A checksum for a different file (or an extra line) cannot validate this asset.
    match = re.fullmatch(
        r"([a-fA-F0-9]{64}) [ *]" + re.escape(archive.name) + r"\n?",
        checksum.read_text(encoding="ascii"),
    )
    if not match or hashlib.sha256(archive.read_bytes()).hexdigest() != match[1].lower():
        raise ValueError("Release archive name or SHA-256 mismatch")

    binary = dest / "hqs"
    with tarfile.open(archive, "r:gz") as tar:
        files = tar.getmembers()
        # BSD tar can store AppleDouble metadata alongside the legacy macOS asset.
        # Never unpack it, follow links, or accept a second executable.
        if asset == "hqs-macos-arm64" and len(files) == 2:
            metadata = next((m for m in files if m.name == "._hqs" and m.isfile()), None)
            if metadata:
                with tar.extractfile(metadata) as sidecar:
                    if sidecar.read(4) == bytes.fromhex("00051607"):
                        files.remove(metadata)
        if len(files) != 1 or files[0].name not in ("hqs", "./hqs") or not files[0].isfile():
            raise ValueError("Expected a single regular hqs binary")
        with tar.extractfile(files[0]) as src, binary.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    binary.chmod(0o700)
    version = subprocess.check_output([binary, "--version"], text=True).strip()
    if version != "hqs " + tag[1:]:
        raise ValueError("Executable version does not match release tag")
    return binary


def main():
    dest = Path(tempfile.mkdtemp(prefix="hqs-bin-", dir=os.environ["RUNNER_TEMP"])).resolve()
    try:
        binary = install(os.environ["HQS_VERSION"], dest)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print(f"binary={binary}", file=out)
        with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as path:
            print(dest, file=path)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        print(f"hqs installation failed. {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
