"""Build a single-file Windows executable for paygate-lab with PyInstaller.

Run from the repository root (Windows):

    python -m pip install -e ".[server]" pyinstaller
    python scripts/build_exe.py --version 0.2.0

Outputs ``dist/paygate.exe``, a release zip, and ``dist/SHA256SUMS.txt``.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_NAME = "paygate"
ENTRY = ROOT / "scripts" / "exe_entry.py"
DIST = ROOT / "dist"
BUILD = ROOT / "build"
README = ROOT / "README.md"
LICENSE = ROOT / "LICENSE"

# (source, destination inside the bundle)
DATA_FILES: list[tuple[Path, str]] = []

# Modules loaded dynamically that PyInstaller cannot see in the import graph.
HIDDEN_IMPORTS: list[str] = ["fastapi", "uvicorn", "uvicorn.logging", "uvicorn.loops.auto", "uvicorn.protocols.http.auto", "uvicorn.protocols.websockets.auto", "uvicorn.lifespan.on"]

# Packages whose native libraries or data files PyInstaller must collect wholesale.
COLLECT_ALL: list[str] = []


def _version_file(path: Path, version: str) -> None:
    parts = [int(p) for p in (version.split(".") + ["0", "0", "0"])[:4]]
    path.write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={tuple(parts)}, prodvers={tuple(parts)}, mask=0x3f, flags=0x0,
                    OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'Youssif Abdelfattah'),
      StringStruct('FileDescription', 'paygate-lab payment webhook HMAC and idempotency lab'),
      StringStruct('FileVersion', '{version}'),
      StringStruct('InternalName', '{APP_NAME}'),
      StringStruct('OriginalFilename', '{APP_NAME}.exe'),
      StringStruct('ProductName', '{APP_NAME}'),
      StringStruct('ProductVersion', '{version}'),
    ])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])]),
  ],
)
""",
        encoding="utf-8",
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="0.2.0", help="version stamped into the exe")
    parser.add_argument("--keep-build", action="store_true", help="keep the PyInstaller work directory")
    args = parser.parse_args()

    if os.name != "nt":
        print("error: this script builds a Windows exe and must run on Windows", file=sys.stderr)
        return 2

    DIST.mkdir(exist_ok=True)
    BUILD.mkdir(exist_ok=True)
    version_info = BUILD / "version_info.txt"
    _version_file(version_info, args.version)

    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        APP_NAME,
        "--distpath",
        str(DIST),
        "--workpath",
        str(BUILD),
        "--specpath",
        str(BUILD),
        "--paths",
        str(ROOT / "src"),
        "--version-file",
        str(version_info),
    ]
    for source, destination in DATA_FILES:
        if not source.exists():
            print(f"error: data file missing: {source}", file=sys.stderr)
            return 1
        command += ["--add-data", f"{source}{os.pathsep}{destination}"]
    for module in HIDDEN_IMPORTS:
        command += ["--hidden-import", module]
    for package in COLLECT_ALL:
        command += ["--collect-all", package]
    command.append(str(ENTRY))

    print("running:", " ".join(command))
    subprocess.run(command, check=True, cwd=ROOT)

    exe = DIST / f"{APP_NAME}.exe"
    if not exe.exists():
        print(f"error: expected {exe} was not produced", file=sys.stderr)
        return 1

    smoke = subprocess.run([str(exe), "--version"], check=False, capture_output=True, text=True, timeout=300)
    if smoke.returncode != 0 or APP_NAME not in smoke.stdout:
        print(f"error: smoke test failed (exit {smoke.returncode}): {smoke.stdout!r} {smoke.stderr!r}", file=sys.stderr)
        return 1
    print(f"smoke test: {smoke.stdout.strip()}")

    archive = DIST / f"{APP_NAME}-{args.version}-windows-x64.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(exe, arcname=exe.name)
        if README.exists():
            zf.write(README, arcname="README.md")
        if LICENSE.exists():
            zf.write(LICENSE, arcname="LICENSE")

    sums = DIST / "SHA256SUMS.txt"
    sums.write_text(
        f"{_sha256(exe)}  {exe.name}\n{_sha256(archive)}  {archive.name}\n",
        encoding="utf-8",
    )

    for artifact in (exe, archive, sums):
        print(f"{artifact}  {artifact.stat().st_size:,} bytes")

    if not args.keep_build:
        shutil.rmtree(BUILD, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
