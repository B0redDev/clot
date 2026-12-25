#!/usr/bin/env python3
"""Builds ./clot optimised for how it runs: an instrumented Clot serves the scenarios of run.py for a moment, then the
compiler uses what it counted. Needs the images of run.py and llvm-profdata of the Clang that Blood uses.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import run

ROOT = run.BENCH.parent
SECONDS = 2


def profdata():
    clang = shutil.which(os.environ.get("BLOOD_CC", "clang"))
    beside = clang and Path(clang).resolve().parent / "llvm-profdata"
    found = str(beside) if beside and beside.exists() else shutil.which("llvm-profdata")
    return found or sys.exit("llvm-profdata not found: it comes with LLVM")


def build(*options):
    subprocess.run(["blood", "build", "clot.main", *options], cwd=ROOT, check=True)


def main():
    merge = profdata()
    with tempfile.TemporaryDirectory(prefix="clot-pgo-") as folder:
        counts = Path(folder) / "counts"
        counts.mkdir()
        # the container's user is root, and leaves files that only root can remove
        counts.chmod(0o777)
        trained = f"{folder}/clot"
        build("--pgo", f"generate={counts}", "-o", trained)
        run.train(trained, counts, SECONDS)
        subprocess.run([merge, "merge", "-o", f"{folder}/clot.profdata", *counts.glob("*.profraw")], check=True)
        build("--pgo", f"use={folder}/clot.profdata", "-o", "clot")


if __name__ == "__main__":
    main()
