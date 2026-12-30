# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the public input lock and print only the validated SHA-256."""
import json
from pathlib import Path
import re

from .public_rules.interface import load_export
from .public_rules.match import require
from .public_rules.pack import unique

CATALOG = Path(__file__).resolve().parents[1] / "catalog"


def check(directory=CATALOG):
    lock = json.loads((directory / "lock.json").read_bytes(), object_pairs_hook=unique)
    require(isinstance(lock, dict) and
            set(lock) == {"schema", "source_repo", "source_commit", "public_input_sha256"} and
            type(lock["schema"]) is int and lock["schema"] == 1 and
            lock["source_repo"] == "nbsean/HomeNet" and
            isinstance(lock["source_commit"], str) and
            re.fullmatch("[0-9a-f]{40}", lock["source_commit"]), "INVALID_LOCK")
    sha = lock["public_input_sha256"]
    load_export(directory / "public-v1.json", sha)
    return sha


if __name__ == "__main__":
    print(check())
