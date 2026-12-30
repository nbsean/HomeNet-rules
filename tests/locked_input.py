# SPDX-License-Identifier: GPL-3.0-or-later
"""Run every test against this repository's locked public input."""
from scripts.check_catalog import CATALOG, check
from scripts.public_rules import interface, watch

ROOT = CATALOG.parent
INPUT = CATALOG / "public-v1.json"
SHA = check()


def catalog():
    return interface.load_export(INPUT, SHA)


def observe(argv):
    return watch.main(["--public-input", str(INPUT), SHA, *argv])
