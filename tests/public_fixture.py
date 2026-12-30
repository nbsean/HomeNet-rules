# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic public provider bytes. Independent of production and test modules."""
from __future__ import annotations

OLD, NEW = "1"*40, "2"*40
HOST = "voice.audit.example"
TG = "telegram_domain"
ADS = "ads_domain"
BULK = "sk_download"
TOY = b"\x28\xb5\x2f\xfd" + b"synthetic-only\n"


def fixture(model, changes=None):
    changes = changes or {}
    by_path = {v["path"]: k for k, v in model["sources"].items()}

    def get(spec, rev):
        k = by_path[spec["path"]]
        text = changes.get(k, "src-" + k.replace("_", "-") + ".example")
        if spec["format"] == "classical":
            text = "DOMAIN," + text
        return (TOY if spec["origin"] == "meta" else b"") + text.encode()
    return get


def decode(raw):
    assert raw.startswith(TOY)
    return raw[len(TOY):]
