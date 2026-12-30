# SPDX-License-Identifier: GPL-3.0-or-later
"""Public observation continuity. Store no hostnames, raw rules or local paths."""
from __future__ import annotations

from itertools import combinations
import json
import os
import re
import tempfile

from .match import fingerprint, require
from .pack import read, unique


def observe(report, directory):
    """Compare only identical upstream identities. Preserve last known hashes."""
    history = {}
    if directory:
        require(not directory.is_symlink(), "INVALID_HISTORY")
        path = directory/"floating.json"
        require(not path.is_symlink(), "INVALID_HISTORY")
        if path.exists():
            history = json.loads(read(path, 65536), object_pairs_hook=unique)
            require(isinstance(history, dict) and all(
                isinstance(k, str) and isinstance(v, str) and
                re.fullmatch("[0-9a-f]{64}", k) and re.fullmatch("[0-9a-f]{64}", v)
                for k, v in history.items()), "INVALID_HISTORY")
    retained = {}
    for key, pair in report["observations"].items():
        src = pair["current"]
        identity = fingerprint([key, src["origin"], src["path"]])
        old = history.get(identity)
        new = src.get("sha256")
        if new or old:
            retained[identity] = new or old
        pair["last_sha256"] = old
        pair["observation"] = ("missing" if not new else "first" if not old else
                               "unchanged" if old == new else "changed")
        if pair["observation"] == "changed":
            name = report["main"]["sources"][key]["owner"]
            report.setdefault("observed_package_changes", {}).setdefault(name, []).append(key)
    report["definition_changes"] = []
    report["first_definitions"] = []
    for name, pack in report["main"]["packages"].items():
        identity = fingerprint(["definition", name])
        retained[identity] = pack["definition"]
        if identity not in history:
            report["first_definitions"].append(name)
        elif history[identity] != retained[identity]:
            report["definition_changes"].append(name)
    # A per-package digest cannot see two packages exchange precedence.
    # Compare their interleaving, not absolute offsets in the whole list.
    # No domains, row identifiers or provider content survive in history.
    main = report["main"]
    prior = {k: v["owner"] for k, v in main["sources"].items()}
    order = {view: [prior[k] for k in keys] for view, keys in main["order"].items()}
    report["order_alerts"] = []
    for pair in combinations(sorted(main["packages"]), 2):
        identity = fingerprint(["precedence", pair])
        current = fingerprint({view: [name for name in names if name in pair]
                               for view, names in order.items()})
        retained[identity] = current
        if identity in history and history[identity] != current:
            report["order_alerts"].append(list(pair))
    require(len(json.dumps(retained)) <= 65536, "HISTORY_LIMIT")
    return retained


def save_history(directory, retained):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as tmp:
        tmp.write(json.dumps(retained, sort_keys=True).encode())
    os.replace(tmp.name, directory/"floating.json")
