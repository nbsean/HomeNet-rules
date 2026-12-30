# SPDX-License-Identifier: GPL-3.0-or-later
"""One ownership graph over the real ordered compiler profiles."""
from __future__ import annotations

import re

from .match import fingerprint, predicate, require

PROTECTED = {"lan", "domestic-protection", "china"}
INLINE = {"domestic-protection": "segDomesticSensitive", "domestic-apps": "segDomesticApps"}
SAFE_ID = re.compile("[a-z][a-z0-9-]{0,47}")


def ownership(config):
    require(set(config) == {"schema", "packages"} and config["schema"] == 1, "PACKAGE_SCHEMA")
    packs = config["packages"]
    require(PROTECTED.union(INLINE) <= packs.keys() and "main" not in packs, "REQUIRED_PACKAGE")
    owners = {}
    pending = {}
    for name, spec in packs.items():
        require(SAFE_ID.fullmatch(name) and set(spec) == {"members", "protected", "after"}
                and spec["protected"] is (name in PROTECTED), "PACKAGE_POLICY")
        after, members = spec["after"], spec["members"]
        require(isinstance(after, list) and set(after) <= packs.keys()
                and len(set(after)) == len(after), "BAD_DEPENDENCY")
        pending[name] = set(after)
        require(isinstance(members, list) and members, "EMPTY_PACKAGE")
        for key in members:
            require(key not in owners, "DUPLICATE_OWNER")
            owners[key] = name
            if key.startswith("inline:"):
                require(name in INLINE and predicate(key[7:]) == key[7:], "INLINE_POLICY")
    while pending:
        done = {k for k, v in pending.items() if not v}
        require(done, "PACKAGE_CYCLE")
        pending = {k: v-done for k, v in pending.items() if k not in done}
    return owners


def protection(model, profile, position, owners):
    """Enforce both directions. Changing an owner cannot disable a guard."""
    rows = model["profiles"][profile]
    leading, trailing = [], []
    for key, i in position.items():
        row = rows[i]
        answer = {3: "lan", 6: "domestic-protection", 13: "domestic-protection",
                  18: "china"}.get(row["tier"])
        if not answer:
            require(owners[key] not in PROTECTED and row["kind"] not in {"system", "domestic"},
                    "PROTECTION_OWNER")
            continue
        require(owners[key] == answer, "PROTECTION_OWNER")
        china = answer == "china"
        require((row["kind"], row["target"]) ==
                (("domestic", "CHINA") if china else ("system", "DIRECT")), "PROTECTION_ACTION")
        (trailing if china else leading).append(key)
    require(list(position)[:len(leading)] == leading and list(position)[-len(trailing):] == trailing,
            "PROTECTION_ORDER")

    policy = [(key, run["target"]) for run in model["dns"][profile] for key in run["sources"]]
    system = [("system:+."+key, "SYSTEM") for key in ("lan", "local", "home.arpa", "arpa")]
    def direct(keys):
        return [(k, "DIRECT") for k in keys if model["sources"][k]["format"] == "domain"]
    first, last = system + direct(leading), direct(trailing) + [("MATCH", "PROXY")]
    require(policy[:len(first)] == first and policy[-len(last):] == last, "PROTECTION_DNS")
    for key, _ in policy[len(first):-len(last)]:
        require(key in position and owners[key] not in PROTECTED and
                model["sources"][key]["format"] in ("domain", "classical"), "DNS_SOURCE")


def validate(model):
    packs = model["packages"]
    owners = ownership(dict(schema=1, packages=packs))
    require(owners.keys() == model["sources"].keys(), "MEMBER_COVERAGE")
    reached = set()
    for profile, rows in model["profiles"].items():
        order = [r["id"] for r in rows]
        require(order[-1] == "MATCH" and len(order) == len(set(order)), "INVALID_ORDER")
        position = {key: i for i, key in enumerate(order[:-1])}
        require(position.keys() <= owners.keys(), "UNTRACKED_SOURCE")
        reached.update(position)
        for name, spec in packs.items():
            here = [position[k] for k in spec["members"] if k in position]
            require(here == sorted(here), "MEMBER_ORDER")
            if spec["protected"]:
                require(len(here) == len(spec["members"]), "PROTECTION_MISSING")
            for prior in spec["after"]:
                earlier = [position[k] for k in packs[prior]["members"] if k in position]
                require(not here or not earlier or earlier[-1] < here[0], "PACKAGE_ORDER")
        protection(model, profile, position, owners)
        for key in position:
            if key.startswith("inline:"):
                require(model["sources"][key] == dict(origin="project", format="domain", path=key[7:]),
                        "LITERAL_DRIFT")
    require(reached == owners.keys(), "UNUSED_MEMBER")
    return owners


def render(config, original):
    """Replace only two generated regions, never infer membership from Go."""
    ownership(config)
    blocks = {}
    for name, segment in INLINE.items():
        lines = []
        for key in config["packages"][name]["members"]:
            if not key.startswith("inline:"):
                continue
            raw = key[7:]
            kind = "DOMAIN-SUFFIX" if raw.startswith("+.") else "DOMAIN"
            lines.append('\t{' + segment + ', 0, "' + kind + ',' + raw.removeprefix("+.") + ',DIRECT"},\n')
        require(lines, "EMPTY_INLINE")
        blocks[segment] = "".join(lines)
    # Existing GEOSITE remains the boundary between the two domain runs.
    pattern = (r'(?m)^(?:\t\{segDomesticSensitive, 0, "DOMAIN[^\n]*\n)*'
               r'(\t\{segDomesticSensitive, 0, "GEOSITE,[^\n]*\n)'
               r'(?:\t\{segDomesticApps, 0, "DOMAIN[^\n]*\n)*')
    content, count = re.subn(pattern, lambda m: blocks["segDomesticSensitive"] +
                             m[1] + blocks["segDomesticApps"], original)
    require(count == 1, "STATIC_ANCHOR")
    return content


def manifest(model, lock):
    """Descriptors reference source IDs. Only the main record owns payload facts."""
    owners = validate(model)
    entries = {}
    for key, spec in model["sources"].items():
        record = lock["sources"].get(key, spec)
        entries[key] = dict(record, owner=owners[key], format=spec["format"],
                            distribution="project" if spec["origin"] == "project" else "reference-only")
    bundles = {}
    for name, spec in model["packages"].items():
        members = spec["members"]
        bindings = {}
        for profile, rows in model["profiles"].items():
            traffic = [r for r in rows if r["id"] in members]
            dns = [(key, run["target"]) for run in model["dns"][profile]
                   for key in run["sources"] if key in members]
            bindings[profile] = fingerprint([traffic, dns])
        definition = fingerprint([spec, bindings, [model["sources"][k] for k in members]])
        bundles[name] = dict(spec, bindings=bindings, definition=definition,
                             digest=fingerprint([definition, [entries[k] for k in members]]))
    order = {}
    for profile, rows in model["profiles"].items():
        order[profile + "/traffic"] = [r["id"] for r in rows if r["id"] in owners]
        order[profile + "/dns"] = [k for run in model["dns"][profile]
                                  for k in run["sources"] if k in owners]
    return dict(revision=lock["revision"], catalog=lock["catalog"], sources=entries, order=order,
                packages=bundles, digest=fingerprint([lock["catalog"], entries, bundles]))


def delta(a, b):
    # Only relative order among surviving members matters. Inserting one
    # entry must not make every later package look reordered.
    reordered = {}
    for view, ids in a["order"].items():
        order = b["order"][view]
        common = set(ids).intersection(order)
        left = [k for k in ids if k in common]
        right = [k for k in order if k in common]
        for i, key in enumerate(left):
            if set(left[:i]) != set(right[:right.index(key)]):
                for m in (a, b):
                    reordered.setdefault(m["sources"][key]["owner"], set()).add(view)
    result = {}
    for name in sorted(a["packages"].keys() | b["packages"].keys()):
        left, right = [m["packages"].get(name, {}) for m in (a, b)]
        if name not in reordered and left.get("digest") == right.get("digest"):
            continue
        x, y = [set(m.get("members", ())) for m in (left, right)]
        modified, unknown = [], []
        for key in sorted(x & y):
            before, after = a["sources"][key], b["sources"][key]
            if "missing" in before or "missing" in after:
                unknown.append(key)
            elif before != after:
                modified.append(key)
        missing_added = sorted(k for k in y-x if "missing" in b["sources"][k])
        missing_removed = sorted(k for k in x-y if "missing" in a["sources"][k])
        result[name] = dict(before=left.get("digest"), after=right.get("digest"),
                            missing_added=missing_added, missing_removed=missing_removed,
                            added=sorted(y-x), removed=sorted(x-y), changed=modified,
                            unknown=sorted(unknown + missing_added + missing_removed),
                            protected=name in PROTECTED,
                            reordered=sorted(reordered.get(name, ())),
                            order_or_policy=name in reordered or any(left.get(k) != right.get(k)
                                                for k in ("bindings", "after", "members")))
    return result
