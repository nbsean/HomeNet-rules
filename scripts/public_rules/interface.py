# SPDX-License-Identifier: GPL-3.0-or-later
"""Public observation v1. No checkout, compiler or local provider inputs."""
from __future__ import annotations

import json
import re

from .groups import validate
from .match import digest, fingerprint, require
from .pack import read, unique, version

# The watcher can inspect existing public tree metadata for this fixed list.
# Only offline selection adds provider bytes to a private batch.
OPTIONAL_SERVICES = ("gitlab", "line", "notion", "signal", "slack", "whatsapp")
OPTIONAL_SOURCES = {name+"_domain": "geo/geosite/"+name+".mrs" for name in OPTIONAL_SERVICES}


class PublicCatalog(dict):
    """Keep the validated identity outside the serialized compiler model."""
    def __init__(self, model):
        super().__init__(model)
        self.identity = fingerprint(model)


def validate_model(model):
    require(set(model) == {"schema", "revision", "meta", "sukka", "sources", "preamble",
                           "dns", "profiles", "packages", "suites", "catalog_sha256",
                           "optional_catalog_count"} and model["schema"] == 1, "PUBLIC_SCHEMA")
    version(model["revision"])
    validate(model)
    require(model["sukka"] == "https://ruleset.skk.moe/Clash/"
            and model["meta"] == "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/",
            "UNKNOWN_ORIGIN")
    samples = sum(model["suites"].values(), [])
    require(len(samples) == len(set(samples)) and
            set(samples) == model["profiles"].keys() == model["dns"].keys(), "PROFILE_COVERAGE")
    ids = set()
    for key, source in model["sources"].items():
        path, origin = source["path"], source["origin"]
        if origin == "meta":
            require(re.fullmatch(r"geo/geo(site|ip)/[a-z0-9@_.!-]+\.mrs", path), "BAD_META_PATH")
        elif origin == "sukka":
            require(re.fullmatch(r"(domainset|non_ip)/[a-z_]+\.txt", path), "BAD_SUKKA_PATH")
        else:
            require(origin in {"project", "runtime"}, "UNKNOWN_ORIGIN")
        if origin in ("meta", "sukka"):
            require((origin, path) not in ids, "SOURCE_ALIAS")
            ids.add((origin, path))
    return PublicCatalog(model)


def load_export(path, expected):
    data = read(path)
    require(digest(data) == expected, "EXPORT_CHANGED")
    obj = json.loads(data, object_pairs_hook=unique)
    require(set(obj) == {"schema", "model", "services", "gaps", "sources"}
            and obj["schema"] == "homenet.public.v1", "EXPORT_SCHEMA")
    model, names, sources = obj["model"], obj["services"], obj["sources"]
    require(set(sources) == {"compiler", "families", "gaps"}
            and sources["compiler"] == fingerprint(model)
            and re.fullmatch("[a-f0-9]{64}", sources["families"])
            and sources["gaps"] == fingerprint(obj["gaps"])
            and all(re.fullmatch("[A-Z_]+", gap) for gap in obj["gaps"])
            and len(names) == model["optional_catalog_count"]
            and digest(("\n".join(names)+"\n").encode("ascii")) == model["catalog_sha256"]
            and set(OPTIONAL_SERVICES) <= set(names), "EXPORT_DRIFT")
    return validate_model(model)
