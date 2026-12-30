# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional local detail for completed comparisons. No proposal or approval reader."""
from __future__ import annotations

from collections import Counter
import gzip
import io
import json
import re

from . import pack
from .match import MAX_CHANGES, MAX_WORK, Pause, digest, require

PAGE_BYTES = 4 << 20
MAX_PAGES = 1024


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def fields(diff):
    totals = diff.get("totals")
    if totals is None:
        require("changes" in diff and "conflicts" in diff, "INCOMPLETE_COMPARISON")
        n = len(diff["conflicts"])
        totals = dict(affected=len(diff["changes"])+n, conflicts=n)
    covered = diff["existing"].get("covered_exact", {}).get("counts", {})
    return dict(**totals, covered=covered, permissions=diff["requires_separate_permission"])


class Counts:
    def __init__(self):
        self.affected = self.conflicts = 0
        self.permissions = Counter()
        self.covered = Counter()
        self.actions = Counter()

    def add(self, row):
        if "covered" in row:
            self.covered[row["covered"]["exact"]] += 1
            return
        self.affected += 1
        self.permissions.update(row.get("requires_separate_permission", ()))
        if "codes" in row:
            self.conflicts += 1
            self.actions[row["review"]["action"]] += 1

    def checked(self, diff):
        totals = fields(diff)
        require(totals == dict(affected=self.affected, conflicts=self.conflicts,
                               permissions=self.permissions, covered=self.covered), "DETAIL_TOTALS")
        return dict(**totals, actions=self.actions)


def check_inputs(root, report):
    # Revalidate the two immutable catalogs and all available originals without converting again.
    for side in ("current", "candidate"):
        model = pack.previous_catalog(root, report[side])
        lock = pack.open_lock(root, report[side], model)
        total = 0
        for source, info in lock["sources"].items():
            if "missing" not in info:
                require(re.fullmatch("[0-9a-f]{64}", info["sha256"]), "INVALID_DIGEST")
                raw = pack.read(root/"blobs"/info["sha256"])
                total += len(raw)
                require(total <= 64 << 20 and pack.record(model["sources"][source], raw) == info, "CONTENT_CHANGED")


def views(report):
    profiles = {k: v for suite in report["suites"].values() for k, v in suite.items()}
    return dict(profiles=profiles, conditional={k: v["conditional"] for k, v in profiles.items()
                                                if "conditional" in v})


class Pages:
    """Stage at most one report budget. Publish only by the final manifest hash."""

    def __init__(self, root):
        self.root = root
        self.profiles, self.conditional = {}, {}
        self.chunks = []
        self.used = self.scanned = 0
        self.failure = None

    def writer(self, profile, sides, excluded, view, *, conditional=False):
        dest = self.conditional if conditional else self.profiles
        return Writer(self, dest, profile, sides, excluded, pack.incomplete_review(view))

    def publish(self, report, path):
        if self.failure:
            raise Pause(self.failure)
        manifest = dict(schema=2, switch=False, report=path.stem, current=report["current"],
                        candidate=report["candidate"], converter=report["converter"],
                        profiles=self.profiles, conditional=self.conditional)
        data = encode(manifest)
        require(path.stat().st_size + self.used + len(data) <= pack.REPORT_BYTES, "DETAIL_LIMIT")
        for name, entries in views(report).items():
            require(manifest[name].keys() == entries.keys(), "INCOMPLETE_COMPARISON")
        check_inputs(self.root, report)
        store = self.root/"details"
        for block in self.chunks:
            pack.immutable(store, digest(block)+".jsonl.gz", block)
        key = digest(data)
        pack.immutable(store, key+".json", data)
        return key


class Writer:
    def __init__(self, owner, dest, profile, sides, excluded, incomplete):
        self.owner, self.dest, self.profile = owner, dest, profile
        self.sides, self.excluded, self.incomplete = sides, excluded, incomplete
        self.rows, self.pages = [], []
        self.size = 0
        self.counts = Counts()

    def __call__(self, row):
        if self.owner.failure:
            return
        size = len(encode(row))
        if len(self.rows) == MAX_CHANGES or self.size + size > PAGE_BYTES:
            self.flush()
        self.rows.append(row)
        self.size += size

    def proofs(self):
        # One page of anchors only. Never feed surviving lines back into a provider.
        names = {row["witness"] for row in self.rows}
        cache = {}
        for side, (model, lock, gaps) in zip(("current", "candidate"), self.sides):
            bound = {r["id"] for r in model["profiles"][self.profile]}
            for source, fmt, info, _, raw in pack._partial_inputs(
                    self.owner.root, model, lock, gaps, bound & self.excluded):
                key = source, fmt, info["sha256"]
                if key not in cache:
                    self.owner.scanned += 1 + raw.count(b"\n")
                    require(self.owner.scanned <= MAX_WORK, "DETAIL_PROOF_LIMIT")
                    cache[key] = pack.partial_proofs(source, raw, fmt, names)
                view = pack._anchors(model, self.profile, source, side, {}, self.rows, *cache[key])
                for hit in view["positives"]:
                    row = self.rows[hit.pop("sample")]
                    row.setdefault("positive_lines", {}).setdefault(side, {})[source] = hit

    def write(self, data, count):
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6, mtime=0) as stream:
            stream.write(data)
        block = buf.getvalue()
        self.owner.used += len(block)
        require(self.owner.used <= pack.REPORT_BYTES and len(self.owner.chunks) < MAX_PAGES, "DETAIL_LIMIT")
        self.pages.append(dict(number=len(self.pages), sha256=digest(block), plain=digest(data),
                               rows=count, bytes=len(block)))
        self.owner.chunks.append(block)

    def flush(self):
        if not self.rows or self.owner.failure:
            return
        try:
            self.proofs()
            data, count = bytearray(), 0
            for row in self.rows:
                if "review" in row:
                    pack.guard_action(row["review"], row.get("positive_lines", {}), self.incomplete)
                self.counts.add(row)
                line = encode(row)
                require(len(line) <= PAGE_BYTES, "DETAIL_LIMIT")
                if len(data)+len(line) > PAGE_BYTES:
                    self.write(data, count)
                    data, count = bytearray(), 0
                data.extend(line)
                count += 1
            self.write(data, count)
        except Pause as exc:
            self.owner.failure = str(exc)
        self.rows.clear()
        self.size = 0

    def finish(self, diff):
        self.flush()
        if not self.owner.failure:
            try:
                self.dest[self.profile] = dict(pages=self.pages, **self.counts.checked(diff))
            except Pause as exc:
                self.owner.failure = str(exc)


def checked_file(folder, key, suffix=".json"):
    require(not folder.is_symlink() and re.fullmatch("[a-f0-9]{64}", key), "INVALID_DETAIL")
    data = pack.read(folder/(key+suffix), pack.REPORT_BYTES)
    require(digest(data) == key, "CHANGED_DETAIL")
    return data


def verify(root, key, *, public_sha256=None):
    """Check completeness relative to a trusted local receipt, never grant authority."""
    store = root/"details"
    manifest = checked_file(store, key)
    index = json.loads(manifest, object_pairs_hook=pack.unique)
    raw = checked_file(root/"reports", index["report"])
    report = json.loads(raw, object_pairs_hook=pack.unique)
    require(index["schema"] == 2 and index["switch"] is report["switch"] is False
            and all(index[k] == report[k] for k in ("current", "candidate", "converter")), "INVALID_DETAIL")
    if public_sha256 is not None:
        require(report.get("public_sha256") == public_sha256, "EXPORT_CHANGED")
    check_inputs(root, report)
    size = len(manifest) + len(raw)
    require(size <= pack.REPORT_BYTES, "DETAIL_LIMIT")
    pages = rows = 0
    checked = {}
    for view, profiles in views(report).items():
        require(profiles.keys() == index[view].keys(), "INCOMPLETE_COMPARISON")
        counts = dict(profiles=len(profiles), pages=0, rows=0, affected=0, conflicts=0, covered=0)
        for profile, entry in index[view].items():
            census = Counts()
            seen = set()
            for number, piece in enumerate(entry["pages"]):
                require(piece["number"] == number and piece["plain"] not in seen, "PAGE_ORDER")
                seen.add(piece["plain"])
                pages += 1
                data = checked_file(store, piece["sha256"], ".jsonl.gz")
                size += len(data)
                require(size <= pack.REPORT_BYTES and pages <= MAX_PAGES and len(data) == piece["bytes"], "DETAIL_LIMIT")
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                    plain = f.read(PAGE_BYTES+1)
                n = plain.count(b"\n")
                require(0 < n == piece["rows"] <= MAX_CHANGES and len(plain) <= PAGE_BYTES and
                        plain.endswith(b"\n") and digest(plain) == piece["plain"], "INVALID_PAGE")
                for line in io.BytesIO(plain):
                    census.add(json.loads(line, object_pairs_hook=pack.unique))
                rows += n
                counts["pages"] += 1
                counts["rows"] += n
            totals = census.checked(profiles[profile]["domain_projection"])
            require(all(entry[k] == v for k, v in totals.items()), "DETAIL_TOTALS")
            counts["affected"] += census.affected
            counts["conflicts"] += census.conflicts
            counts["covered"] += sum(census.covered.values())
        checked[view] = counts
    return dict(report=index["report"], pages=pages, rows=rows, bytes=size, views=checked, switch=False)


def self_check(pages, model, report, path):
    """Verify the one live observation before its private files go away."""
    if pages is None:
        return dict(verified=False, reason="NO_CONVERTER")
    try:
        # Check all locked inputs, even those outside a particular profile.
        for name in ("current", "candidate"):
            lock = pack.open_lock(pages.root, report[name], model)
            require(all("missing" not in info for info in lock["sources"].values()), "SOURCE_MISSING")
        for side in report.get("observed_checks", {}).values():
            for check in side.values():
                require(not check.get("reason", "").endswith("_LIMIT"), "SOURCE_LIMIT")
        for view in views(report)["profiles"].values():
            for key, pair in view["unproven"].items():
                if model["sources"].get(key, {}).get("origin") == "meta":
                    require(all(gap in (None, "IP_SCOPE") for gap in pair), "MRS_INCOMPLETE")
                require(not any(gap and gap.endswith("_LIMIT") for gap in pair), "SOURCE_LIMIT")
        key = pages.publish(report, path)
        result = verify(pages.root, key, public_sha256=report.get("public_sha256"))
        require(result["report"] == path.stem, "CHANGED_REPORT")
        return dict(verified=True, sha256=key, views=result["views"])
    except Pause as exc:
        return dict(verified=False, reason=str(exc))
    except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, RecursionError):
        return dict(verified=False, reason="DETAIL_CHECK_FAILED")
