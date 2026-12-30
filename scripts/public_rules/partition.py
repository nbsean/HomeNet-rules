# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, review-only comparison of complete observed domain sets."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from heapq import merge
from itertools import groupby
import re

from .match import (LABEL, MAX_DEPTH, MAX_TERMS, MAX_WORK, Pause, digest, index_key,
                    predicate, representative, require)


def observed_suffix(term):
    """The observed domain provider accepts underscores inside a label.

    This is not a domain validator for user input, HND2, or classical rules.
    Only internal underscores in the first label of a literal ASCII suffix.
    This check does not rewrite the actual name or permit an exact rule.
    """
    if "_" not in term or not term.startswith("+.") or len(term) > 255:
        return False
    first, *rest = term[2:].split(".")
    return (0 < len(rest) < MAX_DEPTH and "_" in first
            and LABEL.fullmatch(first.replace("_", "-"))
            and all(LABEL.fullmatch(label) for label in rest)
            and bool(re.search("[a-z]", rest[-1])))


def observed_ad(raw):
    """Accept a whole literal observation for comparison only. No subset."""
    require(0 < len(raw) <= 8 << 20 and raw.count(b"\n") <= MAX_TERMS, "CONTENT_LIMIT")
    terms, extra = set(), []
    for number, encoded in enumerate(raw.split(b"\n"), 1):
        try:
            term = encoded.removesuffix(b"\r").decode("utf-8")
        except UnicodeError:
            raise Pause("ENCODING") from None
        if not term or term.startswith("#"):
            continue
        special = None
        if observed_suffix(term):
            special = "UNDERSCORE_SUFFIX"
        else:
            require(predicate(term) == term, "UNNORMALIZED")
            single = term.startswith("+.") and "." not in term[2:]
            if single:
                special = "SINGLE_LABEL_SUFFIX"
            else:
                index_key(term)
        if special:
            require(len(extra) < 64, "FORMAT_LIMIT")
            extra.append(dict(kind=special, line=number, sha256=digest(encoded)))
        terms.add(term)
    require(0 < len(terms) <= MAX_TERMS, "EMPTY_OR_LARGE")
    return sorted(terms), dict(sha256=digest(raw), terms=len(terms), special=extra)


def _root(term):
    return term.removeprefix("+.")


def _key(term):
    # Zero sorts before every legal character so a subtree is contiguous.
    return _root(term)[::-1].replace(".", "\0")


@dataclass
class _Branch:
    root: str
    cost: int
    child: bool = False
    suffix: bool = False
    reserved: set = field(default_factory=set)

    def note(self, name):
        self.child = True
        # Only canonical decimal labels can collide with representative().
        first = name[:-len(self.root)-1].rpartition(".")[2]
        if first.isdigit() and len(first) <= len(str(MAX_TERMS)) and str(int(first)) == first:
            self.reserved.add(first)
            require(len(self.reserved) <= MAX_TERMS, "PARTITION_LIMIT")


class Sweep:
    """One ordered traversal and four persistent work counters.

    Merge per-provider sorted runs. No run or window exceeds MAX_TERMS. An
    ancestor stays indexed until the last descendant across *all* runs, even
    across a window boundary. The synthetic sibling is emitted only then.
    """
    def __init__(self):
        self.stats = dict(limit=MAX_TERMS, terms=0, windows=0, peak=0,
                          ancestry=0, roots=0, witnesses=0)

    @staticmethod
    def check(row, total):
        # 400k per loaded side plus validated system and inline predicates.
        require(total <= 400_000 + 256 and
                len(row.terms) + len(row.exclude) <= MAX_TERMS, "SOURCE_BOUND")

    @staticmethod
    def _run(terms, lanes):
        for term in sorted(terms, key=_key):
            if not (observed_suffix(term) and all(
                    i is not None and idx.rows[i].source == "sk_reject"
                    and idx.rows[i].kind == "ad" for idx, i, _ in lanes)):
                require(predicate(term) == term, "UNNORMALIZED")
            yield term, lanes

    def traverse(self, indexes):
        # Identical provider tuples may serve both lanes and both revisions.
        # Retain their actual positions. An exclusion creates a boundary only.
        runs = defaultdict(list)
        for idx in indexes:
            for i, row in enumerate(idx.rows):
                if row.terms:
                    runs[tuple(row.terms)].append((idx, i, row.source))
                if row.exclude:
                    runs[tuple(row.exclude)].append((idx, None, row.source))
        stream = merge(*(self._run(*r) for r in runs.items()), key=lambda v: _key(v[0]))
        stats = self.stats
        stack = []
        work = retained = used = 0

        def close(branch):
            if branch.suffix or branch.child:
                child = representative(branch.root, branch.reserved)
                if child:
                    stats["witnesses"] += 1
                    yield child
            for idx in indexes:
                idx.entries.pop(branch.root, None)
                idx.entries.pop("+." + branch.root, None)

        for name, terms in groupby(stream, key=lambda v: _root(v[0])):
            work += name.count(".") + 1
            require(work <= MAX_WORK, "PARTITION_LIMIT")
            while stack and not name.endswith("." + stack[-1].root):
                branch = stack.pop()
                yield from close(branch)
                retained -= branch.cost
            for parent in stack:
                parent.note(name)
            bindings = set()
            for term, lanes in terms:
                for idx, i, source in lanes:
                    bindings.add((source, term))
                    if i is not None:
                        idx.entries[term].append(i)
            size = len(bindings)
            if not stats["windows"] or used + size > MAX_TERMS:
                stats["windows"] += 1
                used = retained
                stats["ancestry"] += retained
            used += size
            retained += size
            require(used <= MAX_TERMS, "PARTITION_LIMIT")
            stats["peak"] = max(stats["peak"], used)
            stats["terms"] += size
            stats["roots"] += 1
            stats["witnesses"] += 1
            stack.append(_Branch(name, size, suffix=any(t.startswith("+.") for _, t in bindings)))
            yield name
        while stack:
            yield from close(stack.pop())
