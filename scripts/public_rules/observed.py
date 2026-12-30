# SPDX-License-Identifier: GPL-3.0-or-later
"""Concrete ASCII witnesses, never projection predicates or negative proofs."""
from __future__ import annotations

from fnmatch import fnmatchcase
import re

from .match import MAX_TERMS, MAX_WORK, Pause, digest, domain, index_key, provider_term, require

MAX_PATTERNS = 16


def _pattern(text):
    # Restrict fnmatchcase to literal anchors, * and ?. Match the entire
    # spelling. Both wildcards may cross dots. No implicit case folding.
    if (not re.fullmatch(r"[a-z0-9.*?-]{1,253}", text)
            or not 1 <= text.count("*") + text.count("?") <= 2
            or "**" in text or ".." in text):
        return False
    tail = text[max(text.rfind("*"), text.rfind("?")) + 1:].partition(".")[2]
    try:
        if not tail or domain(tail) != tail:
            return False
        index_key(tail)
    except Pause:
        return False
    return True


def _patterns(raw):
    require(0 < len(raw) <= 8 << 20 and raw.count(b"\n") <= MAX_TERMS, "CONTENT_LIMIT")
    for number, encoded in enumerate(raw.split(b"\n"), 1):
        if not encoded.startswith(b"DOMAIN-WILDCARD,"):
            continue
        value = encoded.split(b",", 1)[1].removesuffix(b"\r")
        yield (value.decode() if value.isascii() else "",
               dict(line=number, sha256=digest(encoded)))


def _matches(pattern, name):
    return (isinstance(name, str) and 0 < len(name) <= 253
            and bool(re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", name))
            and all(len(label) <= 63 for label in name.split("."))
            and fnmatchcase(name, pattern))


def wildcard_hits(raw, names):
    """All positive rows for each supplied name, in original order.

    Unknown patterns and unmatched names never supply evidence of absence.
    A source above the independent pattern budget stays unprojected.
    """
    hits = {}
    for n, (pattern, line) in enumerate(_patterns(raw), 1):
        if n > MAX_PATTERNS or n * len(names) > MAX_WORK:
            break
        if _pattern(pattern):
            for name in names:
                if _matches(pattern, name):
                    hits.setdefault(name, []).append(line)
    return hits


def wildcard_evidence(raw):
    """Bind a finite spelling check to each original wildcard line.

    A concrete substitution cannot cover all names in a suffix region.
    Record only hashes and line numbers. No generated name is a service rule.
    """
    samples = []
    audit = dict(sha256=digest(raw), lines=samples, scope="literal_ascii_only",
                 state="paused", switch=False, patterns=0)
    for pattern, line in _patterns(raw):
        audit["patterns"] += 1
        if audit["patterns"] > MAX_PATTERNS:
            audit["reason"] = "WILDCARD_LIMIT"
            continue
        sample = dict(**line, supported=_pattern(pattern))
        if sample["supported"]:
            name = pattern.replace("*", "x").replace("?", "q")
            if _matches(pattern, name):
                sample.update(witness=digest(name.encode()), upper=_matches(pattern, name.upper()))
        else:
            audit["reason"] = "UNKNOWN_WILDCARD"
        samples.append(sample)
    # A malformed/noncanonical neighbouring line must not make an otherwise
    # unprovable hidden edit eligible for the covered-exact shortcut.
    for encoded in raw.split(b"\n"):
        if not encoded or encoded.startswith((b"#", b"DOMAIN-WILDCARD,")):
            continue
        try:
            text = encoded.removesuffix(b"\r").decode("ascii")
            term = provider_term(text, "classical")
            index_key(term)
            if text.partition(",")[2] != term.removeprefix("+."):
                raise Pause("UNNORMALIZED")
        except (Pause, UnicodeError):
            audit.setdefault("reason", "UNKNOWN_CLASSICAL")
            break
    return audit
