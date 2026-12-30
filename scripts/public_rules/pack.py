# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-only compiler projection and immutable evidence. No device inputs."""
from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .groups import delta, manifest, validate
from .match import (Diagnostics, MAX_CHANGES, MAX_EXAMPLES, MAX_TERMS, Pause, Plan, Row, compare, digest,
                    fingerprint, matching_terms, parse, positive_lines, require)
from .observed import wildcard_evidence, wildcard_hits
from .partition import Sweep, observed_ad

MRS = b"\x28\xb5\x2f\xfd"
BLOB_LIMIT = 8 << 20
REPORT_BYTES = 16 << 20


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_FIELD")
        result[key] = value
    return result


def read(path, maximum=BLOB_LIMIT):
    # The limit is a ceiling, not the allocation size. In particular the
    # catalog's six small inputs must not reserve 8 MiB for every read.
    def revision(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    try:
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode), "MISSING_OR_LINK")
        size = before.st_size
        require(0 < size <= maximum, "INVALID_SIZE")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_NONBLOCK", 0)), "rb") as stream:
            opened = os.fstat(stream.fileno())
            require(stat.S_ISREG(opened.st_mode) and revision(opened) == revision(before),
                    "CONTENT_CHANGED")
            data = stream.read(size + 1)
            require(len(data) == size and revision(os.fstat(stream.fileno())) == revision(opened)
                    and revision(path.lstat()) == revision(opened), "CONTENT_CHANGED")
    except OSError as error:
        raise Pause("MISSING_OR_LINK") from error
    return data


def version(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value), "INVALID_REVISION")
    return value


def immutable(root, name, data):
    """Install a fully written file once. Never replace an existing generation."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not root.is_symlink(), "UNSAFE_OUTPUT")
    dst = root / name
    fd, temp = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            if os.name == "nt":
                os.rename(temp, dst)  # Windows rename is exclusive.
                temp = None
            else:
                os.link(temp, dst)
        except FileExistsError:
            require(dst.stat().st_size == len(data) and read(dst, len(data)) == data, "IMMUTABLE_COLLISION")
    finally:
        if temp is not None:
            os.unlink(temp)
    return dst


def save_json(root, value):
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    require(len(data) <= REPORT_BYTES, "REPORT_LIMIT")
    return immutable(root, digest(data)+".json", data)


def bound_report(report):
    """Enforce the shared byte budget even when every profile fits separately."""
    # Same ASCII wire format as save_json. Stop measuring at the cap rather
    # than allocating an oversized string and a second full copy of it.
    remaining = REPORT_BYTES - 1
    for part in json.JSONEncoder(indent=2, sort_keys=True).iterencode(report):
        remaining -= len(part)
        if remaining < 0:
            break
    else:
        return
    for profiles in report["suites"].values():
        views = list(profiles.values())
        views.extend(x["conditional"] for x in profiles.values() if "conditional" in x)
        for result in views:
            diff = result["domain_projection"]
            if "reason" in diff:  # A failed traversal has no known totals.
                continue
            audit = Diagnostics()
            following = {x["skip"]["exact"]: x["after"] for x in diff.get("simulation", ())}
            for row in diff["changes"]:
                audit.add(row)
            for row in diff["conflicts"]:
                audit.add(row, following.get(row["witness"]))
            compact = audit.paused("bytes", diff["existing"], diff["requires_separate_permission"])
            if "partitions" in diff:
                compact["partitions"] = diff["partitions"]
            result.update(state="paused", conflict_count=None, domain_projection=compact)


def convert(tool, checksum, data):
    # Same conversion interface as internal/platform/rulecache.go. The
    # executable and expected hash must come from the operator, never a pack.
    require(tool and checksum, "CONVERTER_UNAVAILABLE")
    tool = Path(tool)
    require(tool.is_absolute() and digest(read(tool, 96 << 20)) == checksum, "CONVERTER_MISMATCH")
    # Bound work in a disposable Linux runner. Never execute downloaded code.
    import resource
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (BLOB_LIMIT, BLOB_LIMIT))
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))

    with tempfile.TemporaryDirectory() as tmp:
        src, dst = Path(tmp)/"data.mrs", Path(tmp)/"domain.txt"
        src.write_bytes(data)
        result = subprocess.run([str(tool), "convert-ruleset", "domain", "mrs", str(src), str(dst)],
                                cwd=tmp, env={"HOME": tmp, "GOMEMLIMIT": "256MiB"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, preexec_fn=limits, timeout=20)
        require(result.returncode == 0, "CONVERSION_FAILED")
        return read(dst)


def record(spec, data):
    require(0 < len(data) <= BLOB_LIMIT, "INVALID_SIZE")
    if spec["origin"] == "meta":
        require(len(data) >= 16 and data.startswith(MRS), "BAD_MRS")
    return dict(path=spec["path"], origin=spec["origin"], sha256=digest(data), size=len(data))


def capture(model, revision, get, root, *, partial=False):
    """Only allow the inventory's public resources. The lock is written last."""
    rows = {}
    version(revision)
    total = 0
    for key, spec in sorted(model["sources"].items()):
        if spec["origin"] not in ("meta", "sukka"):
            continue
        try:
            data = get(spec, revision)
            info = record(spec, data)
        except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
            if not partial:
                raise
            # This is a receipt for missing evidence, never a last-known-good
            # lock. Continue checking independent sources, even in the main set.
            rows[key] = dict(origin=spec["origin"], path=spec["path"],
                             missing=str(exc) if isinstance(exc, Pause) else "UNAVAILABLE")
            continue
        total += len(data)
        require(total <= 64 << 20, "BATCH_LIMIT")
        immutable(root / "blobs", info["sha256"], data)
        rows[key] = info
    immutable(root / "catalogs", fingerprint(model),
              json.dumps(model, sort_keys=True, separators=(",", ":")).encode())
    return save_json(root / "locks", dict(schema=2, revision=revision,
                                         catalog=fingerprint(model), sources=rows))


def receipt(root, key):
    require(isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key), "INVALID_LOCK")
    require(not (root/"locks").is_symlink() and not (root/"blobs").is_symlink(), "UNSAFE_INPUT")
    data = read(root / "locks" / (key+".json"))
    require(digest(data) == key, "LOCK_CHANGED")
    lock = json.loads(data, object_pairs_hook=unique)
    require(lock["schema"] == 2 and re.fullmatch("[0-9a-f]{64}", lock["catalog"]), "UNBOUND_INVENTORY")
    return lock


def previous_catalog(root, key):
    tag = receipt(root, key)["catalog"]
    require(not (root/"catalogs").is_symlink(), "UNSAFE_INPUT")
    data = read(root/"catalogs"/tag)
    require(digest(data) == tag, "CATALOG_CHANGED")
    previous = json.loads(data, object_pairs_hook=unique)
    validate(previous)
    return previous


def open_lock(root, key, model):
    lock = receipt(root, key)
    require(lock["catalog"] == fingerprint(model), "UNBOUND_INVENTORY")
    version(lock["revision"])
    expected = {k for k, v in model["sources"].items() if v["origin"] in ("meta", "sukka")}
    require(set(lock["sources"]) == expected, "INCOMPLETE_BATCH")
    return lock


def load(model, root, lock, decoder, *, formats=None):
    content, gaps = {}, {}
    total = 0
    parsed = 0
    for key, spec in sorted(model["sources"].items()):
        origin, fmt = spec["origin"], spec["format"]
        if origin == "project":
            content[key] = parse(spec["path"].encode(), "domain")
        elif origin == "runtime":
            gaps[key] = "RUNTIME_DATA" if fmt == "GEOSITE" else "IP_SCOPE"
        else:
            info = lock["sources"][key]
            if "missing" in info:
                require(info["path"] == spec["path"] and info["origin"] == origin and
                        set(info) == {"origin", "path", "missing"} and
                        re.fullmatch("[A-Z_]{1,40}", info["missing"]), "INVALID_GAP")
                gaps[key] = info["missing"]
                continue
            require(re.fullmatch("[0-9a-f]{64}", info["sha256"]), "INVALID_DIGEST")
            raw = read(root / "blobs" / info["sha256"])
            total += len(raw)
            require(total <= 64 << 20, "BATCH_LIMIT")
            require(record(spec, raw) == info, "CONTENT_CHANGED")
            if fmt == "ipcidr":
                gaps[key] = "IP_SCOPE"
                continue
            findings = {} if formats is not None else None
            try:
                if origin == "meta":
                    raw = decoder(raw)
                content[key] = parse(raw, fmt, findings=findings, meta=origin == "meta")
                parsed += len(content[key])
                if parsed > 400_000:
                    del content[key]
                    raise Pause("BATCH_TERM_LIMIT")
            except (subprocess.SubprocessError, OSError):
                gaps[key] = "CONVERSION_FAILED"
            except Pause as error:
                gaps[key] = str(error)
            if findings:
                formats[key] = findings
            if origin == "sukka" and key not in gaps:
                gaps[key] = "FLOATING_REFERENCE"
    return content, gaps


def projection(model, profile, content):
    require(profile in model["profiles"], "PROFILE_UNKNOWN")
    traffic, dns = [], []
    kinds = {}
    for r in model["profiles"][profile]:
        key = r["id"]
        kinds[key] = r["kind"]
        if key == "MATCH" or key in content:
            traffic.append(Row(key, r["kind"], r["target"], tuple(content.get(key, ()))))
    for run in model["dns"][profile]:
        for key in run["sources"]:
            if key.startswith("system:"):
                dns.append(Row(key, "system", run["target"], (key[7:],)))
            elif key == "MATCH" or key in content:
                dns.append(Row(key, kinds[key], run["target"], tuple(content.get(key, ()))))
    return Plan(traffic, dns)


def _anchors(model, profile, key, side, diff, rows, lines, wildcards=None):
    # Use the actual order of each channel, including entries excluded from
    # the common projection. These positions never establish a final winner.
    traffic = [r["id"] for r in model["profiles"][profile]]
    dns = [k for run in model["dns"][profile] for k in run["sources"]]

    def position(order, winner):
        if key not in order:
            return "unbound"
        return "earlier" if order.index(key) < order.index(winner) else "later"

    def relative(hit):
        return dict(traffic=position(traffic, hit["source"]), dns=position(dns, hit["dns_source"]))

    trials = {t["skip"]["exact"]: t["after"] for t in diff.get("simulation", ())}
    positives = []
    for i, row in enumerate(rows):
        name = row["witness"]
        proof = {}
        for term in matching_terms(name):
            if term in lines:
                # Keep exact and most specific covering suffix separately.
                proof.setdefault("exact" if term == name else "suffix", lines[term])
        if wildcards and name in wildcards:
            proof["wildcard"] = wildcards[name]
        if proof:
            result = dict(sample=i, lines=proof, **relative(row["before" if side == "current" else "after"]))
            trial = row.get("after_exact_skip", trials.get(name))
            if side == "candidate" and trial:
                result["after_exact_skip"] = relative(trial)
            positives.append(result)
    return dict(checked=len(rows), unknown=len(rows)-len(positives), positives=positives)


def _partial_inputs(root, model, lock, gaps, excluded):
    for key, spec in sorted(model["sources"].items()):
        if spec["origin"] != "sukka" or key not in excluded:
            continue
        reason = gaps.get(key)
        if reason not in ("FLOATING_REFERENCE", "INVALID_DOMAIN", "AMBIGUOUS_ADDRESS", "UNSUPPORTED_PREDICATE"):
            continue
        info = lock["sources"][key]
        if "missing" not in info:
            raw = read(root/"blobs"/info["sha256"])
            require(record(spec, raw) == info, "CONTENT_CHANGED")
            yield key, spec["format"], info, reason, raw


def partial_proofs(key, raw, fmt, names):
    lines = positive_lines(raw, fmt, names, source=key)
    patterns = wildcard_hits(raw, names) if key == "sk_download_extra" and fmt == "classical" else {}
    return lines, patterns


def _recheck_exact(root, old, new, sides, excluded):
    # Preserve original-line evidence *before* a redundant exact edit can
    # leave the conflict samples. Only named positive anchors are relevant.
    if not excluded:
        return {}
    services = {r["id"] for m, _, _ in sides for profile in m["profiles"].values()
                for r in profile if r["kind"] in ("service", "fixed")}
    names = set()
    for key in services & old.keys() & new.keys():
        if old[key] != new[key]:
            names.update(x for x in set(old[key]) ^ set(new[key]) if not x.startswith("+."))
            if len(names) > MAX_CHANGES:
                break
    keep = {}
    if not names:
        return keep
    for model, lock, gaps in sides:
        checked_extra = False
        for key, fmt, _, _, raw in _partial_inputs(root, model, lock, gaps, excluded):
            incomplete = len(names) > MAX_CHANGES
            if key == "sk_download_extra" and fmt == "classical":
                checked_extra = True
                incomplete |= "reason" in wildcard_evidence(raw)
            if not incomplete:
                lines, patterns = partial_proofs(key, raw, fmt, names)
                hits = {name for name in names if name in patterns or any(t in lines for t in matching_terms(name))}
                if not hits:
                    continue
            for profile, rules in model["profiles"].items():
                if any(r["id"] == key for r in rules):
                    if incomplete:  # never reduce on an ambiguous or over-budget probe
                        keep[profile] = None
                    elif keep.get(profile, ()) is not None:
                        keep.setdefault(profile, set()).update(hits)
        if "sk_download_extra" in excluded and not checked_extra:
            for profile, rules in model["profiles"].items():
                if any(r["id"] == "sk_download_extra" for r in rules):
                    keep[profile] = None
    return keep


def _partial_sources(report, root, model, side, gaps, excluded, *, conditional=False):
    results = {}
    lock = open_lock(root, report[side], model)
    for key, fmt, info, reason, raw in _partial_inputs(root, model, lock, gaps, excluded):
        paired = reason == "FLOATING_REFERENCE"
        targets = {}
        for suite in report["suites"].values():
            for profile, view in suite.items():
                if conditional:
                    view = view.get("conditional")
                    if not view or key in view["included"]:
                        continue
                diff = view["domain_projection"]
                rows = diff.get("conflicts", diff.get("diagnostics", {}).get("samples", ()))[:MAX_EXAMPLES]
                if rows and any(r["id"] == key for r in model["profiles"][profile]):
                    targets[profile] = (diff, rows)
        if not targets:
            continue
        # Never splice valid lines into the index, approval or simulation.
        names = {r["witness"] for _, rows in targets.values() for r in rows}
        lines, wildcards = partial_proofs(key, raw, fmt, names)
        if paired and not lines and not wildcards:
            continue
        views = {profile: _anchors(model, profile, key, side, diff, rows, lines, wildcards)
                 for profile, (diff, rows) in targets.items()}
        results[key] = dict(lock=report[side], sha256=info["sha256"],
                            reason="OTHER_SIDE_UNREADABLE" if paired else reason, profiles=views)
    return results


def incomplete_review(view):
    return bool(view["format_blocks"]) or any(
        gap not in (None, "IP_SCOPE", "RUNTIME_DATA", "FLOATING_REFERENCE")
        for pair in view["unproven"].values() for gap in pair)


def guard_action(item, proofs, incomplete):
    earlier = any("earlier" in (hit[lane], hit.get("after_exact_skip", {}).get(lane))
                  for side in proofs.values() for hit in side.values() if hit
                  for lane in ("traffic", "dns"))
    if earlier:
        item.update(projected_action=item["action"], action="RECHECK_PARTIAL")
    elif item["action"] in ("CHECK_EXACT", "VERIFY_DOWNLOAD") and incomplete:
        item.update(projected_action=item["action"], action="REBUILD_COVERAGE")


def review_plan(view, profile, partial):
    """Attach the corresponding original-line proofs, without filling any gap."""
    diff = view["domain_projection"]
    items = diff.pop("items")
    groups = {}
    incomplete = incomplete_review(view)
    for i, item in enumerate(items):
        proofs = {}
        for side, providers in partial.items():
            for source, info in providers.items():
                evidence = info["profiles"].get(profile)
                if not evidence:
                    continue
                hit = next((x for x in evidence["positives"] if x["sample"] == i), None)
                if hit:
                    # Key cases on the actual line proofs as well as relative
                    # order. Never combine a known hit with an unknown witness.
                    proof = {k: v for k, v in hit.items() if k != "sample"}
                else:
                    proof = None
                proofs.setdefault(side, {})[source] = proof
        guard_action(item, proofs, incomplete)
        # Within this profile both generations, both lanes and every ordered
        # binding must agree. Keep every sample and all original findings.
        signature = fingerprint([item, proofs])
        item.update(sample=i, case=groups.setdefault(signature, len(groups)))
        if proofs:
            item["partial"] = {side: {src: ("positive" if p else "unknown") for src, p in pair.items()}
                               for side, pair in proofs.items()}
    return dict(items=items, cases=len(groups), actions=Counter(x["action"] for x in items),
                omitted=view["comparable_conflicts"]-len(items), switch=False)


def _observed_side(root, side, data, excluded):
    """Supplemental evidence only. Never change load(), which also feeds HND2."""
    model, lock, gaps = side
    extra, audit = {}, {}
    needed = excluded & {"sk_reject", "sk_download_extra"}
    for key, fmt, info, _, raw in _partial_inputs(root, model, lock, gaps, needed):
        if key == "sk_download_extra" and fmt == "classical":
            audit[key] = wildcard_evidence(raw)
        if key == "sk_reject" and fmt == "domain":
            try:
                terms, details = observed_ad(raw)
                if key not in data:
                    require(len(terms) + sum(map(len, data.values())) <= 400_000, "BATCH_TERM_LIMIT")
                    extra[key] = terms
                audit[key] = details
            except Pause as exc:
                audit[key] = dict(sha256=info["sha256"], reason=str(exc))
    return extra, audit


def _conditional(profile, scope, sides, data, included, gaps, formats, recheck, pages):
    # Both observations must be whole. Missing, malformed or unbound sources
    # are never filled using lines from the other revision.
    plans = [projection(model, profile, {k: v for k, v in rows.items() if k in included})
             for (model, _, _), rows in zip(sides, data)]
    stream = None
    if pages is not None:
        omitted = set(gaps) - included
        stream = pages.writer(profile, sides, omitted, dict(unproven=gaps, format_blocks=formats),
                              conditional=True)
    try:
        diff = compare(*plans, scope=[*scope, "observed"], review=True, sweep=Sweep(),
                       recheck=recheck, stream=stream)
    except Pause as exc:
        diff = dict(state="paused", reason=str(exc), switch=False)
    if stream is not None:
        stream.finish(diff)
    count = (len(diff["conflicts"]) if "conflicts" in diff else diff.get("totals", {}).get("conflicts"))
    return dict(state="paused", switch=False, unproven=gaps, format_blocks=formats,
                domain_projection=diff, conflict_count=None, comparable_conflicts=count)


def evaluate(model, root, old, new, decoder, converter_hash=None, *, historic=True, pages=None):
    previous = previous_catalog(root, old)
    require(previous["suites"] == model["suites"], "PROFILE_COVERAGE")
    a, b = open_lock(root, old, previous), open_lock(root, new, model)
    before_main, main = manifest(previous, a), manifest(model, b)
    formats = dict(current={}, candidate={})
    old_data, old_gaps = load(previous, root, a, decoder, formats=formats["current"])
    new_data, new_gaps = load(model, root, b, decoder, formats=formats["candidate"])
    report = dict(schema=2, current=old, candidate=new, catalog=fingerprint(model),
                  main=main, previous_digest=before_main["digest"],
                  package_changes=delta(before_main, main),
                  converter=converter_hash, state="paused", switch=False,
                  revisions=[a["revision"], b["revision"]], changes={}, suites={}, formats=formats)
    for key in sorted(a["sources"].keys() & b["sources"].keys()):
        before, after = a["sources"][key], b["sources"][key]
        if "missing" in before or "missing" in after:
            continue
        if before["origin"] == "meta" and a["revision"] == b["revision"] and before["path"] == after["path"]:
            require(before == after, "REVISION_MUTATED")
        if before != after:
            change = dict(before=before, after=after)
            if key in old_data and key in new_data:
                left, right = set(old_data[key]), set(new_data[key])
                change.update(added=len(right-left), removed=len(left-right))
            report["changes"][key] = change
    report["observations"] = {key: dict(previous=a["sources"].get(key) if historic else None, current=after)
                              for key, after in b["sources"].items() if after["origin"] == "sukka"}
    excluded = (previous["sources"].keys() - old_data.keys()) | (model["sources"].keys() - new_data.keys())
    sides = ((previous, a, old_gaps), (model, b, new_gaps))
    keep = _recheck_exact(root, old_data, new_data, sides, excluded)
    observed = []
    for key, side, data in zip(("current", "candidate"), sides, (old_data, new_data)):
        extra, audit = _observed_side(root, side, data, excluded)
        rows = {**data, **extra}
        if "sk_reject" in excluded and "terms" not in audit.get("sk_reject", {}):
            rows.pop("sk_reject", None)
        observed.append(rows)
        if audit:
            report.setdefault("observed_checks", {})[key] = audit
    for suite, profiles in model["suites"].items():
        result = {}
        for profile in profiles:
            bound = {r["id"] for m in (previous, model) for r in m["profiles"][profile]}
            format_blocks = sorted(bound & (formats["current"].keys() | formats["candidate"].keys()))
            def evidence(side, key, status):
                return status if key in side["sources"] else "ABSENT"
            gaps = {key: [evidence(previous, key, old_gaps.get(key)),
                          evidence(model, key, new_gaps.get(key))]
                    for key in sorted(bound & (old_gaps.keys() | new_gaps.keys()))}
            original_gaps = gaps.copy()
            # Opaque coverage never authorizes a fix. Compare the same known
            # projection on both sides so an unreadable source is not a deletion.
            common = set()
            room = MAX_TERMS - 4  # fixed system DNS entries
            comparable = bound - {k for k in bound if
                                  (k in previous["sources"] and k not in old_data) or
                                  (k in model["sources"] and k not in new_data)}
            for key in sorted(comparable - {"MATCH"},
                              key=lambda k: (len(old_data.get(k, ()))+len(new_data.get(k, ())), k)):
                # Keep smaller independent sources inspectable when one very
                # large list exhausts the combined before/after partition.
                size = len(set(old_data.get(key, ())).union(new_data.get(key, ())))
                if size > room:
                    gaps[key] = [evidence(side, key, "PARTITION_LIMIT") for side in (previous, model)]
                else:
                    common.add(key)
                    room -= size
            plans = [projection(m, profile, {k: v for k, v in data.items() if k in common})
                     for m, data in ((previous, old_data), (model, new_data))]
            stream = None
            if pages is not None:
                stream = pages.writer(profile, sides, excluded, dict(unproven=gaps, format_blocks=format_blocks))
            try:
                scope = [old, new, profile, converter_hash]
                # Even parseable predicates may be invalid for the index.
                recheck = None if common.intersection(format_blocks) else keep.get(profile, ())
                diff = compare(*plans, scope=scope, review=True, recheck=recheck, stream=stream)
                if gaps or format_blocks:
                    diff.update(state="paused", proposed=[])
            except Pause as exc:
                diff = dict(state="paused", reason=str(exc), switch=False)
            if stream is not None:
                stream.finish(diff)
            # A count over comparable sources is not an overall finding
            # when any channel is missing or outside the public model.
            count = (len(diff["conflicts"]) if "conflicts" in diff
                     else diff.get("totals", {}).get("conflicts"))
            result[profile] = dict(unproven=gaps, format_blocks=format_blocks, domain_projection=diff,
                                   comparable_conflicts=count,
                                   conflict_count=None if gaps or format_blocks or "reason" in diff else count,
                                   state=diff["state"])
            # Keep the original comparison, its anchors and all blockers. The
            # separate replay never yields a proposal or an applicable batch.
            expanded = comparable - {"MATCH"}
            if "sk_reject" in bound and all("sk_reject" in rows for rows in observed):
                expanded.add("sk_reject")
            if expanded != common:
                detail = _conditional(profile, scope, sides, observed, expanded,
                                      original_gaps, format_blocks, recheck, pages)
                detail["included"] = sorted(expanded - common)
                result[profile]["conditional"] = detail
        report["suites"][suite] = result
    # An unreadable source on one side removes it from BOTH projections. A
    # complete opposite-side observation can still contradict a sample.
    report["partial_sources"] = dict(
        current=_partial_sources(report, root, previous, "current", old_gaps, excluded),
        candidate=_partial_sources(report, root, model, "candidate", new_gaps, excluded))
    if any("conditional" in view for suite in report["suites"].values() for view in suite.values()):
        report["conditional_partial_sources"] = {
            key: _partial_sources(report, root, m, key, gaps, excluded, conditional=True)
            for key, (m, _, gaps) in zip(("current", "candidate"), sides)}
    for suite in report["suites"].values():
        for profile, view in suite.items():
            if view["comparable_conflicts"] is not None:
                view["review_plan"] = review_plan(view, profile, report["partial_sources"])
            detail = view.get("conditional")
            if detail and detail["comparable_conflicts"] is not None:
                detail["review_plan"] = review_plan(detail, profile, report["conditional_partial_sources"])
    bound_report(report)
    return report
