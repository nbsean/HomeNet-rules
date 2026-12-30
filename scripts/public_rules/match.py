# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline comparison of ordered domain projections. No filesystem or network."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
import re

MAX_TERMS = 200_000
MAX_DEPTH = 48
MAX_CHANGES = 4096
MAX_EXAMPLES = 64
MAX_WORK = 6_000_000
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CLAIMS = {"ad", "accelerator", "download"}
BUSINESS = {"service", "fixed", "personal"}


class Pause(ValueError):
    """Only constant reason codes, never a provider row or a local name."""


def require(condition, code):
    if not condition:
        raise Pause(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def domain(text):
    require(isinstance(text, str) and text.isascii(), "INVALID_DOMAIN")
    text = text.lower().removesuffix(".")
    labels = text.split(".")
    require(0 < len(text) <= 253 and len(labels) <= MAX_DEPTH
            and all(LABEL.fullmatch(s) for s in labels), "INVALID_DOMAIN")
    require(not all(s.isdigit() for s in labels), "AMBIGUOUS_ADDRESS")
    return text


def predicate(text):
    return "+." + domain(text[2:]) if text.startswith("+.") else domain(text)


def index_key(term, *, meta=False):
    labels = term.removeprefix("+.").split(".")
    # A Meta suffix covers the root and descendants. A single-label
    # exact rule is never a substitute, even in the same source.
    if len(labels) == 1:
        require(meta and term.startswith("+.") and LABEL.fullmatch(labels[0]), "INDEX_DOMAIN")
    require(re.search("[a-z]", labels[-1]), "INDEX_DOMAIN")
    return ".".join(reversed(labels))+"."


def provider_term(line, fmt):
    if fmt == "classical":
        kind, _, name = line.partition(",")
        require(kind in ("DOMAIN", "DOMAIN-SUFFIX"), "UNSUPPORTED_PREDICATE")
        return ("+." if kind == "DOMAIN-SUFFIX" else "") + domain(name)
    require(fmt == "domain", "UNSUPPORTED_PROVIDER")
    return predicate(line)


def parse(raw, fmt, *, findings=None, meta=False):
    """Mihomo's converted domain text, or the two supported classical kinds."""
    require(fmt in ("domain", "classical"), "UNSUPPORTED_PROVIDER")
    require(0 < len(raw) <= 8 << 20 and raw.count(b"\n") <= MAX_TERMS, "CONTENT_LIMIT")
    terms = set()
    try:
        rows = raw.decode("utf-8-sig").split("\n")
    except UnicodeError:
        raise Pause("ENCODING") from None

    def note(code, number, detail=None):
        item = findings.setdefault(code, dict(count=0, lines=[]))
        item["count"] += 1
        if detail:
            item.setdefault("kinds", Counter())[detail] += 1
        if len(item["lines"]) < 8:
            item["lines"].append(number)

    failed = None
    for number, line in enumerate(rows, 1):
        line = line.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        try:
            term = provider_term(line, fmt)
        except Pause as error:
            if findings is None:
                raise
            failed = failed or str(error)
            detail = None
            if str(error) == "UNSUPPORTED_PREDICATE" and line.startswith("DOMAIN-WILDCARD,"):
                detail = "WILDCARD"
            elif str(error) == "INVALID_DOMAIN" and "_" in line:
                detail = "UNDERSCORE"
            note(str(error), number, detail)
            continue
        if findings is not None:
            # Apply the same source restriction as the local HND2 writer.
            # Keep unrepresentable predicates in the comparison.
            try:
                index_key(term, meta=meta)
            except Pause:
                note("SINGLE_LABEL" if "." not in term.removeprefix("+.") else "INDEX_DOMAIN", number)
        terms.add(term)
    if failed:
        raise Pause(failed)  # Never let a partially parsed provider escape.
    require(0 < len(terms) <= MAX_TERMS, "EMPTY_OR_LARGE")
    return sorted(terms)


@dataclass(frozen=True)
class Row:
    source: str
    kind: str
    target: str
    terms: tuple
    exclude: tuple = ()


def parents(name):
    while name:
        yield name
        name = name.partition(".")[2]


def matching_terms(name):
    return [name] + ["+." + part for part in parents(name)]


def positive_lines(raw, fmt, names, *, source=None):
    """Only evidence for named witnesses. Never construct a partial provider."""
    wanted = {term for name in names for term in matching_terms(name)}
    lines = {}
    for number, encoded in enumerate(raw.split(b"\n"), 1):
        text = encoded.decode("utf-8-sig" if number == 1 else "utf-8").removesuffix("\r")
        if not text or text.startswith("#"):
            continue
        try:
            term = provider_term(text, fmt)
            if term not in wanted or term in lines:
                continue
            # Literal single-label ad suffixes are positive evidence only.
            # matching_terms enforces the label boundary. No new index keys.
            if not (source == "sk_reject" and fmt == "domain" and term.startswith("+.")
                    and "." not in term[2:] and text == term):
                index_key(term)
        except Pause:
            continue
        # Require literal canonical spelling. Unsupported forms, normalization
        # ambiguities and the absence of a positive line all remain unknown.
        raw_name = text.partition(",")[2] if fmt == "classical" else text.removeprefix("+.")
        if raw_name != term.removeprefix("+."):
            continue
        lines[term] = dict(line=number, sha256=digest(encoded))
    return lines


def representative(root, reserved):
    # If all possible children are exhausted we cannot certify the open
    # branch. Never reuse a known child as a witness for its siblings.
    if len(root) >= 252:
        return None
    for i in range(len(reserved) + 1):
        label = str(i)
        if len(root) + 1 + len(label) > 253:
            break
        if label not in reserved:
            return label + "." + root
    raise Pause("NO_SIBLING_PROOF")


def witnesses(terms):
    # An exact hit only changes at its own name. A suffix also changes
    # the remaining descendants outside narrower predicates. Enumerate
    # a witness for each such region, including anchors of exclusions.
    roots = {s.removeprefix("+.") for s in terms}
    require(len(roots) <= MAX_TERMS, "PARTITION_LIMIT")
    children = defaultdict(set)
    count = 0
    for name in roots:
        for sub in parents(name):
            count += 1
            require(count <= MAX_WORK, "PARTITION_LIMIT")
            first, _, rest = sub.partition(".")
            if rest in roots:
                children[rest].add(first)
    for root in sorted(roots):
        yield root
        if "+." + root in terms or root in children:
            child = representative(root, children[root])
            if child:
                yield child


class Index:
    def __init__(self, rows, dns=False, *, sweep=None):
        self.rows = tuple(rows)
        self.by_id = {}
        self.terms = set()
        self.entries = defaultdict(list)
        self.work = 0
        total = 0
        for i, row in enumerate(rows):
            require(row.source and row.source not in self.by_id, "DUPLICATE_SOURCE")
            self.by_id[row.source] = row
            require(row.kind in BUSINESS | CLAIMS | {"default", "system", "domestic"}, "BAD_KIND")
            block, illegal = ("BLOCK", "REJECT") if dns else ("REJECT", "BLOCK")
            require(row.target and row.target != illegal and
                    (row.kind != "ad" or row.target == block), "INVALID_ACTION")
            if row.kind == "default":
                require(i == len(rows)-1 and not row.terms and not row.exclude, "BAD_DEFAULT")
                continue
            total += len(row.terms) + len(row.exclude)
            require(row.terms, "SOURCE_BOUND")
            if sweep is not None:
                # The offline comparison builds entries only for the current
                # path. The same index and work counter span all partitions.
                sweep.check(row, total)
                continue
            require(total <= MAX_TERMS, "SOURCE_BOUND")
            for term in row.terms:
                require(predicate(term) == term, "UNNORMALIZED")
                self.entries[term].append(i)
                self.terms.add(term)
            for exclusion in row.exclude:
                require(predicate(exclusion) == exclusion, "UNNORMALIZED")
                self.terms.add(exclusion)
        require(rows and rows[-1].kind == "default", "NO_DEFAULT")
        self.key = fingerprint([vars(r) for r in rows])

    def hits(self, name, suffixes=None):
        terms = matching_terms(name)
        found = {}
        for term in terms:
            for i in self.entries.get(term, ()):
                self.work += 1 + len(self.rows[i].exclude)
                require(self.work <= MAX_WORK, "MATCH_LIMIT")
                if not any(e in terms for e in self.rows[i].exclude):
                    found.setdefault(i, term)
                    # The first hit explains the match, but removing that exact
                    # row would still leave every covering suffix in this source.
                    if suffixes is not None and term != name:
                        suffixes.setdefault(self.rows[i].source, []).append(term)
        return [(self.rows[i], found[i]) for i in sorted(found)] + [(self.rows[-1], "*")]


@dataclass
class Plan:
    traffic: list[Row]
    dns: list[Row]


def fact(route, dns):
    row, term = route
    resolver, match = dns
    return dict(source=row.source, match=term, kind=row.kind, exit=row.target,
                dns=resolver.target, dns_source=resolver.source, dns_match=match)


def binding(hit):
    row, term = hit
    return (row.source, row.kind, row.target, term)


def record_existing(stats, code, winner, hidden):
    stats["counts"][code] += 1
    source = winner[0].source
    key = (code, source, hidden)
    groups = stats["groups"]
    if key in groups or len(groups) < 24:
        groups[key] += 1
    else:
        stats["other"] += 1


def business_behind(hits, source):
    return any(row.source == source and row.kind in BUSINESS for row, _ in hits[1:])


def to_business(hits):
    # A fallback *after* the first hidden business cannot take that
    # business's place. Retain every intervening match, in real order.
    prefix = []
    for hit in hits[1:]:
        prefix.append(binding(hit))
        if hit[0].kind in BUSINESS:
            break
    return prefix


def covered_exact(name, source, lanes):
    """Prove one hidden exact term redundant, independently on both lanes."""
    proof = None
    for old, new, prior, current in lanes:
        # Retain a fresh review for every order, role, exclusion, target or
        # suffix change. In particular, never simplify a claim itself.
        if len(old) != len(new) or prior != current or source not in prior:
            return None
        change = None
        for left, right in zip(old, new):
            row, term = left
            if binding(left)[:3] != binding(right)[:3] or row.exclude != right[0].exclude:
                return None
            if term == right[1]:
                continue
            if row.source != source or row.kind not in ("service", "fixed"):
                return None
            suffix = prior[source][0]
            if {term, right[1]} != {name, suffix}:
                return None
            change = dict(witness=name, winner=old[0][0].source, hidden=source,
                          suffix=suffix, exact="removed" if term == name else "added")
        if not change or proof and proof != change:
            return None
        proof = change
    return proof


def problems(old, new, channel, stats):
    before, winner = old[0][0], new[0][0]
    codes, hidden = [], {}
    if before.kind in BUSINESS:
        if winner.source != before.source:
            taken = winner.kind in CLAIMS and business_behind(new, before.source)
            codes.append("BUSINESS_TAKEN" if taken else "BUSINESS_LOST")
        elif before.target != winner.target:
            codes.append("BUSINESS_ROUTE_CHANGED")
    if winner.kind in CLAIMS or winner.kind in BUSINESS:
        inverse = winner.kind in BUSINESS
        prior = {hit[0].source: binding(hit) for hit in old}
        same = binding(old[0]) == binding(new[0])
        for hit in new[1:]:
            item = hit[0]
            if item.kind in (CLAIMS if inverse else BUSINESS):
                code = "SOURCE_HIDDEN" if inverse else "HIDDEN_BUSINESS"
                if winner.kind == "personal" and item.kind == "ad":
                    code = "PERSONAL_BEFORE_AD"
                previous = prior.get(item.source)
                if same and previous == binding(hit):
                    record_existing(stats, channel + code, new[0], item.source)
                    continue
                if code not in codes and "BUSINESS_TAKEN" not in codes:
                    codes.append(code)
                if previous is None:
                    hidden[item.source] = "BOTH_NEW" if winner.source not in prior else "NEW_HIDDEN"
                elif before.source != winner.source:
                    hidden[item.source] = "WINNER_CHANGED"
                elif binding(old[0])[:3] == binding(new[0])[:3] and previous[:3] == binding(hit)[:3]:
                    # Same owners and targets at this witness. A different
                    # matching predicate still needs review for scope changes.
                    hidden[item.source] = "PREDICATE_CHANGED"
                else:
                    hidden[item.source] = "BINDING_CHANGED"
    # A former hidden service can exit even as the claim changes. Check
    # the entire new chain: returning to first place is not a withdrawal.
    if before.kind in CLAIMS and len(old) > 2:
        behind = {row.source for row, _ in old[1:] if row.kind in BUSINESS}
        if behind - {row.source for row, _ in new if row.kind in BUSINESS}:
            codes.append("HIDDEN_BUSINESS_LOST")
        elif behind and not hidden and binding(old[0]) == binding(new[0]) and to_business(old) != to_business(new):
            codes.append("TAIL_CHANGED")
    return [channel + code for code in codes], hidden


def relaxations(left, right):
    codes = []
    if left["exit"] == "REJECT" and right["exit"] != "REJECT":
        codes.append("REJECT_LIFTED")
    if left["dns"] == "BLOCK" and right["dns"] != "BLOCK":
        codes.append("DNS_BLOCK_LIFTED")
    return codes


def tail_only(row):
    return all(code in ("TAIL_CHANGED", "DNS_TAIL_CHANGED") for code in row["codes"])


class Diagnostics:
    """Bounded evidence for either a per-profile or a whole-report overflow."""
    def __init__(self):
        self.affected = self.conflicts = 0
        self.routes = Counter()
        self.reasons = Counter()
        self.overlaps = dict(traffic=Counter(), dns=Counter())
        self.samples = []
        self.leading = 0

    def wants(self, row):
        return len(self.samples) < MAX_EXAMPLES or (self.leading < MAX_EXAMPLES and not tail_only(row))

    def add(self, row, following=None):
        def pair(f):
            return f["source"], f["exit"], f["dns_source"], f["dns"]
        self.affected += 1
        key = pair(row["before"]), pair(row["after"])
        if key in self.routes or len(self.routes) < MAX_EXAMPLES:
            self.routes[key] += 1
        if "codes" in row:
            self.conflicts += 1
            self.reasons.update(row["codes"])
            for lane, hidden in row.get("overlap", {}).items():
                self.overlaps[lane].update(hidden.values())
            if self.wants(row):
                # Keep order within each class. Late withdrawals and lifted
                # blocks displace only purely secondary samples, never totals.
                index = len(self.samples)
                if not tail_only(row):
                    index = self.leading
                    self.leading += 1
                self.samples.insert(index, dict(row, after_exact_skip=following) if following else row)
                del self.samples[MAX_EXAMPLES:]
                return index

    def paused(self, cause, existing, permissions):
        details = dict(reasons=self.reasons, overlaps=self.overlaps, samples=self.samples,
                       omitted_conflicts=self.conflicts-len(self.samples),
                       routes=[dict(before=x, after=y, count=n) for (x, y), n in self.routes.items()],
                       omitted_regions=self.affected-sum(self.routes.values()))
        return dict(state="paused", reason="REPORT_LIMIT", limit=cause, switch=False, proposed=[],
                    totals=dict(affected=self.affected, conflicts=self.conflicts), existing=existing,
                    diagnostics=details, requires_separate_permission=dict(permissions))


def skip_exact(traffic, dns):
    """Leave other sources in order even if DNS had a different first hit."""
    source = traffic[0][0].source
    following = [hit for hit in dns if hit[0].source != source]
    require(following, "BAD_DEFAULT")
    return traffic[1:], following


def assess(old, new, old_dns, new_dns, left, right, stats, *, exact=False):
    codes, hidden = problems(old, new, "", stats)
    dns_codes, dns_hidden = problems(old_dns, new_dns, "DNS_", stats)
    codes.extend(dns_codes)
    if old[0][0].kind in BUSINESS and left["dns"] != right["dns"] and not dns_codes:
        codes.append("DNS_BINDING_CHANGED")
    if exact and not codes and (left["source"] != right["source"] or left["dns_source"] != right["dns_source"]):
        # Equal resolver targets do not prove that the original owner returned.
        codes.append("EXCEPTION_DESTINATION")
    permission = relaxations(left, right)
    codes.extend(permission)
    if (right["exit"] == "REJECT") != (right["dns"] == "BLOCK"):
        code = "REJECT_DNS_EXTERNAL" if right["exit"] == "REJECT" else "DNS_BLOCKS_TRAFFIC"
        if left == right and not exact:
            record_existing(stats, code, new[0], right["dns_source"])
        else:
            codes.append(code)
    return codes, hidden, dns_hidden, permission


def review_item(row, old, new, old_dns, new_dns, suffixes, trial):
    """Group identical projected chains, never infer a whole suffix from one witness."""
    chains = [[binding(h) for h in hits] for hits in (old, new, old_dns, new_dns)]
    codes = set(row["codes"])
    item = dict(chain=fingerprint(chains))
    if trial:
        item["trial"] = trial
        source = new[0][0].source
        if trial["remaining"] or trial["after"] != row["before"]:
            item["action"] = "RECHECK_TAIL"
        elif source == "ads_domain":
            item["action"] = "CHECK_EXACT"
        elif source in ("sk_download", "sk_download_extra"):
            # Device-side ownership, sole claim and seal are not proved here.
            item["action"] = "VERIFY_DOWNLOAD"
        else:
            item["action"] = "KEEP_PROTECTION"
    elif codes & {"TAIL_CHANGED", "DNS_TAIL_CHANGED", "HIDDEN_BUSINESS_LOST", "DNS_HIDDEN_BUSINESS_LOST"}:
        item["action"] = "RECHECK_TAIL"
        item["tail"] = {}
        for lane, (prev, cur) in (("traffic", chains[:2]), ("dns", chains[2:])):
            for left, right in zip(prev, cur):
                if left != right:
                    detail = item["tail"][lane] = dict(before=left, after=right)
                    active = {source for source, kind, _, _ in cur if kind in BUSINESS}
                    lost = [source for source, kind, _, _ in prev[1:] if kind in BUSINESS and source not in active]
                    if lost:
                        detail.update(lost=lost[:2], omitted=max(0, len(lost)-2))
                    break
    elif codes <= {"BUSINESS_LOST", "DNS_BUSINESS_LOST"} and all(
            after[0][1] == "default" if prefix+"BUSINESS_LOST" in codes else before == after
            for (before, after), prefix in ((chains[:2], ""), (chains[2:], "DNS_"))):
        item["action"] = "VERIFY_WITHDRAWAL"
    elif codes <= {"REJECT_LIFTED", "DNS_BLOCK_LIFTED"}:
        item["action"] = "VERIFY_RELAXATION"
    elif codes <= {"HIDDEN_BUSINESS", "DNS_HIDDEN_BUSINESS"} and all(
            [h[:3] for h in a] == [h[:3] for h in b] for a, b in (chains[:2], chains[2:])):
        item["action"] = "REVIEW_SCOPE"
        # The selected term can change on a hidden binding while both leading
        # predicates stay the same. Show what actually changed on each lane.
        item["predicates"] = {}
        for lane, (prev, cur) in (("traffic", chains[:2]), ("dns", chains[2:])):
            changes = [dict(source=a[0], before=a[3], after=b[3])
                       for a, b in zip(prev, cur) if a[3] != b[3]]
            item["predicates"][lane] = dict(changes=changes[:2], omitted=max(0, len(changes)-2))
    elif codes & {"BUSINESS_LOST", "DNS_BUSINESS_LOST"}:
        item["action"] = "VERIFY_OWNERSHIP"
    elif new[0][0].kind in CLAIMS:
        item["action"] = "KEEP_PROTECTION"
    else:
        item["action"] = "VERIFY_OWNERSHIP"
    if new[0][0].source in suffixes and new[0][0].kind in CLAIMS:
        item["suffix_coverage"] = True
    return item


def compare(previous, candidate, corrections=(), *, scope="", review=False, recheck=(), sweep=None, stream=None):
    """Compare matching *pairs*. Neither channel infers a hit from the other."""
    require((sweep is None and stream is None) or (review and not corrections), "REVIEW_ONLY")
    a, b = Index(previous.traffic, sweep=sweep), Index(candidate.traffic, sweep=sweep)
    u, v = Index(previous.dns, True, sweep=sweep), Index(candidate.dns, True, sweep=sweep)
    require(a.rows[-1] == b.rows[-1] and u.rows[-1] == v.rows[-1], "DEFAULT_CHANGED")
    batch = fingerprint([scope, a.key, b.key, u.key, v.key])
    approved = {}
    for item in corrections:
        require(isinstance(item, dict) and set(item) == {"batch", "source", "exact", "owner"}
                and item["batch"] == batch, "STALE_CORRECTION")
        name = domain(item["exact"])
        require(name == item["exact"] and name not in approved, "INVALID_CORRECTION")
        approved[name] = item
    changes, issues, fixes = [], [], []
    items, simulations = [], []
    audit = Diagnostics()
    stats = dict(counts=Counter(), groups=Counter(), other=0)
    permissions = Counter()
    names = (witnesses(a.terms | b.terms | u.terms | v.terms | approved.keys())
             if sweep is None else sweep.traverse((a, b, u, v)))
    for name in names:
        prev, cur, prev_dns, cur_dns = {}, {}, {}, {}
        old, new = a.hits(name, prev), b.hits(name, cur)
        old_dns, new_dns = u.hits(name, prev_dns), v.hits(name, cur_dns)
        before, first = old[0][0], new[0][0]
        raw = fact(new[0], new_dns[0])
        # One exact removal on ONE source. No suffix rewrites. Keep all later
        # matches in both lists, including other blockers and downloads.
        eligible = (before.kind in BUSINESS and first.kind in CLAIMS
                    and before.source != first.source and new[0][1] == name
                    and first.source not in cur and first.source not in cur_dns
                    and business_behind(new, before.source))
        applied = False
        if eligible:
            fix = dict(batch=batch, source=first.source, exact=name, owner=before.source)
            if name in approved:
                require(approved.pop(name) == fix, "INVALID_CORRECTION")
                new, new_dns = skip_exact(new, new_dns)
                applied = True
            elif audit.affected < MAX_CHANGES:
                fixes.append(fix)
        left, right = fact(old[0], old_dns[0]), fact(new[0], new_dns[0])
        codes, hidden, dns_hidden, permission = assess(
            old, new, old_dns, new_dns, left, right, stats, exact=applied)
        if (not applied and recheck is not None and name not in recheck and
                codes == ["HIDDEN_BUSINESS", "DNS_HIDDEN_BUSINESS"] and
                hidden == dns_hidden and list(hidden.values()) == ["PREDICATE_CHANGED"]):
            source = next(iter(hidden))
            proof = covered_exact(name, source, ((old, new, prev, cur), (old_dns, new_dns, prev_dns, cur_dns)))
            if proof:
                for code in codes:
                    record_existing(stats, code, new[0], source)
                covered = stats.setdefault("covered_exact", dict(counts=Counter(), samples=[]))
                if stream is not None:
                    stream(dict(witness=name, before=left, after=right, covered=proof))
                covered["counts"][proof["exact"]] += 1
                if len(covered["samples"]) < MAX_EXAMPLES:
                    covered["samples"].append(proof)
                continue
        permissions.update(permission)
        if left != right or codes or applied:
            row = dict(witness=name, before=left, after=right)
            if applied:
                row["uncorrected"] = raw
                row["exact_skip_effect"] = relaxations(raw, right)
            if permission:
                row["requires_separate_permission"] = permission
            if codes:
                row.update(codes=codes, shadowed=list(hidden), dns_shadowed=list(dns_hidden))
                if hidden or dns_hidden:
                    row["overlap"] = dict(traffic=hidden, dns=dns_hidden)
            following = trial = None
            sample = bool(codes) and audit.wants(row)
            if eligible and not corrections and (stream is not None or sample or review and audit.affected < MAX_CHANGES):
                # Distinct exact names affect disjoint witnesses. Reassess
                # both ordered tails here without rebuilding four indexes.
                next_traffic, next_dns = skip_exact(new, new_dns)
                following = fact(next_traffic[0], next_dns[0])
                if review:
                    reasons = assess(old, next_traffic, old_dns, next_dns, left, following,
                                     dict(counts=Counter(), groups=Counter(), other=0), exact=True)[0]
                    trial = dict(after=following, exact_skip_effect=relaxations(raw, following),
                                 remaining=reasons)
                    if audit.affected < MAX_CHANGES:
                        simulations.append(dict(skip=fix, **trial))
            index = audit.add(row, following)
            if review and (sample or (stream is not None and codes)):
                item = review_item(row, old, new, old_dns, new_dns, cur.keys() | cur_dns.keys(), trial)
                if sample:
                    items.insert(index, item)
                    del items[MAX_EXAMPLES:]
            if stream is not None:
                # The summary later attaches its own sample IDs and action guards.
                detail = row.copy()
                if codes:
                    detail["review"] = item.copy()
                if following:
                    detail["after_exact_skip"] = following
                stream(detail)
            if audit.affected <= MAX_CHANGES:
                (issues if codes else changes).append(row)
            elif audit.affected == MAX_CHANGES + 1:
                require(not corrections, "REPORT_LIMIT")
                changes.clear()
                issues.clear()
                fixes.clear()
                simulations.clear()
    require(not approved, "INVALID_CORRECTION")
    stats["groups"] = [dict(code=k, source=s, hidden=h, count=n)
                       for (k, s, h), n in stats["groups"].items()]
    if covered := stats.get("covered_exact"):
        # Proofs use only slots left by conflicts. Never crowd out a risk.
        del covered["samples"][MAX_EXAMPLES-len(audit.samples):]
        covered["omitted"] = sum(covered["counts"].values()) - len(covered["samples"])
    if audit.affected > MAX_CHANGES:
        result = audit.paused("regions", stats, permissions)
    else:
        # The full report and byte-limit fallback must use the same sample
        # indexes as the review plan and original-line evidence.
        if review:
            issues.sort(key=tail_only)
        result = dict(batch=batch, changes=changes, conflicts=issues, proposed=fixes,
                      existing=stats, requires_separate_permission=dict(permissions),
                      existing_review_required=bool(stats["counts"]),
                      corrections=list(corrections), state="blocked" if issues else "review",
                      switch=False)
    if review:
        result["items"] = items
        if simulations:
            result["simulation"] = simulations
    if sweep is not None:
        result.pop("batch", None)
        for trial in simulations:
            trial["skip"].pop("batch", None)
        result.update(state="paused", proposed=[], partitions=sweep.stats)
    return result
