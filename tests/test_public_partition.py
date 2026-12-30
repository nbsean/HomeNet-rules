# SPDX-License-Identifier: GPL-3.0-or-later
"""Local review only. All inputs synthetic, no network or target access."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

from locked_input import catalog
from scripts.public_rules import match, observed, pack, partition
from scripts.public_rules.match import Index, Pause, Plan, Row, compare, digest, witnesses
from scripts.public_rules.partition import Sweep, observed_ad
from scripts.public_rules.summary import summary


def rows(prefix):
    return [
        Row("sk_reject", "ad", "BLOCK" if prefix else "REJECT", ("+.s.example",),
            ("+.leave.s.example", "safe.s.example")),
        Row("two", "download", "LOW_COST", ("+.example",), ("a.s.example",)),
        Row("pay", "personal", "DIRECT" if prefix else "PROXY",
            ("pay.s.example", "+.wallet.example", "+.leave.s.example")),
        Row("MATCH", "default", "PROXY" if prefix else "NO_MATCH", ())]


def collected(indexes, names):
    result = {}
    for name in names:
        assert name not in result
        facts = []
        for idx in indexes:
            suffixes = {}
            facts.append(([match.binding(hit) for hit in idx.hits(name, suffixes)], suffixes))
        result[name] = facts
    return result


class OrderedSweep(unittest.TestCase):
    def test_all_witnesses_and_four_chains_match_across_partitions(self):
        rnd = random.Random(72)
        roots = ("example", "s.example", "leave.s.example", "wallet.example")
        for repeat in range(12):
            sets = [rows(False), rows(False), rows(True), rows(True)]
            for rules in sets:
                names = tuple(sorted({rnd.choice(("", "+.")) + str(rnd.randrange(12))
                                      + "." + rnd.choice(roots) for i in range(10)}))
                rules.insert(rnd.randrange(4), Row("more", "fixed", "DIRECT", names))
                # Include an ordinary exact and covering suffix on one source.
                rules.insert(0, Row("extra", "service", "DIRECT",
                                    ("+.s.example", "s.example", "0.0.s.example")))
            ordinary = [Index(lane, i > 1) for i, lane in enumerate(sets)]
            expected = collected(ordinary, witnesses(set().union(*(x.terms for x in ordinary))))
            with patch.object(partition, "MAX_TERMS", 15):
                sweep = Sweep()
                idx = [Index(lane, i > 1, sweep=sweep) for i, lane in enumerate(sets)]
                result = collected(idx, sweep.traverse(idx))
            self.assertEqual(result, expected)
            self.assertEqual([i.work for i in idx], [i.work for i in ordinary])
            self.assertTrue(all(not i.entries for i in idx))
            self.assertGreater(sweep.stats["windows"], 1)
            self.assertGreater(sweep.stats["ancestry"], 0)
            self.assertLessEqual(sweep.stats["peak"], 15)
            self.assertEqual(sweep.stats["witnesses"], len(result))

    def test_empty_default_overlap_limit_and_no_authority(self):
        prev = Plan(rows(False), rows(True))
        new = deepcopy(prev)
        for lane, target in ((new.traffic, "REJECT"), (new.dns, "BLOCK")):
            lane.insert(0, Row("ad", "ad", target, ("only.wallet.example",)))
        a = compare(prev, new, review=True)
        b = compare(prev, new, review=True, sweep=Sweep())
        for key in ("changes", "conflicts"):
            self.assertEqual(sorted(a[key], key=lambda x: x["witness"]),
                             sorted(b[key], key=lambda x: x["witness"]))
        self.assertEqual(b["state"], "paused")
        self.assertFalse(b["switch"] or b["proposed"])
        self.assertNotIn("batch", b)
        for args in (dict(review=False), dict(review=True, corrections=[{}])):
            with self.assertRaisesRegex(Pause, "REVIEW_ONLY"):
                compare(prev, new, sweep=Sweep(), **args)
        with patch.object(partition, "MAX_WORK", 3), self.assertRaisesRegex(Pause, "PARTITION_LIMIT"):
            compare(prev, new, sweep=Sweep(), review=True)
        with patch.object(match, "MAX_WORK", 3), self.assertRaisesRegex(Pause, "MATCH_LIMIT"):
            compare(prev, new, sweep=Sweep(), review=True)

    def test_window_exact_boundary_and_ancestor_carry_limit(self):
        for width in (2, 3, 4):
            line = Row("first", "service", "PROXY", ("+.example",))
            other = Row("second", "fixed", "PROXY", ("a.example", "b.example"))
            plan = Plan([line, other, rows(False)[-1]], [rows(True)[-1]])
            with patch.object(partition, "MAX_TERMS", width):
                stats = compare(plan, plan, review=True, sweep=Sweep())["partitions"]
            self.assertEqual(stats["terms"], 3)
            self.assertEqual(stats["windows"], 1 + (width < 3))
            self.assertEqual(stats["ancestry"], int(width < 3))
            self.assertLessEqual(stats["peak"], width)
        plan.traffic.insert(0, Row("third", "service", "DIRECT", ("+.example",)))
        with patch.object(partition, "MAX_TERMS", 2), self.assertRaisesRegex(Pause, "PARTITION_LIMIT"):
            compare(plan, plan, review=True, sweep=Sweep())

    def test_exact_trial_keeps_both_lanes_but_no_approval(self):
        name = "pay.wallet.example"
        original = Plan([Row("pay", "personal", "PROXY", (name,)), rows(False)[-1]],
                        [Row("pay", "personal", "DIRECT", (name,)), rows(True)[-1]])
        proposed = deepcopy(original)
        for lane, target in ((proposed.traffic, "REJECT"), (proposed.dns, "BLOCK")):
            lane.insert(0, Row("ads_domain", "ad", target, (name,)))
        diff = compare(original, proposed, review=True, sweep=Sweep())
        trial, = diff["simulation"]
        self.assertEqual(trial["skip"], dict(source="ads_domain", owner="pay", exact=name))
        self.assertEqual(trial["after"], diff["conflicts"][0]["before"])
        self.assertEqual((trial["after"]["exit"], trial["after"]["dns"]), ("PROXY", "DIRECT"))
        self.assertNotIn('"batch"', json.dumps(diff))
        self.assertFalse(diff["switch"] or diff["proposed"])


class ObservedFormats(unittest.TestCase):
    def test_no_authority_or_input_normalization(self):
        raw = b"# test\n+.a_b.example\n+.single\nnormal.example\n"
        terms, info = observed_ad(raw)
        self.assertEqual(terms, ["+.a_b.example", "+.single", "normal.example"])
        self.assertEqual([x["line"] for x in info["special"]], [2, 3])
        self.assertEqual(info["sha256"], digest(raw))
        with self.assertRaisesRegex(Pause, "INVALID_DOMAIN"):
            match.parse(raw, "domain")
        with self.assertRaisesRegex(Pause, "INDEX_DOMAIN"):
            match.index_key("+.single")
        for bad in (b"exact_a.example", b"+.b._x.example", b"+.x_y.example ", b"+.x_y.1-2",
                    b"+.x_y.example.", b"+.x_y..example", b"single", b"+.x_-.example",
                    b"+.a_b.EXAMPLE", b"+.bad*.example", b"*.all.example", b"\xff"):
            with self.subTest(bad=bad), self.assertRaises(Pause):
                observed_ad(raw + bad)
        with self.assertRaisesRegex(Pause, "FORMAT_LIMIT"):
            observed_ad(b"+.a_b.example\n"*65)
        for kind, target, source in [("service", "PROXY", "svc"), ("ad", "REJECT", "another")]:
            plan = Plan([Row(source, kind, target, tuple(terms)), rows(False)[-1]], [rows(True)[-1]])
            with self.assertRaisesRegex(Pause, "INVALID_DOMAIN"):
                compare(plan, plan, review=True, sweep=Sweep())

    def test_wildcards_are_anchored_case_sensitive_and_can_cross_dots(self):
        body = b"\n".join((b"DOMAIN-WILDCARD,*.s3.*.lab.example", b"DOMAIN-WILDCARD,s3.*.lab.example",
                           b"DOMAIN-WILDCARD,x*z.lab.example", b"DOMAIN-WILDCARD,a??z.lab.example"))
        expected = {"a.b.s3.x.y.lab.example": 1, "s3.X.Y.lab.example": 2, "xz.lab.example": 3,
                    "x.y.z.lab.example": 3, "aq.z.lab.example": 4, "a.qz.lab.example": 4}
        controls = ["s3.x.LAB.EXAMPLE", "xz.lab.example.more", "prefix.xz.lab.example",
                    "aqz.lab.example", "a.q.z.lab.example", "a.qz.lab.example.", "éqz.lab.example"]
        hits = observed.wildcard_hits(body, list(expected)+controls)
        self.assertEqual(set(hits), set(expected))
        for name, pos in expected.items():
            self.assertEqual(hits[name], [dict(line=pos, sha256=digest(body.splitlines()[pos-1]))])
        # Preserve all positive rows and the order of competing anchors.
        hit = observed.wildcard_hits(body + b"\nDOMAIN-WILDCARD,*.lab.example", ["s3.x.lab.example"])
        self.assertEqual([x["line"] for x in hit["s3.x.lab.example"]], [2, 5])
        with self.assertRaisesRegex(Pause, "UNSUPPORTED_PREDICATE"):
            match.parse(body, "classical")
        for pattern in ("*.example", "a[b].*.test.example", "x***.test.example", "*.*.*.test.example"):
            info = observed.wildcard_evidence(("DOMAIN-WILDCARD,"+pattern).encode())
            self.assertEqual(info["reason"], "UNKNOWN_WILDCARD")
            self.assertFalse(info["switch"])


class WholeReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.model = catalog()
        self.ids = {v["path"]: k for k, v in self.model["sources"].items()}

    def run_pair(self, left, right):
        def lock(key, data):
            def fetch(spec, rev):
                name = self.ids[spec["path"]]
                value = data.get(name, ("DOMAIN," if spec["format"] == "classical" else "")
                                 + "other-" + name.replace("_", "-") + ".example")
                return ((pack.MRS+b"synthetic\n") if spec["origin"] == "meta" else b"") + value.encode()
            return pack.capture(self.model, key*40, fetch, self.root).stem
        return pack.evaluate(self.model, self.root, lock("a", left), lock("b", right),
                             lambda data: data.partition(b"\n")[2])

    def test_ad_retains_baseline_and_replays_complete_source(self):
        data = {"sk_reject": "+.a_b.example\n+.literal\n+.guard.example",
                "ads_domain": "x.guard.example", "telegram_domain": "voice.example"}
        report = self.run_pair(data, dict(data, ads_domain="other.example"))
        profile = report["suites"]["extra_ads"]["mix"]
        self.assertEqual(profile["review_plan"]["actions"], {"RECHECK_PARTIAL": 1})
        self.assertEqual(profile["comparable_conflicts"], 1)
        observed_view = profile["conditional"]
        self.assertEqual(observed_view["included"], ["sk_reject"])
        self.assertIsNone(observed_view["conflict_count"])
        self.assertEqual(observed_view["comparable_conflicts"], 0)
        self.assertFalse(observed_view["switch"] or observed_view["domain_projection"]["proposed"])
        self.assertEqual(report["observed_checks"]["current"]["sk_reject"]["terms"], 3)
        self.assertIn("sk_reject", profile["format_blocks"])
        self.assertNotIn("conditional", report["suites"]["standard"]["balanced"])
        self.assertNotIn("guard.example", summary(self.model, report, "1"*64, True))
        bad = self.run_pair(data, dict(data, sk_reject=data["sk_reject"]+"\n+.invalid_.example"))
        self.assertNotIn("conditional", bad["suites"]["extra_ads"]["mix"])
        self.assertIn("reason", bad["observed_checks"]["candidate"]["sk_reject"])

    def test_known_hits_and_over_budget_never_turn_into_covered_edits(self):
        suffix, name = "+.game.example", "voice.game.example"
        def lines(n):
            return ["DOMAIN-WILDCARD,p"+str(i)+"*.other.example" for i in range(n)]
        hit = "DOMAIN-WILDCARD,v*.game.example"
        for patterns, result in ((lines(9), "covered"), (lines(16), "covered"),
                                 ([hit]+lines(15), "positive"), ([hit]+lines(16), "positive"),
                                 (lines(16)+[hit], "WILDCARD_LIMIT"),
                                 (lines(9)+["DOMAIN-WILDCARD,v[a]*.game.example"], "UNKNOWN_WILDCARD"),
                                 (lines(9)+["OTHER,unknown"], "UNKNOWN_CLASSICAL")):
            extra = "sk_download_extra"
            common = {"sk_download": name, extra: "\n".join(patterns)}
            report = self.run_pair(dict(common, telegram_domain=suffix+"\n"+name),
                                   dict(common, telegram_domain=suffix))
            view = report["suites"]["standard"]["balanced"]
            present = view["domain_projection"]["existing"].get("covered_exact")
            checks = report["observed_checks"]["current"][extra]
            self.assertFalse(view["domain_projection"]["proposed"] or view["review_plan"]["switch"])
            self.assertEqual(checks["sha256"], digest(common[extra].encode()))
            self.assertEqual(checks["patterns"], sum(x.startswith("DOMAIN-WILDCARD,") for x in patterns))
            self.assertLessEqual(len(checks["lines"]), observed.MAX_PATTERNS)
            if result == "covered":
                self.assertEqual(present["counts"], {"removed": 1})
                self.assertEqual(view["comparable_conflicts"], 0)
            else:
                self.assertIsNone(present)
                self.assertEqual(view["comparable_conflicts"], 1)
                if result == "positive":
                    item, = view["review_plan"]["items"]
                    self.assertEqual(item["partial"]["candidate"][extra], "positive")
                else:
                    self.assertEqual(checks["reason"], result)
            self.assertNotIn(extra, json.dumps(report["suites"]["standard"]["blank"]))

    def test_earlier_unknown_survives_later_positive_on_another_name_and_reverse(self):
        host, other = "voice.game.example", "patch.game.example"
        patterns = ["DOMAIN-WILDCARD,p*.game.example"]
        patterns += ["DOMAIN-WILDCARD,f"+str(i)+"*.other.example" for i in range(15)]
        small = "\n".join(patterns)
        big = small + "\nDOMAIN-WILDCARD,v*.game.example"
        for a, b in ((small, big), (big, small)):
            common = {"sk_download": host+"\n"+other}
            left = dict(common, sk_download_extra=a,
                        telegram_domain="+.game.example\n"+host+"\n"+other)
            right = dict(common, sk_download_extra=b, telegram_domain="+.game.example")
            report = self.run_pair(left, right)
            result = report["suites"]["standard"]["balanced"]
            diff = result["domain_projection"]
            self.assertEqual({x["witness"] for x in diff["conflicts"]}, {host, other})
            self.assertNotIn("covered_exact", diff["existing"])
            self.assertFalse(diff["proposed"] or diff["switch"])
