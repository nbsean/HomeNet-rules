# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the scheduled command with synthetic, local-only observations."""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from locked_input import ROOT, INPUT, SHA, catalog, observe
from scripts.public_rules import match, pack, pages, watch
from test_public_pages import unpack
from public_fixture import OLD, NEW, decode, fixture


class IntegratedReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.model = catalog()

    def compare(self, old, new):
        keys = [pack.capture(self.model, v, fixture(self.model, d), self.root).stem
                for v, d in [(OLD, old), (NEW, new)]]
        writer = pages.Pages(self.root)
        report = pack.evaluate(self.model, self.root, *keys, decode, pages=writer)
        self.assertEqual(report, pack.evaluate(self.model, self.root, *keys, decode))
        path = pack.save_json(self.root/"reports", report)
        key = writer.publish(report, path)
        self.assertEqual(pages.verify(self.root, key)["report"], path.stem)
        index = json.loads((self.root/"details"/(key+".json")).read_bytes())
        return report, index

    def test_single_label_ad_is_a_positive_anchor_only(self):
        hit, near = "synthetic.audit.data", "synthetic.audit.metadata"
        names = [hit, near]
        suffix = "+.audit.data\n+.audit.metadata"
        extra = "+.a_b.example"
        observed = extra+"\n+.data\r"
        common = dict(ads_domain="\n".join(names))
        for direction in ("current", "candidate", "both"):
            left = dict(common, telegram_domain=suffix+"\n"+"\n".join(names),
                        sk_reject=extra if direction == "candidate" else observed)
            right = dict(common, telegram_domain=suffix,
                         sk_reject=extra if direction == "current" else observed)
            report, index = self.compare(left, right)
            profile = report["suites"]["extra_ads"]["mix"]
            self.assertEqual(profile["review_plan"]["actions"], {"RECHECK_PARTIAL": 1})
            self.assertIn("mix", index["conditional"])
            self.assertEqual(index["profiles"]["balanced"]["covered"], {"removed": 2})
            a, b = sorted(unpack(self.root, index["profiles"]["mix"]), key=lambda r: r["witness"])
            self.assertEqual(a["witness"], hit)
            self.assertEqual(b["witness"], near)
            self.assertIn("covered", b)
            self.assertNotIn("positive_lines", b)
            self.assertEqual(a["review"]["action"], "RECHECK_PARTIAL")
            for side in ("current", "candidate"):
                bound = direction in ("both", side)
                proof = report["partial_sources"][side]["sk_reject"]["profiles"]["mix"]
                self.assertEqual(len(proof["positives"]), int(bound))
                self.assertEqual(side in a["positive_lines"], bound)
                if bound:
                    line = dict(line=2, sha256=match.digest(b"+.data\r"))
                    self.assertEqual(proof["positives"][0]["lines"], dict(suffix=line))
                    evidence = a["positive_lines"][side]["sk_reject"]
                    self.assertEqual(evidence["lines"], dict(suffix=line))
                    self.assertEqual((evidence["traffic"], evidence["dns"]), ("earlier", "earlier"))
        self.assertFalse(match.positive_lines(b"+.data", "domain", names))
        self.assertFalse(match.positive_lines(b"+.data", "domain", names, source="sk_download"))
        self.assertFalse(match.positive_lines(b"data\n+.DATA\n+.data.", "domain", names, source="sk_reject"))
        with self.assertRaises(match.Pause):
            match.index_key("+.data")

    def test_wildcard_fallback_is_sticky_across_observations(self):
        name = "voice.game.example"
        suffix = "+.game.example"
        def patterns(n):
            # fixture adds the DOMAIN prefix to a classical file.
            return "first.example\n"+"\n".join(f"DOMAIN-WILDCARD,t{i}*.other.example" for i in range(n))

        for a, b in ((17, 16), (16, 17), (16, 16)):
            old = dict(telegram_domain=name+"\n"+suffix, sk_download=name, sk_download_extra=patterns(a))
            report, index = self.compare(old, dict(old, telegram_domain=suffix, sk_download_extra=patterns(b)))
            profile = index["profiles"]["balanced"]
            self.assertEqual(profile["conflicts"], int(a != b))
            self.assertEqual(profile["covered"].get("removed", 0), int(a == b))
            self.assertNotIn("sk_download_extra", report["suites"]["standard"]["blank"]["unproven"])
            for side, n in [("current", a), ("candidate", b)]:
                record = report["observed_checks"][side]["sk_download_extra"]
                self.assertEqual(record.get("reason"), "WILDCARD_LIMIT" if n == 17 else None)

    def test_positive_wildcard_preserved_on_both_views(self):
        host = "voice.game.example"
        data = dict(sk_reject="+.x_y.example", sk_download_extra="first.example\nDOMAIN-WILDCARD,v*.game.example")
        _, index = self.compare(dict(data, ads_domain=host), data)
        for view in ("profiles", "conditional"):
            row = next(r for r in unpack(self.root, index[view]["mix"]) if r["witness"] == host)
            self.assertEqual(row["review"]["action"], "RECHECK_PARTIAL")
            proof = row["positive_lines"]["candidate"]["sk_download_extra"]
            self.assertEqual(proof["lines"]["wildcard"][0]["line"], 2)

    def run_watch(self, tool=True, bad_decode=False, large=False, over=False, missing=False):
        seen = []
        changes = dict(sk_reject="+.a_b.example\n+.data", ads_domain="private.audit.data")
        if over:
            changes["sk_download_extra"] = "first.example" + "".join(
                f"\nDOMAIN-WILDCARD,t{i}*.other.example" for i in range(17))
        candidates = dict(changes, ads_domain="other.example")
        if large:
            candidates["cn_domain"] = "\n".join(f"k{i}.example" for i in range(4097))

        class Fake:
            def __init__(self, model):
                self.model = model

            def latest(self):
                seen.append("latest")
                return NEW

            def optional_sources(self, revisions):
                return {k: dict(state="unknown", current=dict(state="unknown"), candidate=dict(state="unknown"))
                        for k in watch.OPTIONAL_SOURCES}

            def __call__(self, spec, rev):
                seen.append((spec["path"], rev))
                if missing and spec["origin"] == "meta" and rev == NEW:
                    raise match.Pause("UNAVAILABLE")
                return fixture(self.model, candidates if rev == NEW else changes)(spec, rev)

        folder = self.root/"scratch"
        summary = self.root/"summary"
        history = self.root/"history"
        argv = ["watch", str(folder), "--check-pages", "--summary", str(summary), "--history", str(history)]
        if tool:
            binary = self.root/"tool"
            binary.write_bytes(b"synthetic")
            argv.extend(["--tool", str(binary), "--tool-sha256", match.digest(binary.read_bytes())])
        buf = io.StringIO()
        with patch.object(watch, "Upstream", Fake), patch.object(watch, "evaluate", wraps=pack.evaluate) as call, \
                patch.object(watch, "convert", side_effect=lambda t, d, raw: b"!" if bad_decode else decode(raw)), \
                redirect_stdout(buf):
            self.assertEqual(observe(argv), 2)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(list(folder.iterdir()), [])
        self.assertEqual(list(history.iterdir()), [history/"floating.json"])
        self.assertTrue(all(len(k) == len(v) == 64 for k, v in json.loads((history/"floating.json").read_bytes()).items()))
        public = summary.read_text(encoding="utf8")
        self.assertLessEqual(len(public.encode()), 48 << 10)
        for token in ("private.audit", "k4096.example", "positive_lines", ".jsonl.gz"):
            self.assertNotIn(token, public+buf.getvalue())
        receipt = json.loads(buf.getvalue().splitlines()[0])
        self.assertFalse(receipt["switch"])
        self.assertIn(receipt["public_sha256"], public)
        self.assertEqual(receipt["state"], "paused")
        self.assertNotIn("details", receipt)
        check = receipt["page_check"]
        self.assertIn(check.get("sha256", "Unverified · paused"), public)
        return check

    def test_weekly_single_pass_and_both_views_over_limit(self):
        check = self.run_watch(large=True)
        self.assertTrue(check["verified"])
        primary, conditional = (check["views"][k] for k in ("profiles", "conditional"))
        self.assertEqual(primary["profiles"], 8)
        self.assertGreaterEqual(primary["pages"], 16)
        self.assertEqual(conditional["profiles"], 1)
        self.assertEqual(conditional["pages"], 2)
        self.assertGreater(conditional["affected"], 4096)
        self.assertGreater(primary["conflicts"], conditional["conflicts"])

    def test_weekly_no_converter_or_bad_decode(self):
        self.assertEqual(self.run_watch(tool=False), dict(verified=False, reason="NO_CONVERTER"))
        self.assertEqual(self.run_watch(bad_decode=True), dict(verified=False, reason="MRS_INCOMPLETE"))

    def test_weekly_failed_check_and_combined_budget_discard_everything(self):
        with patch.object(pages, "verify", side_effect=match.Pause("CHANGED_DETAIL")):
            self.assertEqual(self.run_watch(), dict(verified=False, reason="CHANGED_DETAIL"))
        with patch.object(pages, "MAX_PAGES", 1):
            self.assertEqual(self.run_watch(), dict(verified=False, reason="DETAIL_LIMIT"))

    def test_weekly_missing_and_over_budget_observations_stay_unknown(self):
        self.assertEqual(self.run_watch(over=True), dict(verified=False, reason="SOURCE_LIMIT"))
        self.assertEqual(self.run_watch(missing=True), dict(verified=False, reason="SOURCE_MISSING"))

    def test_detached_public_input(self):
        folder = ROOT
        sha = SHA
        path = self.root/"public-v1.json"
        path.write_bytes(INPUT.read_bytes())
        data = json.loads(path.read_bytes())
        self.assertEqual(data["model"], self.model)
        self.assertEqual(set(data), {"schema", "model", "sources", "services", "gaps"})
        self.assertFalse((folder/"scripts/public_rules/local_index.py").exists())
        cmd = [sys.executable, "-B", "-m", "scripts.public_rules.watch", "--public-input", path, sha]
        env = {"PYTHONPATH": str(folder)}
        check = subprocess.check_output(cmd+["check"], cwd=folder, env=env)
        self.assertFalse(json.loads(check)["switch"])
        keys = [pack.capture(self.model, rev, fixture(self.model), self.root).stem for rev in (OLD, NEW)]
        proc = subprocess.run(cmd+["review", self.root, *keys, "--pages"], cwd=folder, env=env,
                              capture_output=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        receipt = json.loads(proc.stdout.splitlines()[0])
        self.assertFalse(receipt["switch"])
        with self.assertRaisesRegex(match.Pause, "EXPORT_CHANGED"):
            pages.verify(self.root, receipt["details"], public_sha256="0"*64)
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaisesRegex(match.Pause, "EXPORT_CHANGED"):
            watch.load_export(path, sha)
        for key, value in (("schema", "v2"), ("private", {}), ("services", [])):
            raw = json.dumps(dict(data, **{key: value})).encode()
            path.write_bytes(raw)
            with self.assertRaises(match.Pause):
                watch.load_export(path, match.digest(raw))

    def test_page_checks_require_fresh_observations(self):
        with self.assertRaisesRegex(match.Pause, "FRESH_OBSERVATION_REQUIRED"):
            observe(["watch", str(self.root), "--baseline", "a"*64, "--check-pages"])
