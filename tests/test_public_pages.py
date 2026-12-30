# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline comparison proof. No network, actual subscriptions or control calls."""
from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
import gzip
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from locked_input import catalog, observe
from scripts.public_rules import match, pack, pages, watch
from scripts.public_rules.summary import summary
from public_fixture import ADS, HOST, OLD, NEW, TG, decode, fixture


def unpack(store, entry):
    for page in entry["pages"]:
        data = (store/"details"/(page["sha256"]+".jsonl.gz")).read_bytes()
        for line in gzip.decompress(data).splitlines():
            yield json.loads(line)


class PagedReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.model = catalog()

    def locks(self, old, new):
        return [pack.capture(self.model, rev, fixture(self.model, data), self.root).stem
                for rev, data in ((OLD, old), (NEW, new))]

    def run_details(self, locks):
        writer = pages.Pages(self.root)
        report = pack.evaluate(self.model, self.root, *locks, decode, pages=writer)
        path = pack.save_json(self.root/"reports", report)
        tag = writer.publish(report, path)
        details = json.loads((self.root/"details"/(tag+".json")).read_bytes())
        self.assertEqual(pages.verify(self.root, tag)["report"], path.stem)
        self.assertFalse(details["switch"])
        return report, details, tag

    def test_partial_positive_in_plain_change_never_mutates_receipt(self):
        partial = {"sk_reject": HOST+"\n_bad.example"}
        locks = self.locks(partial, dict(partial, cn_domain="src-cn-domain.example\n"+HOST))
        original = pack.evaluate(self.model, self.root, *locks, decode)
        expected = pack.save_json(self.root/"reports", original)
        report, index, _ = self.run_details(locks)
        self.assertEqual(index["report"], expected.stem)
        self.assertEqual(report, original)
        row, = unpack(self.root, index["profiles"]["mix"])
        self.assertNotIn("codes", row)
        for side in ("current", "candidate"):
            self.assertEqual(row["positive_lines"][side]["sk_reject"]["traffic"], "earlier")

    def test_flush_at_boundary_with_partial_positive_and_late_permissions(self):
        # 4096 plain changes followed by a second page, including a late relaxation.
        keys = [f"k{n:04d}.example" for n in range(4096)]
        s = dict(cn_domain="src-cn-domain.example", sk_reject=keys[-1]+"\n_bad.example")
        old = dict(s, ads_domain="zz.example\nsrc-ads-domain.example")
        new = dict(s, cn_domain="\n".join([s["cn_domain"], *keys, "z.example"]))
        locks = self.locks(old, new)
        report, index, _ = self.run_details(locks)
        self.assertEqual(report, pack.evaluate(self.model, self.root, *locks, decode))
        mix = index["profiles"]["mix"]
        self.assertEqual([p["rows"] for p in mix["pages"]], [4096, 2])
        rows = list(unpack(self.root, mix))
        self.assertEqual(rows[4095]["witness"], keys[-1])
        self.assertIn("sk_reject", rows[4095]["positive_lines"]["current"])
        self.assertEqual(rows[-1]["requires_separate_permission"], ["REJECT_LIFTED", "DNS_BLOCK_LIFTED"])
        self.assertEqual(mix["permissions"], dict(REJECT_LIFTED=1, DNS_BLOCK_LIFTED=1))
        self.assertNotIn("batch", json.dumps(rows))
        self.assertNotIn("proposed", json.dumps(rows))

    def test_late_conflict_beyond_samples_keeps_both_lanes_and_recheck(self):
        keys = [f"early{n:02d}.example" for n in range(68)]
        late = "zzz.example"
        service = "\n".join([*keys, late])
        partial = dict(sk_reject=late+"\n_bad.example")
        locks = self.locks(dict(partial, telegram_domain=service),
                           dict(partial, telegram_domain=service, ads_domain=service+"\nsrc-ads-domain.example", sk_download=late))
        with patch.object(match, "MAX_CHANGES", 16), patch.object(pages, "MAX_CHANGES", 16):
            report, index, _ = self.run_details(locks)
        mix = index["profiles"]["mix"]
        plan = report["suites"]["extra_ads"]["mix"]["review_plan"]
        self.assertEqual(plan["omitted"], 5)
        row = next(x for x in unpack(self.root, mix) if x["witness"] == late)
        self.assertEqual(row["review"]["action"], "RECHECK_PARTIAL")
        self.assertEqual(row["review"]["projected_action"], "RECHECK_TAIL")
        self.assertEqual(row["review"]["trial"]["after"], row["after_exact_skip"])
        self.assertEqual([row["after_exact_skip"][k] for k in ("source", "dns_source")], ["sk_download"]*2)
        for k in ("dns", "traffic"):
            self.assertEqual(row["positive_lines"]["candidate"]["sk_reject"]["after_exact_skip"][k], "earlier")

    def test_distinct_dns_and_single_lane_permission(self):
        keys = [f"a{i}.example" for i in range(72)]
        name = "zzz.example"
        old = pack.projection(self.model, "balanced", {})
        for rows, target in ((old.traffic, "PROXY"), (old.dns, "DIRECT")):
            rows.insert(-1, match.Row("wallet", "personal", target, tuple(keys)))
        old.dns.insert(-1, match.Row("deny", "ad", "BLOCK", (name,)))
        new = deepcopy(old)
        new.dns.pop(-2)
        new.traffic.insert(0, match.Row(ADS, "ad", "REJECT", tuple(keys)))
        new.dns.insert(0, match.Row(ADS, "ad", "BLOCK", tuple(keys)))
        stream = []
        with patch.object(match, "MAX_CHANGES", 2):
            diff = match.compare(old, new, review=True, stream=stream.append)
        self.assertEqual(diff["totals"]["conflicts"], 73)
        self.assertEqual(stream[-1]["requires_separate_permission"], ["DNS_BLOCK_LIFTED"])
        self.assertEqual(stream[-2]["after_exact_skip"]["dns"], "DIRECT")
        self.assertEqual(stream[-2]["after_exact_skip"]["exit"], "PROXY")
        with self.assertRaisesRegex(match.Pause, "REVIEW_ONLY"):
            match.compare(old, new, [{}], review=True, stream=stream.append)

    def test_small_equivalence_and_covered_proof(self):
        src = {"sk_download": HOST, TG: "+.audit.example"}
        locks = self.locks(dict(src, telegram_domain=HOST+"\n+.audit.example"), src)
        report, index, first = self.run_details(locks)
        self.assertEqual(report, pack.evaluate(self.model, self.root, *locks, decode))
        self.assertEqual(first, self.run_details(locks)[2])
        row, = unpack(self.root, index["profiles"]["balanced"])
        self.assertEqual(row["covered"]["exact"], "removed")
        self.assertEqual(row["covered"]["suffix"], "+.audit.example")
        self.assertEqual(row["before"], row["after"])

    def test_verify_missing_changed_wrong_id_and_damaged_input(self):
        locks = self.locks({TG: HOST}, {TG: HOST, ADS: HOST})
        _, index, tag = self.run_details(locks)
        page = index["profiles"]["balanced"]["pages"][0]
        file = self.root/"details"/(page["sha256"]+".jsonl.gz")
        raw = file.read_bytes()
        file.unlink()
        with self.assertRaises(match.Pause):
            pages.verify(self.root, tag)
        file.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(match.Pause):
            pages.verify(self.root, tag)
        file.write_bytes(raw)
        with self.assertRaises(match.Pause):
            pages.verify(self.root, "../"+tag)
        (self.root/"locks"/(locks[1]+".json")).write_text("{}")
        with self.assertRaises(match.Pause):
            pages.verify(self.root, tag)

    def test_no_partial_manifest_for_budget_or_work_exhaustion(self):
        locks = self.locks({TG: HOST}, {TG: HOST, ADS: HOST})
        for key, value in (("PAGE_BYTES", 60), ("MAX_PAGES", 0)):
            with self.subTest(key=key), patch.object(pages, key, value):
                with self.assertRaisesRegex(match.Pause, "DETAIL_LIMIT"):
                    self.run_details(locks)
        with patch.object(match, "MAX_WORK", 2):
            with self.assertRaisesRegex(match.Pause, "INCOMPLETE_COMPARISON"):
                self.run_details(locks)
        self.assertFalse((self.root/"details").exists())

    def test_verify_command_discloses_no_rows_and_summary_guides_replay(self):
        locks = self.locks({TG: HOST}, {TG: HOST, ADS: HOST})
        with patch("urllib.request.build_opener", side_effect=AssertionError), \
                patch.object(watch, "convert", side_effect=lambda t, h, raw: decode(raw)), redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(observe(["review", str(self.root), *locks, "--pages"]), 2)
            ids = json.loads(buf.getvalue().splitlines()[0])
            self.assertEqual(observe(["verify-pages", str(self.root), ids["details"]]), 0)
        self.assertNotIn(HOST, buf.getvalue())
        report = json.loads((self.root/"reports"/(ids["report"]+".json")).read_bytes())
        text = summary(self.model, report, ids["report"], True)
        self.assertIn("--pages", text)
        self.assertIn(" ".join(locks), text)
        self.assertNotIn(HOST, text)
        self.assertNotIn(ids["details"], text)
        self.assertLessEqual(len(text.encode()), 48 << 10)

    def test_reordered_pages_and_changed_observation(self):
        names = "\n".join(f"host-{i}.example" for i in range(5))
        with patch.object(pages, "MAX_CHANGES", 2):
            locks = self.locks({TG: HOST}, {TG: names})
            _, index, tag = self.run_details(locks)
            group = index["profiles"]["balanced"]
            self.assertGreater(len(group["pages"]), 1)
            group["pages"].reverse()
            bogus = pack.save_json(self.root/"details", index)
            with self.assertRaisesRegex(match.Pause, "PAGE_ORDER"):
                pages.verify(self.root, bogus.stem)
            source = pack.receipt(self.root, locks[0])["sources"][TG]["sha256"]
            path = self.root/"blobs"/source
            path.write_bytes(path.read_bytes()[:-1]+b"!")
            with self.assertRaisesRegex(match.Pause, "CONTENT_CHANGED"):
                pages.verify(self.root, tag)

    def test_byte_fallback_chunking_preserves_all_rows(self):
        names = "\n".join(f"host-{i}.example" for i in range(100))
        locks = self.locks({}, {TG: names})
        writer = pages.Pages(self.root)
        with patch.object(pages, "PAGE_BYTES", 1700):
            report = pack.evaluate(self.model, self.root, *locks, decode, pages=writer)
        with patch.object(pack, "REPORT_BYTES", 1):
            pack.bound_report(report)
        path = pack.save_json(self.root/"reports", report)
        size = path.stat().st_size
        with patch.object(pack, "REPORT_BYTES", size+writer.used):
            with self.assertRaisesRegex(match.Pause, "DETAIL_LIMIT"):
                writer.publish(report, path)
        self.assertFalse((self.root/"details").exists())
        tag = writer.publish(report, path)
        self.assertGreater(pages.verify(self.root, tag)["rows"], 100)
        entry = writer.profiles["balanced"]
        self.assertEqual(report["suites"]["standard"]["balanced"]["domain_projection"]["limit"], "bytes")
        self.assertGreater(len(entry["pages"]), 1)
        self.assertEqual(len(list(unpack(self.root, entry))), entry["affected"])
