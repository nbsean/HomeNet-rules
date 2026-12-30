# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic fixtures only. No DNS, host state, real MRS or network required."""
from __future__ import annotations

from contextlib import redirect_stdout
from copy import deepcopy
from email.message import Message
import hashlib
import io
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import Mock, call, patch

from scripts.public_rules.history import observe, save_history
from scripts.public_rules.match import Pause, digest
from public_fixture import OLD, NEW, ADS, BULK, HOST, TG, TOY, fixture, decode
from locked_input import SHA, catalog, observe as main
from scripts.public_rules.pack import capture, convert, evaluate, open_lock
from scripts.public_rules.summary import summary
from scripts.public_rules.watch import API, RAW, NoRedirect, Upstream, fetch as fetch_public, scan


def by_name(diff, name=HOST):
    return next(x for x in diff["conflicts"] + diff["changes"] if x["witness"] == name)



class ObservationHistory(unittest.TestCase):
    def setUp(self):
        self.model = catalog()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_failed_floating_observation_is_not_retried_as_new_generation(self):
        requests = []
        def fails_once(url):
            requests.append(url)
            if len(requests) == 1:
                raise OSError
            return b"changed.example"
        remote = Upstream(self.model, fails_once)
        def fetch(spec, rev):
            if spec == self.model["sources"][BULK]:
                return remote(spec, rev)
            return fixture(self.model)(spec, rev)
        a, b = scan(self.model, self.root, fetch, NEW)
        self.assertEqual(len(requests), 1)
        report = evaluate(self.model, self.root, a, b, decode, historic=False)
        self.assertEqual(report["suites"]["standard"]["balanced"]["unproven"][BULK],
                         ["UNAVAILABLE", "UNAVAILABLE"])
        self.assertNotIn(BULK, report["changes"])
        self.assertNotIn("downloads", report["package_changes"])
        self.assertFalse(report["switch"])

    def test_hash_only_cross_package_precedence_never_claims_old_hit(self):
        a = capture(self.model, OLD, fixture(self.model), self.root)
        report = evaluate(self.model, self.root, a.stem, a.stem, decode, historic=False)
        dest = self.root/"history"
        save_history(dest, observe(report, dest))
        for channel in ("traffic", "dns"):
            changed = deepcopy(report)
            ids = changed["main"]["order"]["balanced/"+channel]
            i = ids.index(TG)
            self.assertEqual(ids[i-1], "youtube_domain")
            ids[i], ids[i-1] = ids[i-1], ids[i]
            observe(changed, dest)
            self.assertFalse(changed["definition_changes"])
            self.assertEqual(changed["order_alerts"], [["communications", "media"]])
            self.assertFalse(changed["changes"] or changed["switch"])
            text = summary(self.model, changed, a.stem, False)
            self.assertIn("Recheck communications / media", text)
            self.assertIn("No previous first hit", text)

    def test_digest_history_first_change_no_history_loss_or_private_text(self):
        a = capture(self.model, OLD, fixture(self.model), self.root)
        report = evaluate(self.model, self.root, a.stem, a.stem, decode, historic=False)
        dest = self.root/"history"
        retained = observe(report, dest)
        self.assertEqual(report["observations"][BULK]["observation"], "first")
        self.assertIsNone(report["observations"][BULK]["previous"])
        save_history(dest, retained)
        self.assertTrue(all(len(x) == 64 and x.isalnum() for x in [*retained, *retained.values()]))
        b = capture(self.model, NEW, fixture(self.model, {BULK: HOST}), self.root)
        another = evaluate(self.model, self.root, b.stem, b.stem, decode, historic=False)
        incomplete = deepcopy(another)
        incomplete["observations"][BULK]["current"].pop("sha256")
        self.assertEqual(observe(incomplete, dest), retained)
        self.assertEqual(incomplete["observations"][BULK]["observation"], "missing")
        update = observe(another, dest)
        self.assertEqual(another["observations"][BULK]["observation"], "changed")
        self.assertEqual(another["observed_package_changes"], {"downloads": [BULK]})
        self.assertIn("downloads · public digest changed", summary(self.model, another, b.stem, False))
        self.assertFalse(another["changes"])
        save_history(dest, update)
        third = evaluate(self.model, self.root, b.stem, b.stem, decode, historic=False)
        third["main"]["packages"]["communications"]["definition"] = "0"*64
        observe(third, dest)
        self.assertEqual(third["observations"][BULK]["observation"], "unchanged")
        self.assertEqual(third["definition_changes"], ["communications"])
        (dest/"floating.json").write_bytes(b'{"host":"private.example"}')
        with self.assertRaisesRegex(Pause, "INVALID_HISTORY"):
            observe(third, dest)


class Pipeline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.model = catalog()
        self.current = self.write(OLD, {TG: HOST})

    def write(self, revision, changes):
        return capture(self.model, revision, fixture(self.model, changes), self.root).stem

    def test_partial_report_and_sanitized_job_summary(self):
        raw = fixture(self.model, {ADS: HOST, TG: HOST, BULK: HOST})
        def selective(spec, revision):
            if spec["path"].endswith(("apple.mrs", "reject.txt")):
                raise OSError("private diagnostic")
            return raw(spec, revision)
        b = capture(self.model, NEW, selective, self.root, partial=True)
        report = evaluate(self.model, self.root, self.current, b.stem, decode, historic=False)
        self.assertIsNone(report["observations"][BULK]["previous"])
        self.assertNotIn("apple_domain", report["changes"])
        self.assertIn("sk_reject", report["suites"]["extra_ads"]["mix"]["unproven"])
        main_diff = report["suites"]["standard"]["balanced"]["domain_projection"]
        trial = main_diff["simulation"][0]
        self.assertEqual(trial["after"]["source"], BULK)
        self.assertIn("BUSINESS_TAKEN", trial["remaining"])
        self.assertFalse(main_diff["proposed"])
        self.assertEqual(main_diff["state"], "paused")
        text = summary(self.model, report, b.stem, False)
        for value in (TG, ADS, "PROXY", "REJECT", "BLOCK", "UNAVAILABLE", "current observation only"):
            self.assertIn(value, text)
        for secret in ("private diagnostic", HOST, "example", "boc.cn", ".mrs", str(self.root)):
            self.assertNotIn(secret, text)
        self.assertLess(len(text.encode()), 48*1024)

    def test_summary_distinguishes_overflow_incomplete_and_known_counts(self):
        new = self.write(NEW, {TG: HOST, ADS: HOST})
        with patch("scripts.public_rules.match.MAX_CHANGES", 0):
            partial = evaluate(self.model, self.root, self.current, new, decode)
        profile = partial["suites"]["standard"]["balanced"]
        self.assertIsNone(profile["conflict_count"])
        self.assertGreaterEqual(profile["comparable_conflicts"], 1)
        self.assertNotIn("batch", profile["domain_projection"])
        msg = summary(self.model, partial, new, False)
        self.assertIn("overall conflicts unknown", msg)
        self.assertIn("Detail limit exceeded", msg)
        self.assertIn("BUSINESS_TAKEN", msg)
        self.assertIn("hidden traffic / DNS", msg)
        self.assertNotIn(HOST, msg)
        profile["comparable_conflicts"] = HOST
        with self.assertRaisesRegex(Pause, "INVALID_COUNT"):
            summary(self.model, partial, new, False)
        with patch("scripts.public_rules.match.MAX_WORK", 1):
            incomplete = evaluate(self.model, self.root, self.current, new, decode)
            with redirect_stdout(io.StringIO()) as log:
                self.assertEqual(main(["review", str(self.root), self.current, new]), 2)
        state = incomplete["suites"]["standard"]["balanced"]
        self.assertIsNone(state["conflict_count"])
        self.assertIsNone(state["comparable_conflicts"])
        self.assertIn("Comparable conflicts unknown", summary(self.model, incomplete, new, False))
        self.assertIn("conflicts unknown comparable unknown", log.getvalue())
        self.assertNotIn("conflicts 0", log.getvalue())

    def test_unavailable_converter_and_command_line(self):
        with self.assertRaisesRegex(Pause, "CONVERTER_UNAVAILABLE"):
            convert(None, None, TOY)
        new = self.write(NEW, {TG: HOST, ADS: HOST})
        with patch("urllib.request.build_opener", side_effect=AssertionError), redirect_stdout(io.StringIO()) as log:
            self.assertEqual(main(["review", str(self.root), self.current, new]), 2)
        self.assertNotIn(HOST, log.getvalue())
        report = json.loads(next((self.root/"reports").glob("*.json")).read_bytes())
        result = report["suites"]["standard"]["balanced"]
        self.assertEqual(result["unproven"][TG], ["CONVERTER_UNAVAILABLE"] * 2)
        self.assertFalse(result["domain_projection"]["conflicts"])

    @unittest.skipUnless(sys.platform == "linux", "requires bounded Linux converter")
    def test_review_with_pinned_converter_contract(self):
        # Test the actual process boundary with our own tiny adapter, never
        # downloaded code. Only the synthetic encoding is understood here.
        tool = self.root/"test-converter"
        tool.write_bytes(b'#!/bin/sh\nset -eu\n[ "$1 $2 $3" = "convert-ruleset domain mrs" ]\n'
                         b'tail -n +2 "$4" > "$5"\n')
        tool.chmod(0o700)
        with self.assertRaisesRegex(Pause, "CONVERTER_MISMATCH"):
            convert(tool, "0"*64, TOY)
        h = digest(tool.read_bytes())
        self.assertEqual(convert(tool, h, TOY+b"test.example"), b"test.example")
        new = self.write(NEW, {TG: HOST, ADS: HOST})
        with redirect_stdout(io.StringIO()):
            rc = main(["review", str(self.root), self.current, new, "--tool", str(tool),
                       "--tool-sha256", h])
        self.assertEqual(rc, 2)
        report = json.loads(next((self.root/"reports").glob("*.json")).read_bytes())
        result = report["suites"]["standard"]["balanced"]
        self.assertEqual(by_name(result["domain_projection"])["after"]["dns"], "BLOCK")
        self.assertEqual(report["converter"], h)

    def watch_inputs(self):
        # A miniature content-addressed public tree. The real network path is
        # replaced at the HTTP boundary, not at the revision or digest checks.
        docs = {API+"/commits/meta": json.dumps({"sha": NEW}).encode()}
        sites = {}
        for revision in (NEW, self.model["revision"]):
            trees = {}
            get = fixture(self.model, {TG: HOST if revision == NEW else "other.example"})
            for spec in self.model["sources"].values():
                path = spec["path"]
                if spec["origin"] == "sukka":
                    docs[self.model["sukka"]+path] = get(spec, revision)
                if spec["origin"] != "meta":
                    continue
                data = get(spec, revision)
                docs[RAW+revision+"/"+path] = data
                parent = revision
                for name in path.split("/"):
                    entry = dict(path=name, sha=digest((parent+name).encode())[:40], type="tree", mode="040000")
                    if name.endswith(".mrs"):
                        entry.update(size=len(data), type="blob", mode="100644",
                                     sha=hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest())
                    trees.setdefault(parent, {})[name] = entry
                    parent = entry["sha"]
                    if name == "geosite":
                        sites[revision] = API+"/git/trees/"+parent
            for name, rows in trees.items():
                docs[API+"/git/trees/"+name] = json.dumps(dict(truncated=False, tree=list(rows.values()))).encode()
        return docs, sites

    def test_raw_retry_is_bound_to_the_exact_tree_blob(self):
        docs, _ = self.watch_inputs()
        source = self.model["sources"][TG]
        raw = RAW + NEW + "/" + source["path"]
        body = docs[raw]
        oid = hashlib.sha1(f"blob {len(body)}\0".encode() + body).hexdigest()
        api = API + "/git/blobs/" + oid
        for answer in (body, body[:-1], body[:-1] + b"!"):
            requests = []

            def origin(url):
                requests.append(url)
                if url == raw:
                    raise urllib.error.HTTPError(raw, 503, "temporary", {"Retry-After": "0"}, None)
                return answer if url == api else docs[url]

            with self.subTest(size=len(answer)), patch("time.sleep") as sleep:
                upstream = Upstream(self.model, origin)
                if answer == body:
                    self.assertEqual(upstream(source, NEW), body)
                else:
                    with self.assertRaisesRegex(Pause, "BLOB_MISMATCH"):
                        upstream(source, NEW)
                self.assertEqual(requests[-3:], [raw, raw, api])
                self.assertEqual(sleep.call_args_list, [call(2), call(4)])

    def test_floating_transport_exhaustion_is_final_for_both_sides(self):
        source = self.model["sources"][BULK]
        url = self.model["sukka"] + source["path"]
        errors = [urllib.error.URLError(socket.gaierror(socket.EAI_AGAIN, "temporary")),
                  ssl.SSLEOFError("interrupted"), urllib.error.HTTPError(url, 503, "busy", {}, None)]
        get = Mock(side_effect=errors)
        upstream = Upstream(self.model, get)
        with patch("time.sleep") as sleep:
            for rev in (OLD, NEW):
                with self.assertRaisesRegex(Pause, "HTTP_UNAVAILABLE"):
                    upstream(source, rev)
        self.assertEqual(get.call_args_list, [call(url)] * 3)
        self.assertEqual(sleep.call_args_list, [call(2), call(4)])

    def test_numeric_backoff_has_a_floor_and_obeys_bounded_waits(self):
        url = API + "/commits/meta"
        get = Mock(side_effect=[urllib.error.HTTPError(url, 503, "busy", {"Retry-After": n}, None)
                                for n in ("0", "9")] + [b"verified by caller"])
        with patch("time.sleep") as sleep:
            self.assertEqual(Upstream(self.model, get).get(url), b"verified by caller")
            self.assertEqual(sleep.call_args_list, [call(2), call(9)])
        self.assertEqual(get.call_args_list, [call(url)] * 3)

    def test_terminal_failures_keep_the_original_origin(self):
        url = self.model["sukka"] + self.model["sources"][BULK]["path"]
        duplicate = Message()
        duplicate["Retry-After"] = "0"
        duplicate["retry-after"] = "60"
        for err in (urllib.error.URLError(ssl.SSLCertVerificationError("invalid")),
                    urllib.error.HTTPError(url, 503, "busy", duplicate, None),
                    urllib.error.HTTPError(url, 503, "busy", {"Retry-After": "60"}, None),
                    urllib.error.HTTPError(url, 503, "busy", {"Retry-After": "later"}, None),
                    urllib.error.HTTPError(url, 429, "busy", {}, None),
                    urllib.error.HTTPError(url, 404, "missing", {}, None),
                    Pause("SHORT_RESPONSE"), Pause("ORIGIN_REDIRECT")):
            get = Mock(side_effect=err)
            with self.subTest(error=type(err)), patch("time.sleep") as sleep:
                with self.assertRaises(Pause):
                    Upstream(self.model, get)(self.model["sources"][BULK], OLD)
                get.assert_called_once_with(url)
                sleep.assert_not_called()

    def test_raw_api_request_rejects_redirect_and_short_body(self):
        api = API + "/git/blobs/" + OLD
        with patch("urllib.request.build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.status, response.url = 200, api
            response.read.return_value = TOY
            response.headers = {"Content-Length": str(len(TOY) + 1)}
            with self.assertRaisesRegex(Pause, "SHORT_RESPONSE"):
                fetch_public(api)
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header("Accept"), "application/vnd.github.raw+json")
            self.assertIsNone(request.data)
            self.assertIs(build.call_args.args[1], NoRedirect)
            with self.assertRaisesRegex(Pause, "ORIGIN_REDIRECT"):
                build.call_args.args[1]().redirect_request()

    def test_watch_offline_tree_and_origin(self):
        docs, _ = self.watch_inputs()
        requests = []
        def fake(url):
            requests.append(url)
            return docs[url]
        upstream = Upstream(self.model, fake)
        old, new = scan(self.model, self.root, upstream)
        self.assertNotEqual(old, new)
        with patch("scripts.public_rules.watch.Upstream", return_value=Upstream(self.model, docs.__getitem__)), \
                redirect_stdout(io.StringIO()):
            result = main(["watch", str(self.root), "--summary", str(self.root/"job.md")])
        self.assertEqual(result, 2)
        summary_text = (self.root/"job.md").read_text(encoding="utf-8")
        self.assertIn("current observation only", summary_text)
        self.assertIn("MRS digest only", summary_text)
        self.assertNotIn(HOST, summary_text)
        self.assertEqual(sum(url.startswith(self.model["sukka"]) for url in requests), 5)
        self.assertFalse(any("/geo/geo/" in url for url in requests))
        self.assertEqual(scan(self.model, self.root, Upstream(self.model, fake), NEW, old), (old, new))
        key = RAW+NEW+"/"+self.model["sources"][TG]["path"]
        docs[key] = docs[key][:-1] + b"!"
        with self.assertRaisesRegex(Pause, "BLOB_MISMATCH"):
            Upstream(self.model, fake)(self.model["sources"][TG], NEW)
        docs[API+"/git/trees/"+NEW] = b'{"truncated":true}'
        with self.assertRaisesRegex(Pause, "TRUNCATED_TREE"):
            Upstream(self.model, fake)(self.model["sources"][TG], NEW)

    def test_optional_watch_fixed_scope_and_request_budget(self):
        docs, sites = self.watch_inputs()
        expected = dict(gitlab="unchanged", line="missing", notion="unknown",
                        signal="changed", slack="unknown", whatsapp="missing")
        for rev, url in sites.items():
            tree = json.loads(docs[url])
            for name in (*expected, "private-name"):
                if (name == "line" and rev == NEW) or (name == "whatsapp" and rev != NEW):
                    continue
                row = dict(path=name+".mrs", type="blob", mode="100644", size=40, sha="a"*40)
                if rev == NEW:
                    if name == "signal":
                        row["sha"] = "b"*40  # Different object of the same size.
                    if name == "slack":
                        row["size"] += 1  # Impossible for one Git object.
                    if name == "notion":
                        row["mode"] = "120000"
                tree["tree"].append(row)
            docs[url] = json.dumps(tree).encode()
        requests = []
        def fake(url):
            requests.append(url)
            return docs[url]
        job = self.root/"job.md"
        history = self.root/"history"
        with patch("scripts.public_rules.watch.Upstream", return_value=Upstream(self.model, fake)), \
                redirect_stdout(io.StringIO()):
            rc = main(["watch", str(self.root), "--summary", str(job), "--history", str(history)])
        self.assertEqual(rc, 2)
        self.assertCountEqual(requests, docs.keys())  # Only fixed inputs, once per URL.
        report = json.loads(next((self.root/"reports").glob("*.json")).read_bytes())
        text = job.read_text(encoding="utf-8")
        optional = report["optional_sources"]
        self.assertEqual({key: row["state"] for key, row in optional.items()},
                         {name+"_domain": state for name, state in expected.items()})
        for name, state in expected.items():
            self.assertIn(name+"_domain · "+state, text)
        self.assertIn("present → missing", text)
        self.assertIn("missing → present", text)
        self.assertIn("remain unverified", text)
        self.assertNotIn("private-name", json.dumps(report)+text)
        self.assertNotIn(".mrs", text)
        self.assertLessEqual(len(text.encode()), 48*1024)
        self.assertFalse(report["switch"])
        self.assertEqual(report["state"], "paused")
        self.assertEqual(set(report["changes"]), {TG})
        for key in ("current", "candidate"):
            lock = open_lock(self.root, report[key], self.model)
            self.assertFalse(optional.keys() & lock["sources"].keys())
        ordinary = evaluate(self.model, self.root, report["current"], report["candidate"],
                            lambda raw: convert(None, None, raw), historic=False)
        self.assertEqual(observe(ordinary, None), json.loads((history/"floating.json").read_bytes()))
        ordinary["public_sha256"] = SHA
        self.assertEqual(ordinary, {k: v for k, v in report.items() if k != "optional_sources"})

    def test_optional_watch_uncached_baseline_and_truncated_tree(self):
        docs, sites = self.watch_inputs()
        for truncated in (False, True):
            if truncated:
                docs[sites[NEW]] = b'{"truncated":true,"tree":[]}'
            requests = []
            def fake(url):
                requests.append(url)
                return docs[url]
            upstream = Upstream(self.model, fake)
            scan(self.model, self.root, upstream, NEW, self.current)
            self.assertNotIn(API+"/git/trees/"+OLD, requests)
            before = requests.copy()
            result = upstream.optional_sources((OLD, NEW))
            self.assertEqual(requests, before)
            self.assertEqual(len(result), 6)
            for row in result.values():
                self.assertEqual(row["state"], "unknown")
                self.assertEqual(row["current"]["state"], "unknown")
                self.assertEqual(row["candidate"]["state"], "unknown" if truncated else "missing")


if __name__ == "__main__":
    unittest.main()
