# SPDX-License-Identifier: GPL-3.0-or-later
"""Repository boundaries for the offline checks and scheduled workflow."""
import json
from pathlib import Path
import re
import tempfile
import unittest

from locked_input import INPUT, ROOT
from scripts.check_catalog import check
from scripts.public_rules.match import Pause


class Repository(unittest.TestCase):
    def test_lock_rejects_invalid_provenance_and_hash(self):
        original = json.loads((INPUT.parent / "lock.json").read_bytes())
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            (directory / INPUT.name).write_bytes(INPUT.read_bytes())
            for key, value in (("schema", True), ("schema", 2), ("extra", 1),
                               ("source_repo", "other"), ("source_commit", "main"),
                               ("public_input_sha256", "0"*64)):
                with self.subTest(field=key), self.assertRaises(Pause):
                    (directory / "lock.json").write_text(json.dumps(dict(original, **{key: value})))
                    check(directory)

    def test_lf(self):
        for path in ROOT.rglob("*"):
            relative = path.relative_to(ROOT)
            if set(relative.parts) & {".git", ".venv", ".audit", ".history"}:
                continue
            if path.suffix in {".py", ".sh", ".json", ".yml"} and path.is_file():
                content = path.read_bytes()
                self.assertNotIn(b"\r", content, str(relative))
                self.assertTrue(content.endswith(b"\n"), str(relative))

    def test_read_only_workflow(self):
        workflow = (ROOT / ".github/workflows/observe.yml").read_text(encoding="utf-8")
        test, observe = workflow.split("\n  observe:\n")
        self.assertIn("permissions:\n  contents: read\n\njobs:", test)
        self.assertEqual(workflow.count("permissions:"), 1)
        self.assertIn("pull_request:\n  push:\n    branches: [main]", test)
        self.assertIn("workflow_dispatch:\n  schedule:\n    - cron: '31 5 * * 2'", test)
        self.assertIn("scripts.check_catalog", test)
        self.assertIn('catalog/public-v1.json "$sha" check', test)
        self.assertIn("unittest discover -s tests", test)
        self.assertNotIn(" --check-pages", test)
        self.assertIn("needs: test\n    if: github.ref == 'refs/heads/main' && "
                      "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')\n", observe)
        self.assertIn("cancel-in-progress: false", observe)
        actions = re.findall(r"uses:\s+(\S+)", workflow)
        self.assertEqual([a.split("@")[0] for a in actions], [
            "actions/checkout", "actions/checkout", "actions/cache/restore", "actions/cache/save"])
        for action in actions:
            self.assertRegex(action, r"@[a-f0-9]{40}$")
        self.assertEqual(workflow.count("persist-credentials: false"), 2)
        self.assertNotRegex(workflow, r"secrets\.|pull_request_target|git push|gh release|upload-artifact|: write")
        paths = re.findall(r"^\s+path: (.+)$", observe, re.MULTILINE)
        self.assertEqual(paths, ["${{ runner.temp }}/public-history/floating.json"]*2)
        self.assertIn("vars.PUBLIC_MIHOMO_11934_AMD64_SHA256", observe)
        self.assertLess(observe.index("sha256sum --check --status"), observe.index('chmod 700 "$bin"'))
        self.assertEqual(observe.count(" --check-pages "), 1)
        self.assertIn('--history "$RUNNER_TEMP/public-history" --summary "$GITHUB_STEP_SUMMARY"', observe)
        self.assertIn("|| rc=$?", observe)
        self.assertIn("if [[ $rc == 2 ]]; then", observe)
        self.assertIn("::warning::Partial domain comparison only. Promotion disabled.", observe)
        self.assertIn('exit "$rc"', observe)
