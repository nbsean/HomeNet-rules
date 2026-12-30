# SPDX-License-Identifier: GPL-3.0-or-later
"""Export-only public upstream monitor. Only 'watch' can contact origins."""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request

from .history import observe, save_history
from .interface import OPTIONAL_SOURCES, PublicCatalog, load_export
from .match import Pause, digest, fingerprint, require
from .pack import (BLOB_LIMIT, bound_report, capture, convert, evaluate, open_lock,
                   previous_catalog, read, save_json, unique, version)

REPO = "MetaCubeX/meta-rules-dat"
API = "https://api.github.com/repos/" + REPO
RAW = "https://raw.githubusercontent.com/" + REPO + "/"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Pause("ORIGIN_REDIRECT")


def fetch(url):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "HomeNet-public-inventory"})
    if url.startswith(API + "/git/blobs/"):
        request.add_header("Accept", "application/vnd.github.raw+json")
    with client.open(request, timeout=20) as res:
        data = res.read(BLOB_LIMIT + 1)
        require(res.status == 200 and res.url == url and 0 < len(data) <= BLOB_LIMIT,
                "INVALID_RESPONSE")
        length = res.headers.get("Content-Length")
        require(length is None or str(len(data)) == length, "SHORT_RESPONSE")
        return data


class Upstream:
    def __init__(self, model, get=fetch):
        # A private, extended capture is never input to the public watcher.
        require(isinstance(model, PublicCatalog) and fingerprint(model) == model.identity,
                "PRIVATE_INVENTORY")
        self.model = deepcopy(model)
        self.request = get
        self.trees = {}
        self.live = {}

    def get(self, url, *, blob=None):
        # Only the last attempt for an immutable, already inventoried file
        # may use the same repository's raw blob API. The caller verifies
        # the tree entry against the full response from either endpoint.
        for attempt in range(3):
            delay = 2 ** (attempt + 1)
            target = API + "/git/blobs/" + blob if blob and attempt == 2 else url
            try:
                return self.request(target)
            except urllib.error.HTTPError as exc:
                with exc:
                    retry = exc.headers.get("Retry-After")
                    if exc.code in (403, 429) or exc.headers.get("X-RateLimit-Remaining") == "0":
                        raise Pause("HTTP_DEFERRED") from None
                    if retry is not None:
                        if (sum(key.lower() == "retry-after" for key in exc.headers) != 1
                                or not retry.isascii() or not retry.isdecimal()
                                or len(retry) > 2 or int(retry) > 30):
                            raise Pause("HTTP_DEFERRED") from None
                        delay = max(delay, int(retry))
                    reason = {502: "HTTP_BAD_GATEWAY", 503: "HTTP_UNAVAILABLE",
                              504: "HTTP_GATEWAY_TIMEOUT"}.get(exc.code)
                    if not reason:
                        raise Pause("HTTP_ERROR") from None
            except OSError as exc:
                err = exc.reason if isinstance(exc, urllib.error.URLError) else exc
                if isinstance(err, ssl.SSLEOFError):
                    reason = "TLS_EOF"
                elif isinstance(err, socket.gaierror) and err.errno == socket.EAI_AGAIN:
                    reason = "DNS_TEMPORARY"
                else:
                    raise
            if attempt == 2:
                raise Pause(reason)
            time.sleep(delay)

    def latest(self):
        return version(json.loads(self.get(API+"/commits/meta"), object_pairs_hook=unique)["sha"])

    def entry(self, rev, path, *, cached_only=False):
        key = version(rev)
        parts = path.split("/")
        for i, name in enumerate(parts):
            if key not in self.trees:
                require(not cached_only, "UNOBSERVED_TREE")
                obj = json.loads(self.get(API+"/git/trees/"+key), object_pairs_hook=unique)
                require(obj["truncated"] is False, "TRUNCATED_TREE")
                require(isinstance(obj["tree"], list), "INVALID_TREE")
                self.trees[key] = unique((row["path"], row) for row in obj["tree"])
            leaf = i == len(parts)-1
            if cached_only and leaf and name not in self.trees[key]:
                return None  # Confirmed absent in a complete parent directory.
            row = self.trees[key].get(name)
            require(row and (row["type"], row["mode"]) == (
                ("blob", "100644") if leaf else ("tree", "040000")), "TREE_ENTRY")
            key = version(row["sha"])
        size = row["size"]
        require(type(size) is int and 0 < size <= BLOB_LIMIT, "TREE_SIZE")
        return row

    def optional_sources(self, revisions):
        """Public tree hints only. A retained lock need not have a cached tree."""
        def metadata(rev, path):
            try:
                row = self.entry(rev, path, cached_only=True)
            except (Pause, KeyError, TypeError):
                return dict(state="unknown")
            if row is None:
                return dict(state="missing")
            return dict(state="present", git_blob=row["sha"], size=row["size"])

        result = {}
        for key, path in OPTIONAL_SOURCES.items():
            old, new = (metadata(rev, path) for rev in revisions)
            if "unknown" in (old["state"], new["state"]):
                state = "unknown"
            elif "missing" in (old["state"], new["state"]):
                state = "missing"
            elif old["git_blob"] == new["git_blob"]:
                state = "unchanged" if old["size"] == new["size"] else "unknown"
            else:
                state = "changed"
            result[key] = dict(state=state, current=old, candidate=new)
        return result

    def __call__(self, spec, rev):
        require(spec in self.model["sources"].values(), "UNKNOWN_ORIGIN")
        path = spec["path"]
        if spec["origin"] == "sukka":
            # Same observation on both sides, never a reconstructed history.
            if path not in self.live:
                try:
                    self.live[path] = self.get(self.model["sukka"] + path)
                except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
                    # A failed observation is also final for this scan.
                    self.live[path] = str(exc) if isinstance(exc, Pause) else "UNAVAILABLE"
            value = self.live[path]
            if isinstance(value, str):
                raise Pause(value)
            return value
        require(spec["origin"] == "meta", "UNKNOWN_ORIGIN")
        row = self.entry(rev, path)
        size = row["size"]
        data = self.get(RAW + rev + "/" + path, blob=row["sha"])
        git_id = hashlib.sha1(f"blob {size}\0".encode() + data, usedforsecurity=False).hexdigest()
        require(len(data) == size and git_id == row["sha"], "BLOB_MISMATCH")
        return data


def scan(model, root, upstream, revision=None, baseline=None):
    if baseline is not None:
        open_lock(root, baseline, previous_catalog(root, baseline))
    next_rev = version(revision) if revision is not None else upstream.latest()
    current = baseline or capture(model, model["revision"], upstream, root, partial=True).stem
    candidate = capture(model, next_rev, upstream, root, partial=True).stem
    return current, candidate


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-input", nargs=2, required=True, metavar=("EXPORT", "SHA256"))
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("check")
    verify = commands.add_parser("verify-pages")
    verify.add_argument("root", type=Path)
    verify.add_argument("receipt")
    for command in ("review", "watch"):
        p = commands.add_parser(command)
        p.add_argument("root", type=Path)
        if command == "review":
            p.add_argument("current")
            p.add_argument("candidate")
            p.add_argument("--pages", action="store_true", help="write complete local comparison pages without granting approval")
        else:
            p.add_argument("--revision")
            p.add_argument("--baseline")
            p.add_argument("--check-pages", action="store_true",
                           help="audit both detail views in a disposable fresh observation")
            p.add_argument("--summary", type=Path)
            p.add_argument("--history", type=Path)
        p.add_argument("--tool")
        p.add_argument("--tool-sha256")
    args = parser.parse_args(argv)
    model = load_export(Path(args.public_input[0]), args.public_input[1])
    if args.mode == "check":
        print(json.dumps(dict(packages=list(model["packages"]), sources=len(model["sources"]), profiles=list(model["profiles"]),
                              optional=model["optional_catalog_count"], switch=False)))
        return 0
    require(not args.root.is_symlink(), "UNSAFE_OUTPUT")
    if args.mode == "verify-pages":
        from .pages import verify
        print(json.dumps(verify(args.root, args.receipt, public_sha256=args.public_input[1])))
        return 0
    require(bool(args.tool) == bool(args.tool_sha256), "CONVERTER_PAIR")
    if args.tool:
        tool = Path(args.tool)
        require(tool.is_absolute() and digest(read(tool, 96 << 20)) == args.tool_sha256,
                "CONVERTER_MISMATCH")
    if args.mode == "watch" and args.check_pages:
        require(args.baseline is None, "FRESH_OBSERVATION_REQUIRED")
        args.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.root) as stage:
            args.root = Path(stage)
            return run(args, model)
    return run(args, model)


def run(args, model):
    checking = args.mode == "watch" and args.check_pages
    if args.mode == "watch":
        upstream = Upstream(model)
        a, b = scan(model, args.root, upstream, args.revision, args.baseline)
    else:
        a, b = args.current, args.candidate
    pages = None
    if (args.mode == "review" and args.pages) or (checking and args.tool):
        from .pages import Pages
        pages = Pages(args.root)
    report = evaluate(model, args.root, a, b, lambda raw: convert(args.tool, args.tool_sha256, raw),
                      args.tool_sha256, historic=args.mode == "review" or bool(args.baseline), pages=pages)
    report["public_sha256"] = args.public_input[1]
    if args.mode == "watch":
        report["optional_sources"] = upstream.optional_sources(report["revisions"])
        retained = observe(report, args.history)
    bound_report(report)  # Include export identity and any observation metadata.
    path = save_json(args.root/"reports", report)
    receipt = dict(public_sha256=report["public_sha256"], current=a, candidate=b, report=path.stem,
                   revisions=report["revisions"],
                   changed=sorted(report["changes"]), switch=False, state=report["state"])
    if checking:
        from .pages import self_check
        receipt["page_check"] = self_check(pages, model, report, path)
    elif pages is not None:
        try:
            receipt["details"] = pages.publish(report, path)
        except Pause as exc:
            receipt["details_unavailable"] = str(exc)
            print(json.dumps(receipt))
            return 2
    print(json.dumps(receipt))
    for package, profiles in report["suites"].items():
        for name, result in profiles.items():
            diff = result["domain_projection"]
            total, known = result["conflict_count"], result["comparable_conflicts"]
            print(package, name, result["state"], "unproven", len(result["unproven"]),
                  "conflicts", total if total is not None else "unknown",
                  "comparable", known if known is not None else "unknown", diff.get("reason", ""))
    if args.mode == "watch" and args.summary:
        from .summary import summary
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(summary(model, report, path.stem, bool(args.baseline), receipt.get("page_check")))
    if args.mode == "watch" and args.history:
        save_history(args.history, retained)
    if checking and not receipt["page_check"]["verified"]:
        return 2
    return 2 if report["state"] != "review" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Pause as exc:
        print("paused", str(exc), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError):
        print("paused INPUT_OR_ORIGIN_FAILURE", file=sys.stderr)
        sys.exit(1)
