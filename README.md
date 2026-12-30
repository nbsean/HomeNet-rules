# HomeNet-rules

See what changed in public MetaCubeX and Sukka rules. The checks produce a report. They never publish rules or change traffic on your router.

## Check the catalog offline

Run from the repo root on Linux with Python 3.12. No extra packages needed.

```sh
set -eu
sha=$(python3 -B -m scripts.check_catalog)
python3 -B -m scripts.public_rules.watch --public-input catalog/public-v1.json "$sha" check
python3 -B -m unittest discover -s tests -v
```

## Compare live sources

This saves a summary in a temporary folder and keeps checksum history in `.history`.

```sh
set -eu
sha=$(python3 -B -m scripts.check_catalog)
work=$(mktemp -d)
rc=0
python3 -B -m scripts.public_rules.watch --public-input catalog/public-v1.json "$sha" \
  watch "$work/audit" --check-pages --history .history --summary "$work/summary.md" || rc=$?
echo "Exit $rc. Summary at $work/summary.md"
if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then exit "$rc"; fi
```

**Exit 2 means the comparison was incomplete.** Read the summary even if CI passed. By default, MRS files only get checksums. To inspect their contents, add `--tool /absolute/path/to/mihomo --tool-sha256 HEX` using the trusted SHA-256 of the **unpacked** Linux amd64 v1.19.34 executable.

Pull requests and pushes to main run offline checks. Manual runs on main and the Tuesday 05:31 UTC job also check live sources. Set `PUBLIC_MIHOMO_11934_AMD64_SHA256` to enable decoding in CI.

## Update the catalog

Review the full commit ID in your local [HomeNet](https://github.com/nbsean/HomeNet) clone first. This replaces the catalog and [lock file](catalog/lock.json) from that commit.

```sh
set -eu
commit=1c8db9a0ba5be6c4d15565c63b7586687c8a2955
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C ../HomeNet archive -o "$tmp/source.tar" "$commit"
mkdir "$tmp/source"
tar -xf "$tmp/source.tar" -C "$tmp/source"
sha=$(cd "$tmp/source" && python3 -B -m scripts.public_rules.export "$tmp/export")
cp "$tmp/export/public-v1.json" catalog/
python3 -B - "$commit" "$sha" <<'PY'
import json, pathlib, sys
lock = dict(schema=1, source_repo="nbsean/HomeNet", source_commit=sys.argv[1],
            public_input_sha256=sys.argv[2])
pathlib.Path("catalog/lock.json").write_text(json.dumps(lock, indent=2) + "\n")
PY
python3 -B -m scripts.check_catalog
```

Review both files together, then rerun the offline checks. Keep changes to the comparison scripts separate.

[License](LICENSE)
