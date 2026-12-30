# HomeNet-rules

Read-only observations of public MetaCubeX and Sukka rule sources. The
[lock](catalog/lock.json) identifies the HomeNet commit and SHA-256 of the
public catalog. This repository contains no upstream rule bundles. Observations
never authorize a switch or publish rules.

## Offline checks

Use Python 3.12 on Linux with the standard library. Run from the repository root.

```sh
set -eu
sha=$(python3 -B -m scripts.check_catalog)
python3 -B -m scripts.public_rules.watch --public-input catalog/public-v1.json "$sha" check
python3 -B -m unittest discover -s tests -v
```

## Online observation

Use a fresh scratch directory for the comparison. Only the local summary and
digest history remain after the page check.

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

Exit 2 means partial comparison or unverified pages. Promotion stays disabled.
Without a converter, MRS files contribute digests only. To check decoded pages,
append `--tool /absolute/path/to/mihomo --tool-sha256 HEX` to the watch arguments.
Use a trusted SHA-256 of the **decompressed** Linux amd64 v1.19.34 executable.

Pull requests and pushes to main run offline checks. On main, manual runs and
the Tuesday 05:31 UTC schedule also observe public sources. The optional
repository variable `PUBLIC_MIHOMO_11934_AMD64_SHA256` enables the verified
converter. Only `floating.json` is cached. A green job can include an exit 2
warning. Read the summary for coverage and verification status.

## Refresh from HomeNet

Start with a local clone of [HomeNet](https://github.com/nbsean/HomeNet).
Select a reviewed full commit ID. Export from a clean archive in a temporary
directory so local changes cannot enter the snapshot.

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

Review the catalog and lock together, then rerun the offline checks. Review
observer code updates separately. The ten modules in `scripts/public_rules/`
originate from the same HomeNet export. See [LICENSE](LICENSE) for GPL terms.
