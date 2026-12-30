# SPDX-License-Identifier: GPL-3.0-or-later
"""Allow-list, aggregate and cap the only public output of the scheduled run."""
from __future__ import annotations

from collections import Counter
import re

from .interface import OPTIONAL_SOURCES
from .match import MAX_EXAMPLES, MAX_TERMS, MAX_WORK, require


def summary(model, report, report_id, historic, page_check=None):
    def safe(text):
        return text if re.fullmatch("[a-zA-Z0-9_:-]{1,64}", text) else "unknown"

    def source(key):
        if key == "MATCH":
            return key
        if key.startswith("system:"):
            return "system"
        spec = model["sources"].get(key)
        if not spec or spec["origin"] not in ("meta", "sukka"):
            return "local-literal" if spec else "unknown"
        return safe(key)

    def label(fact):
        return (source(fact["source"]) + " / " + safe(fact["exit"]) + " / " +
                source(fact["dns_source"]) + " / " + safe(fact["dns"]))

    def counts_text(counts):
        result = []
        for code, count in counts.items():
            require(type(count) is int and 0 <= count <= MAX_WORK, "INVALID_COUNT")
            result.append(f"{safe(code)} × {count}")
        return ", ".join(result)

    def fingerprint(key):
        require(re.fullmatch("[0-9a-f]{64}", key), "BAD_ID")
        return key

    old, new = report["revisions"]
    require(all(re.fullmatch("[0-9a-f]{40}", s) for s in (old, new)), "INVALID_REVISION")
    rows = [
        "## Public providers · paused · switch disabled",
        f"Meta revision {old} → {new}",
        "Receipt " + fingerprint(report_id),
        "Converter SHA256 " + (fingerprint(report["converter"]) if report["converter"]
                               else "unavailable — MRS digest only, contents not checked"),
        "Floating sources: " + ("previous lock vs current observation, no revision guarantee."
                                  if historic else "current observation only for semantic replay. History below is hash-only."),
        "Local replay only · use the two matching locks and the pinned converter. "
        "Run `python3 -B -m scripts.public_rules.watch --public-input EXPORT SHA256 review STORE "
        + fingerprint(report["current"]) + " " + fingerprint(report["candidate"]) +
        " --tool BIN --tool-sha256 SHA --pages` (rules/public/README.md). "
        "Keep details private. Missing inputs require a new observation, never a reconstructed baseline.",
        "Only domains with usable data on both sides are compared. Missing ≠ removed.",
        "Main digest " + fingerprint(report["main"]["digest"]),
        "### Purpose packages · same-batch membership and source changes",
    ]
    if "public_sha256" in report:
        rows.insert(3, "Public input SHA256 " + fingerprint(report["public_sha256"]))
    if page_check is not None:
        check = ["### Same-run comparison pages · private files discarded"]
        if page_check["verified"]:
            check.append("Verified comparable rows only · " + fingerprint(page_check["sha256"]))
            for view in ("profiles", "conditional"):
                check.append("- " + view + " · " + counts_text(page_check["views"][view]))
            check.append("Conditional coverage is separate. Neither view can authorize a switch.")
        else:
            check.append("Unverified · paused · " + safe(page_check["reason"]))
        rows[4:4] = check
    if report.get("order_alerts"):
        rows.append("- Cross-package order or membership changed. Hash only. Recheck both channels "
                    "against a retained full baseline. No previous first hit can be inferred.")
        for first, second in report["order_alerts"][:20]:
            rows.append(f"- Recheck {safe(first)} / {safe(second)}")
        if len(report["order_alerts"]) > 20:
            rows.append("- More pairs omitted. Recheck the main bundle.")
    if report.get("definition_changes"):
        rows.append("- Definition changed since previous watch · " +
                    ", ".join(map(safe, report["definition_changes"])))
    if report.get("first_definitions"):
        rows.append("- First definition hashes · " +
                    ", ".join(map(safe, report["first_definitions"])))
    for name, change in sorted(report["package_changes"].items()):
        rows.append(f"- {safe(name)} · +{len(change['added'])} / -{len(change['removed'])} · "
                    f"{len(change['changed'])} updated · {len(change['unknown'])} unknown · "
                    f"missing additions {len(change['missing_added'])}, missing removals {len(change['missing_removed'])} · "
                    f"order or binding changed {change['order_or_policy']}")
    for name, keys in sorted(report.get("observed_package_changes", {}).items()):
        rows.append(f"- {safe(name)} · public digest changed since previous run · " +
                    ", ".join(source(k) for k in keys))
    rows += [
        "### Changed public sources (normalized additions / removals)",
    ]
    for key, change in sorted(report["changes"].items()):
        rows.append(f"- {source(key)} · {change.get('added', '?')} / {change.get('removed', '?')}")
    if not report["changes"]:
        rows.append("- No observed differences among comparable blobs.")
    for side, providers in report.get("formats", {}).items():
        for key, issues in sorted(providers.items()):
            for code, issue in issues.items():
                detail = counts_text(issue.get("kinds", {}))
                rows.append(f"- Format blockers · {safe(side)} / {source(key)} · " +
                            counts_text({code: issue["count"]}) + (f" ({detail})" if detail else ""))
    for side, providers in report.get("observed_checks", {}).items():
        for key, observed in sorted(providers.items()):
            status = safe(observed["reason"]) if "reason" in observed else "conditional only"
            if "patterns" in observed:
                status += " · original spelling only, no wildcard region inferred"
            rows.append(f"- Observed review · {safe(side)} / {source(key)} · {status}")
    for key, obs in sorted(report["observations"].items()):
        sha = obs["current"].get("sha256")
        previous = obs.get("last_sha256")
        if "observation" in obs:
            state = safe(obs["observation"])
            rows.append(f"- {source(key)} · {state} · " +
                        (fingerprint(previous) + " → " if previous else "") +
                        (fingerprint(sha) if sha else "no new observation"))
        else:
            rows.append(f"- {source(key)} · " + (fingerprint(sha) if sha else "missing"))
    if "optional_sources" in report:
        rows.extend([
            "### Optional services · fixed public list · current → candidate",
            "Git tree metadata only. Optional contents were not fetched. Traffic and DNS conflicts "
            "for these six sources remain unverified. "
            "Recheck both versions offline before use. Missing does not mean removed.",
        ])
        for key in OPTIONAL_SOURCES:
            entry = report["optional_sources"][key]
            state = entry["state"]
            old, new = entry["current"]["state"], entry["candidate"]["state"]
            require(state in ("unchanged", "changed", "missing", "unknown") and
                    all(s in ("present", "missing", "unknown") for s in (old, new)), "INVALID_TREE_STATUS")
            rows.append(f"- {key} · {state} · {old} → {new}")
    rows.extend([
        "### Conditional conflicts · traffic source / exit / DNS source / resolver",
        "Counts are witness regions, not host counts. No upstream text or personal data.",
        "A lifted block in the comparable projection does not prove access. Opaque sources can still block traffic or DNS.",
        "Review actions cover samples only. CHECK_EXACT is a projected pair, never authorization. "
        "RECHECK_PARTIAL means original lines precede a projected first hit. Keep unresolved sources blocked.",
        "Rebuild using rules/public/README.md and the revisions above. For a floating source,",
        "compare the observation hashes before interpreting any replay.",
    ])
    for package, profiles in report["suites"].items():
        for profile, result in profiles.items():
            diff = result["domain_projection"]
            gaps = result["unproven"]
            details = diff.get("diagnostics", {})
            groups = Counter()
            for row in diff.get("conflicts", details.get("samples", ())):
                refs = [", ".join(source(k) for k in row[side]) or "none"
                        for side in ("shadowed", "dns_shadowed")]
                groups[(label(row["before"]), label(row["after"]), " / ".join(refs),
                        ", ".join(map(safe, row["codes"])))] += 1
            total = result.get("conflict_count")
            known = result.get("comparable_conflicts")
            for count in (total, known, diff.get("totals", {}).get("affected")):
                require(count is None or type(count) is int and 0 <= count <= 2 * MAX_TERMS,
                        "INVALID_COUNT")
            rows.append(f"#### {safe(package)} / {safe(profile)} · " +
                        ("overall conflicts unknown" if total is None else f"{total} conflicts"))
            if "conditional" in result:
                observed = result["conditional"]
                projection = observed["domain_projection"]
                included = ", ".join(source(k) for k in observed["included"])
                stats = projection.get("partitions")
                if stats:
                    n = observed["comparable_conflicts"]
                    require(type(n) is int and 0 <= n <= MAX_WORK, "INVALID_COUNT")
                    affected = (projection["totals"]["affected"] if "totals" in projection
                                else len(projection["changes"]) + n)
                    require(type(affected) is int and n <= affected <= MAX_WORK, "INVALID_COUNT")
                    rows.append(f"- Separate replay including {included} · {affected} affected regions · "
                                f"{n} comparable conflicts · " +
                                counts_text(stats) + ". Conditional only. All source blockers remain.")
                else:
                    rows.append(f"- Separate replay including {included} incomplete · " +
                                safe(projection["reason"]))
            if "totals" in diff:
                rows.append(f"- Comparable regions affected {diff['totals']['affected']}, "
                            f"including {known} conflicts. Detail limit exceeded "
                            f"({safe(diff['limit'])}). No corrections available.")
                if details.get("reasons"):
                    rows.append("- All comparable reasons (may overlap) · " + counts_text(details["reasons"]))
                for channel, counts in details.get("overlaps", {}).items():
                    if counts:
                        rows.append(f"- Recheck hidden {safe(channel)} bindings · " + counts_text(counts))
                if details.get("omitted_conflicts"):
                    rows.append(f"- Sample only. {details['omitted_conflicts']} conflicts omitted below.")
            elif known is None:
                rows.append("- Comparable conflicts unknown. Comparison did not finish.")
            else:
                rows.append(f"- Comparable conflicts in {len(groups)} types · {known}.")
            plan = result.get("review_plan")
            if plan and plan["items"]:
                require(type(plan["cases"]) is int and type(plan["omitted"]) is int and
                        0 < plan["cases"] <= len(plan["items"]) <= MAX_EXAMPLES and
                        plan["omitted"] >= 0 and plan["omitted"] + len(plan["items"]) == known,
                        "INVALID_COUNT")
                rows.append(f"- Local review · {plan['cases']} cases from {len(plan['items'])} samples, "
                            f"{plan['omitted']} omitted · " + counts_text(plan["actions"]))
            for code, count in diff.get("requires_separate_permission", {}).items():
                rows.append(f"- Explicit separate permission required · {safe(code)} × {count}")
            existing = diff.get("existing", {})
            covered = existing.get("covered_exact")
            if covered:
                omitted = covered["omitted"]
                require(type(omitted) is int and 0 <= omitted <= MAX_TERMS, "INVALID_COUNT")
                rows.append("- Already covered exact edits on hidden services (both lanes) · " +
                            counts_text(covered["counts"]) +
                            f". Keep existing overlap review. {omitted} proofs omitted.")
            if existing.get("counts"):
                rows.append("- Existing overlaps require review · " +
                            ", ".join(f"{safe(c)} × {n}" for c, n in existing["counts"].items()))
                for item in existing["groups"][:4]:
                    rows.append(f"- Existing {safe(item['code'])} · {source(item['source'])} / "
                                f"{source(item['hidden'])} × {item['count']}")
            trials = diff.get("simulation", ())
            if trials:
                remain = sum(bool(t["remaining"]) for t in trials)
                rows.append(f"- Exact skips simulated only · {len(trials)} cases, {remain} still conflict")
            if "reason" in diff:
                rows.append("- No complete projection · " + safe(diff["reason"]))
            for key, reasons in gaps.items():
                if reasons != ["IP_SCOPE"] * 2:
                    rows.append("- Unknown " + source(key) + " · " +
                                " → ".join(safe(r) if r else "parsed" for r in reasons))
            for side, providers in report.get("partial_sources", {}).items():
                for key, item in providers.items():
                    evidence = item["profiles"].get(profile)
                    if evidence:
                        hits = evidence["positives"]
                        require(type(evidence["unknown"]) is int and 0 <= evidence["unknown"] and
                                len(hits) + evidence["unknown"] == evidence["checked"] <= MAX_EXAMPLES,
                                "INVALID_COUNT")
                        earlier = [sum(x[lane] == "earlier" for x in hits) for lane in ("traffic", "dns")]
                        rows.append(f"- Partial {safe(side)} / {source(key)} · {len(hits)} positive witnesses, "
                                    f"{evidence['unknown']} unknown. Earlier than projected traffic / DNS "
                                    f"{earlier[0]} / {earlier[1]}. No final result.")
            if any("IP_SCOPE" in reasons for reasons in gaps.values()):
                rows.append("- IP predicates outside scope")
            for (before, after, hidden, codes), count in groups.most_common(12):
                rows.append(f"- {count} × {before} → {after} · {codes} · hidden traffic / DNS {hidden}")
            if len(groups) > 12:
                rows.append(f"- {len(groups)-12} more conflict types. Replay locally.")
    text = "\n\n".join(rows) + "\n"
    if len(text.encode()) > 48 * 1024:
        text = text.encode()[:47000].decode(errors="ignore") + "\n\nTruncated. Replay locally.\n"
    return text
