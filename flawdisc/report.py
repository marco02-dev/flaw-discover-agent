"""CSV / JSON / Markdown output."""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

from .common import SEV, SEV_RANK

FINDING_COLS = ["repo", "url", "scanned_commit", "severity", "confidence", "category", "rule", "title", "file", "line",
                "function", "context", "est_entropy_bits", "evidence", "chain", "origin", "introduced_commit",
                "introduced_date", "fixed_upstream", "stars", "tags", "releases", "repo_age_days",
                "last_commit_age_days", "repo_created", "last_commit_date", "scanned_commit_date"]
SUMMARY_COLS = ["repo", "url", "scanned_commit", "scanned_commit_date", "verdict", "critical", "high", "medium", "low",
                "flaw_classes", "top_finding", "top_location", "stars", "tags", "releases", "repo_age_days",
                "last_commit_age_days", "repo_created", "last_commit_date", "archived", "history_commits_scanned",
                "files_scanned", "error"]


def merge(findings):
    """Merge findings at the same location; keep the most severe and union the evidence chains."""
    by = {}
    for f in findings:
        k = (f.file, f.line, f.category if f.line == 0 else "")
        if k not in by:
            by[k] = f
            continue
        a = by[k]
        hi, lo = (f, a) if (SEV_RANK[f.severity], f.confidence == "high") > (SEV_RANK[a.severity], a.confidence == "high") else (a, f)
        for c in [lo.title] + lo.chain:
            if c and c not in hi.chain and c != hi.title:
                hi.chain.append(c)
        if lo.rule not in hi.rule:
            hi.rule += "|" + lo.rule
        by[k] = hi
    out = list(by.values())
    out.sort(key=lambda f: (-SEV_RANK[f.severity], {"high": 0, "medium": 1, "low": 2}[f.confidence], f.file, f.line))
    return out


def row(f, t, meta):
    d = f.to_dict()
    d["chain"] = " || ".join(d["chain"])
    d.update(repo=t.name, url=t.raw, scanned_commit=meta.get("scanned_commit", ""), stars=meta.get("stars", ""),
             tags=meta.get("tags", ""), releases=meta.get("releases", ""), repo_age_days=meta.get("repo_age_days", ""),
             last_commit_age_days=meta.get("last_commit_age_days", ""), repo_created=meta.get("created") or meta.get("first_commit", ""),
             last_commit_date=meta.get("last_commit", ""), scanned_commit_date=meta.get("scanned_commit_date", ""))
    return {k: d.get(k, "") for k in FINDING_COLS}


def summary_row(t, meta, findings, extra):
    c = Counter(f.severity for f in findings)
    top = findings[0] if findings else None
    verdict = ("CRITICAL weak entropy / nonce flaw" if c["critical"] else "HIGH risk" if c["high"]
               else "review" if c["medium"] else "no significant RNG/nonce flaw found")
    classes = sorted({f.category for f in findings if SEV_RANK[f.severity] >= SEV_RANK["high"]})
    return {"repo": t.name, "url": t.raw, "scanned_commit": meta.get("scanned_commit", ""),
            "scanned_commit_date": meta.get("scanned_commit_date", ""), "verdict": verdict,
            "critical": c["critical"], "high": c["high"], "medium": c["medium"], "low": c["low"],
            "flaw_classes": ";".join(classes), "top_finding": top.title if top else "",
            "top_location": f"{top.file}:{top.line}" if top else "", "stars": meta.get("stars", ""),
            "tags": meta.get("tags", ""), "releases": meta.get("releases", ""),
            "repo_age_days": meta.get("repo_age_days", ""), "last_commit_age_days": meta.get("last_commit_age_days", ""),
            "repo_created": meta.get("created") or meta.get("first_commit", ""), "last_commit_date": meta.get("last_commit", ""),
            "archived": meta.get("archived", ""), "history_commits_scanned": extra.get("history_commits", ""),
            "files_scanned": extra.get("files", ""), "error": extra.get("error", "")}


def write_csv(path: Path, cols, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def write_repo_report(outdir: Path, t, meta, findings, extra):
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "findings.json").write_text(json.dumps({"target": t.raw, "meta": meta, "extra": extra,
                                                      "findings": [f.to_dict() for f in findings]}, indent=2, default=str))
    c = Counter(f.severity for f in findings)
    md = [f"# flawdisc report: {t.name}", "",
          f"- target: `{t.raw}`", f"- scanned commit: `{meta.get('scanned_commit','')}` ({meta.get('scanned_commit_date','')})",
          f"- stars: {meta.get('stars','')}, tags: {meta.get('tags','')}, releases: {meta.get('releases','')}",
          f"- repo age: {meta.get('repo_age_days','')} days, last commit: {meta.get('last_commit_age_days','')} days ago",
          f"- files scanned: {extra.get('files','')}, history commits examined: {extra.get('history_commits','')}",
          f"- findings: " + ", ".join(f"{s} {c[s]}" for s in reversed(SEV) if c[s]), ""]
    for f in findings:
        if SEV_RANK[f.severity] < SEV_RANK["medium"]:
            continue
        md += [f"## [{f.severity.upper()}] {f.title}",
               f"- rule `{f.rule}` | category `{f.category}` | confidence {f.confidence} | origin {f.origin}",
               f"- location: `{f.file}:{f.line}`" + (f" in `{f.function}()`" if f.function else ""),
               f"- effective entropy: {f.est_entropy_bits}" if f.est_entropy_bits else "",
               f"- evidence: `{f.evidence}`"]
        md += [f"  - {c}" for c in f.chain]
        if f.introduced_commit:
            md.append(f"- introduced: `{f.introduced_commit}` on {f.introduced_date}")
        if f.fixed_upstream:
            md.append(f"- upstream change after scanned commit: {f.fixed_upstream}")
        md.append("")
    (outdir / "report.md").write_text("\n".join(x for x in md if x is not None))
