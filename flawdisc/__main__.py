"""flawdisc CLI.

  python -m flawdisc scan <url-or-dir> [...] [--list targets.tsv] [-o out/]
  python -m flawdisc selftest
"""
from __future__ import annotations

import argparse
import re
import sys
import time
import traceback
from collections import defaultdict
from pathlib import Path

from . import buildcfg, deps, entropy, history, nonce, report
from .common import SEV, SEV_RANK, load_files
from .repo import checkout, metadata, parse_target, read_target_list

DEFAULT_WORKDIR = Path(__file__).resolve().parent.parent / ".cache"


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def scan_target(t, args):
    extra = {}
    t0 = time.time()
    repo_dir = checkout(t, Path(args.workdir), submodules=not args.no_submodules, log=log)
    scan_root = (repo_dir / t.subpath) if t.subpath else repo_dir
    if not scan_root.exists():
        raise RuntimeError(f"subpath not found: {t.subpath}")
    src, build = load_files(scan_root)
    extra["files"] = len(src) + len(build)
    log(f"  [scan] {len(src)} source + {len(build)} build files under {scan_root}")

    findings = []
    findings += entropy.analyze(src)
    findings += nonce.analyze(src)
    bf, _eff = buildcfg.analyze(src, build)
    findings += bf

    # dependencies
    dmap = deps.parse_manifests(scan_root)
    if not args.no_advisories:
        findings += deps.advisory_findings(dmap, src)
    if not args.no_fetch_deps:
        fetched = deps.fetch_npm(dmap, Path(args.workdir), limit=args.max_deps, log=log)
        by_pkg = {}
        for name, ver, ddir in fetched:
            dsrc, _ = load_files(ddir)
            dsrc = [f for f in dsrc if not re.search(r"(?:^|/)(?:test|tests|__tests__|examples?)/|\.min\.js$|(?:^|/)bundle\.js$", f.rel)]
            df = entropy.analyze(dsrc) + nonce.analyze(dsrc)
            for f in df:
                f.origin = f"dep:{name}@{ver}"
                f.file = f"[{name}@{ver}]/{f.file}"
                if f.category in ("weak_rng", "weak_entropy") and f.context == "provider":
                    f.title = f"dependency {name}@{ver}: " + f.title
            by_pkg[(name, ver)] = [f for f in df]
            for f in df:
                # weak RNG inside a package is only critical once linked to app key/nonce use (link step below)
                if f.category in ("weak_rng", "weak_entropy") and f.severity == "critical":
                    f.severity = "high"
                    f.chain.append("inside dependency; reachability from app key generation not shown")
                if f.category == "nonce_reuse" and SEV_RANK[f.severity] >= SEV_RANK["high"]:
                    f.title = f"dependency {name}@{ver}: " + f.title
                    f.chain.append(f"declared in: {', '.join(dmap[('npm', name)]['where'][:2])}")
            findings += [f for f in df if SEV_RANK[f.severity] >= SEV_RANK["high"]]
        # link with app usage (dep file paths stripped for matching)
        strip = {}
        for k, v in by_pkg.items():
            strip[k] = v
        findings += deps.link_dep_findings(strip, src)
        extra["deps_scanned"] = len(fetched)

    # history
    meta = metadata(t, repo_dir, log=log)
    if not args.no_history and meta.get("scanned_commit"):
        hf, n = history.scan_history(repo_dir, "HEAD", t.subpath, findings, max_commits=args.max_commits, log=log)
        findings += hf
        extra["history_commits"] = n
        up = meta.get("upstream_rev")
        history.annotate(findings, scan_root, repo_dir, "HEAD", up if up and up[:12] != meta["scanned_commit"] else None)
    findings = report.merge(findings)
    extra["seconds"] = round(time.time() - t0, 1)
    return meta, findings, extra


def cmd_scan(args):
    targets = [parse_target(x) for x in args.targets]
    if args.list:
        targets += read_target_list(Path(args.list))
    if not targets:
        log("no targets")
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows, summ = [], []
    minr = SEV_RANK[args.min_severity]
    for t in targets:
        log(f"[*] {t.name}: {t.raw}")
        try:
            meta, findings, extra = scan_target(t, args)
        except Exception as e:
            log(f"  [error] {e}")
            if args.debug:
                traceback.print_exc()
            summ.append(report.summary_row(t, {}, [], {"error": str(e)[:300]}))
            continue
        shown = [f for f in findings if SEV_RANK[f.severity] >= minr]
        report.write_repo_report(out / re.sub(r"[^\w.-]+", "_", t.name), t, meta, findings, extra)
        rows += [report.row(f, t, meta) for f in shown]
        summ.append(report.summary_row(t, meta, shown, extra))
        cnt = {s: sum(f.severity == s for f in findings) for s in SEV}
        log(f"  [done] {extra['seconds']}s  critical={cnt['critical']} high={cnt['high']} medium={cnt['medium']} "
            f"low={cnt['low']}  stars={meta.get('stars')} tags={meta.get('tags')} age={meta.get('repo_age_days')}d "
            f"last_commit={meta.get('last_commit_age_days')}d")
        for f in findings:
            if f.severity == "critical":
                log(f"     CRITICAL {f.rule}: {f.file}:{f.line}  {f.title}")
    report.write_csv(out / "findings.csv", report.FINDING_COLS, rows)
    report.write_csv(out / "summary.csv", report.SUMMARY_COLS, summ)
    log(f"[+] wrote {out/'findings.csv'} ({len(rows)} rows) and {out/'summary.csv'} ({len(summ)} repos)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="flawdisc", description="Wallet weak-entropy / weak-RNG / nonce-reuse flaw discovery")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan GitHub URLs (tree/<sha>/<subpath> ok) or local directories")
    s.add_argument("targets", nargs="*")
    s.add_argument("--list", help="file with one target per line (TSV/CSV ok, e.g. incident lists)")
    s.add_argument("-o", "--out", default="flawdisc-out")
    s.add_argument("--workdir", default=str(DEFAULT_WORKDIR), help="clone + package cache")
    s.add_argument("--min-severity", default="low", choices=SEV, help="minimum severity written to CSV")
    s.add_argument("--no-history", action="store_true", help="skip commit-history analysis")
    s.add_argument("--no-fetch-deps", action="store_true", help="do not download npm dependencies for scanning")
    s.add_argument("--no-submodules", action="store_true")
    s.add_argument("--no-advisories", action="store_true",
                   help="disable the known-vulnerable-version table (pure discovery: deps are found only by scanning their code)")
    s.add_argument("--max-commits", type=int, default=400)
    s.add_argument("--max-deps", type=int, default=40)
    s.add_argument("--debug", action="store_true")
    sub.add_parser("selftest", help="run built-in rule tests")
    args = ap.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    from .selftest import run_selftest
    return run_selftest()


if __name__ == "__main__":
    sys.exit(main())
