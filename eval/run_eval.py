#!/usr/bin/env python3
"""Run flawdisc over eval/incidents.tsv and check that every ground-truth critical root cause is found.

usage: python3 eval/run_eval.py [--reuse] [extra flawdisc args...]
  --reuse   do not rescan; grade the existing eval/out/findings.csv
"""
import csv, json, subprocess, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = HERE / "out"


def main():
    argv = sys.argv[1:]
    if "--reuse" in argv:
        argv.remove("--reuse")
    else:
        cmd = [sys.executable, "-m", "flawdisc", "scan", "--list", str(HERE / "incidents.tsv"), "-o", str(OUT), *argv]
        print("$", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=ROOT, check=False)
    exp = json.loads((HERE / "expected.json").read_text())
    rows = list(csv.DictReader((OUT / "findings.csv").open()))
    summ = {r["repo"]: r for r in csv.DictReader((OUT / "summary.csv").open())}
    total = hit = 0
    print(f"\n{'incident':<10} {'expected root cause':<48} {'found':<6} matched-finding")
    for inc, items in exp.items():
        if inc.startswith("_"):
            continue
        crit = [r for r in rows if r["repo"] == inc and r["severity"] == "critical"]
        for it in items:
            total += 1
            m = next((r for r in crit if r["category"] in it["category"] and it["file"] in r["file"]
                      and (not it.get("rule") or it["rule"] in r["rule"])), None)
            hit += bool(m)
            print(f"{inc:<10} {it['why'][:48]:<48} {'YES' if m else 'NO':<6} "
                  + (f"{m['rule']} {m['file']}:{m['line']}" if m else "-"))
    print("\nper-repo:")
    for inc in exp:
        if inc.startswith("_"):
            continue
        c = Counter(r["severity"] for r in rows if r["repo"] == inc)
        s = summ.get(inc, {})
        print(f"  {inc:<10} critical={c['critical']:<3} high={c['high']:<3} medium={c['medium']:<3} "
              f"stars={s.get('stars','')} tags={s.get('tags','')} age={s.get('repo_age_days','')}d "
              f"last_commit={s.get('last_commit_age_days','')}d {('ERROR '+s['error']) if s.get('error') else ''}")
    print(f"\nRECALL: {hit}/{total} critical root causes found")
    return 0 if hit == total else 1


if __name__ == "__main__":
    sys.exit(main())
