"""Commit-history analysis.

- blame: when was each high/critical flaw line introduced (flaw age / exposure window start)
- regressions: commits that remove a secure RNG call and add a weak one in the same file
- historical exposure: weak key-generation code that existed in history but is gone at the scanned revision
- RNG-related fix commits (messages) and upstream fixes after the scanned revision
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .common import Finding, LANG, SEV_RANK, TEST_PATH, classify, short, strip_comments
from .rules import WEAK_SOURCES, SECURE_SOURCE

GIT_G = (r"Math\.random|getRandomValues|randomBytes|SecureRandom|srand|mt19937|rand\(\)|random\(\)|urandom|"
         r"WordArray\.random|Random\.secure|crypto/rand|math/rand|nonce|entropy|yasmarang|_ENABLE_RNG|rng_get")
FIX_MSG = re.compile(r"\b(rng|trng|prng|csprng|entropy|random(?:ness)?|nonce|weak (?:key|seed)|seed gen\w*|insecure)\b", re.I)
SRC_GLOBS = sorted({f"*{e}" for e in LANG})


def git(repo, *args, timeout=120):
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        return r.stdout if r.returncode == 0 else ""
    except (subprocess.TimeoutExpired, OSError):
        return ""


def _git_root_for(path: Path, top: Path):
    p = path.parent
    while True:
        if (p / ".git").exists():
            return p
        if p == top or p == p.parent:
            return top
        p = p.parent


def annotate(findings, scan_root: Path, git_top: Path, target_rev: str, upstream_rev: str | None, min_sev="high"):
    for fd in findings:
        if fd.origin.startswith("dep:") or not fd.line or SEV_RANK[fd.severity] < SEV_RANK[min_sev]:
            continue
        abs_path = (scan_root / fd.file).resolve()
        if not abs_path.exists():
            continue
        g = _git_root_for(abs_path, git_top)
        rel = abs_path.relative_to(g.resolve()).as_posix()
        out = git(g, "blame", "-L", f"{fd.line},{fd.line}", "--porcelain", "HEAD", "--", rel, timeout=60)
        m = re.match(r"([0-9a-f]{40})", out)
        t = re.search(r"^committer-time (\d+)", out, re.M)
        if m:
            fd.introduced_commit = m.group(1)[:12]
            if t:
                import datetime as dt
                fd.introduced_date = dt.datetime.fromtimestamp(int(t.group(1)), dt.timezone.utc).date().isoformat()
        if upstream_rev and g == git_top:
            snippet = fd.evidence.split("  [")[0].strip()
            line_txt = ((scan_root / fd.file).read_text(errors="replace").splitlines() or [""])[fd.line - 1].strip()
            later = git(g, "show", f"{upstream_rev}:{rel}", timeout=60)
            if later and line_txt and line_txt not in later:
                needle = line_txt[:60]
                log = git(g, "log", "--format=%h %cs %s", "-n", "1", "--reverse", "-S", needle,
                          f"{target_rev}..{upstream_rev}", "--", rel, timeout=120)
                fd.fixed_upstream = short(log.strip() or f"line no longer present at {upstream_rev[:12]}", 120)
            elif not later and line_txt:
                fd.fixed_upstream = f"file removed/renamed by {upstream_rev[:12]}"
            del snippet


def scan_history(git_top: Path, target_rev: str, subpath: str, current_findings, max_commits=400, log=print):
    out = []
    spec = [f"{subpath.rstrip('/')}/{g}" if subpath else g for g in SRC_GLOBS]
    lst = git(git_top, "log", target_rev, "--no-merges", "-E", f"-G{GIT_G}", "--format=%H%x1f%cI%x1f%s",
              f"-n{max_commits}", "--", *spec, timeout=300)
    commits = [ln.split("\x1f") for ln in lst.splitlines() if ln.count("\x1f") == 2]
    cur_lines = {(f.file, (f.evidence or "").split("  [")[0][:60]) for f in current_findings}
    root = git_top / subpath if subpath else git_top
    py_shadow = any(p.name == "random.py" and not TEST_PATH.search(p.as_posix()) for p in root.rglob("random.py")
                    if ".git" not in p.parts and "node_modules" not in p.parts)
    for sha, date, subj in commits:
        if FIX_MSG.search(subj):
            out.append(Finding(severity="info", confidence="medium", category="history", rule="HIST-RNG-COMMIT",
                               title=f"RNG/nonce-related commit: {short(subj, 90)}", file="", line=0,
                               evidence=f"{sha[:12]} {date[:10]}", introduced_commit=sha[:12],
                               introduced_date=date[:10]))
        diff = git(git_top, "show", "-U0", "--no-color", "--format=", sha, "--", *spec, timeout=120)
        if not diff:
            continue
        for fname, removed, added in _parse_diff(diff):
            lang = LANG.get(Path(fname).suffix)
            if not lang:
                continue
            rel = fname[len(subpath.rstrip('/')) + 1:] if subpath and fname.startswith(subpath) else fname
            added = [(c, strip_comments([ln], lang)[0]) for c, ln in added]
            removed = [(c, strip_comments([ln], lang)[0]) for c, ln in removed]
            weak_added = [(ctx, ln) for ctx, ln in added if _weak(lang, ln, py_shadow)]
            secure_removed = [ln for _, ln in removed if SECURE_SOURCE.search(ln)]
            is_test = bool(TEST_PATH.search(rel))
            if weak_added and secure_removed:
                ctx_func, ln = weak_added[0]
                c = classify(ctx_func, ln)
                out.append(Finding(
                    severity="low" if is_test else ("critical" if c in ("key", "nonce") else "high"),
                    confidence="medium", category="history",
                    rule="HIST-RNG-REGRESSION", title=f"commit replaced a secure RNG with a weak one ({short(subj, 60)})",
                    file=rel, line=0, function=ctx_func, context=c, evidence=f"- {short(secure_removed[0], 70)} | + {short(ln, 70)}",
                    introduced_commit=sha[:12], introduced_date=date[:10]))
            for ctx_func, ln in weak_added:
                c = classify(ctx_func, ln)
                if c != "key" or is_test:
                    continue
                if (rel, short(ln)[:60]) in cur_lines or any(rel == f and short(ln)[:40] in e for f, e in cur_lines):
                    continue
                out.append(Finding(
                    severity="high", confidence="medium", category="history", rule="HIST-WEAK-KEYGEN-WINDOW",
                    title="weak RNG used for key generation in history (not present at scanned revision): "
                          "keys made in that window stay weak",
                    file=rel, line=0, function=ctx_func, context="key", evidence=short(ln),
                    introduced_commit=sha[:12], introduced_date=date[:10]))
                break
    # dedupe history window findings by file
    seen, res = set(), []
    for f in out:
        k = (f.rule, f.file, f.evidence[:50])
        if k not in seen:
            seen.add(k)
            res.append(f)
    return res, len(commits)


def _weak(lang, ln, py_shadow=False):
    return any(lang in langs and rx.search(ln) and not (py_shadow and api == "random module")
               for langs, rx, api, _ in WEAK_SOURCES)


def _parse_diff(diff):
    files, cur, rem, add, func = [], None, [], [], ""
    for ln in diff.splitlines():
        if ln.startswith("diff --git"):
            if cur:
                files.append((cur, rem, add))
            cur, rem, add, func = None, [], [], ""
        elif ln.startswith("+++ "):
            cur = ln[6:] if ln.startswith("+++ b/") else None
        elif ln.startswith("@@"):
            m = re.match(r"@@[^@]*@@\s*(.*)", ln)
            hdr = m.group(1) if m else ""
            fm = re.search(r"([A-Za-z_$][\w$]*)\s*\(", hdr)
            func = fm.group(1) if fm else ""
        elif ln.startswith("+") and not ln.startswith("+++"):
            add.append((func, ln[1:]))
        elif ln.startswith("-") and not ln.startswith("---"):
            rem.append((func, ln[1:]))
    if cur:
        files.append((cur, rem, add))
    return files
