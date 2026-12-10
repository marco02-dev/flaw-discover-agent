"""Target resolution, cloning (history + pinned ref + submodules) and repository metadata."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

GH_URL = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/(?:tree|blob|commit)/([^/\s]+)(?:/(\S*))?)?/?$")
BINARY_EXCLUDES = ["*.apk", "*.xapk", "*.aab", "*.ipa", "*.so", "*.dylib", "*.dll", "*.exe", "*.zip", "*.tgz",
                   "*.tar.gz", "*.7z", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.mp4", "*.mov", "*.pdf",
                   "*.psd", "*.ttf", "*.otf", "*.woff", "*.woff2", "*.bin", "*.dfu", "*.hex", "*.elf", "*.dmg",
                   "*.jar", "*.aar", "*.a", "*.o", "*.db", "*.sqlite", "*.onnx", "*.pt", "*.ckpt"]
SKIP_SUBMODULES = re.compile(r"STMicroelectronics|STM32Cube|cmsis|hal_driver|nrfx|nRF5_SDK|lvgl|tinyusb|freertos|"
                             r"esp-idf|zephyr|googletest|benchmark|emsdk|fonts?|graphics", re.I)


@dataclass
class Target:
    raw: str
    name: str = ""
    url: str = ""             # clone url
    owner: str = ""
    repo: str = ""
    ref: str = ""             # pinned sha/branch/tag ("" = default branch)
    subpath: str = ""
    local: Path | None = None
    meta: dict = field(default_factory=dict)


def parse_target(s: str, name: str = "") -> Target:
    s = s.strip()
    t = Target(raw=s, name=name)
    m = GH_URL.match(s)
    if m:
        t.owner, t.repo, t.ref, t.subpath = m.group(1), m.group(2), m.group(3) or "", (m.group(4) or "").strip("/")
        t.url = f"https://github.com/{t.owner}/{t.repo}.git"
        t.name = name or t.repo
        return t
    p = Path(s).expanduser()
    if p.exists():
        t.local = p.resolve()
        t.name = name or p.name
        return t
    if re.match(r"(?:https?|git|ssh)://|git@", s):
        t.url = s
        t.repo = re.sub(r"\.git$", "", s.rstrip("/").split("/")[-1])
        t.name = name or t.repo
        return t
    raise ValueError(f"cannot resolve target: {s}")


def read_target_list(path: Path):
    """Accept TSV/CSV/plain lists; picks the first URL/path on each line, name = first column."""
    out = []
    for ln in Path(path).read_text(errors="replace").splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        cols = re.split(r"\t|,(?=\S)", ln)
        url = next((c.strip() for c in cols if re.match(r"https?://|git@|/|\./|~", c.strip())), None)
        if not url:
            continue
        nm = cols[0].strip() if cols[0].strip() != url else ""
        out.append(parse_target(url, nm))
    return out


def run(args, cwd=None, timeout=900, env=None):
    e = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", **(env or {}))
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=e, errors="replace")
    return r.returncode, r.stdout, r.stderr


def checkout(t: Target, workdir: Path, submodules=True, log=print):
    """Clone with full commit history (large blobs filtered, binaries not checked out), check out t.ref."""
    if t.local:
        return t.local
    d = workdir / "repos" / (f"{t.owner}__{t.repo}" if t.owner else re.sub(r"\W+", "_", t.url))
    if not (d / ".git").exists():
        d.parent.mkdir(parents=True, exist_ok=True)
        log(f"  [clone] {t.url}")
        rc, _, err = run(["git", "clone", "--filter=blob:limit=5m", "--no-checkout", t.url, str(d)], timeout=1800)
        if rc:
            raise RuntimeError(f"git clone failed: {err.strip()[:300]}")
        run(["git", "-C", str(d), "sparse-checkout", "set", "--no-cone", "/*", *[f"!{x}" for x in BINARY_EXCLUDES]])
    else:
        run(["git", "-C", str(d), "fetch", "--quiet", "--tags", "origin"], timeout=900)
    ref = t.ref or "origin/HEAD"
    rc, _, err = run(["git", "-C", str(d), "checkout", "--quiet", "--force", "--detach", ref])
    if rc and t.ref:
        run(["git", "-C", str(d), "fetch", "--quiet", "origin", t.ref], timeout=900)
        rc, _, err = run(["git", "-C", str(d), "checkout", "--quiet", "--force", "--detach", "FETCH_HEAD"])
    if rc:
        raise RuntimeError(f"checkout {ref} failed: {err.strip()[:300]}")
    if submodules and (d / ".gitmodules").exists():
        _submodules(d, t.subpath, log)
    return d


def _submodules(d: Path, subpath: str, log):
    rc, out, _ = run(["git", "-C", str(d), "config", "-f", ".gitmodules", "--get-regexp", r"submodule\..*\.(path|url)"])
    mods = {}
    for ln in out.splitlines():
        k, v = ln.split(" ", 1)
        name, attr = k[len("submodule."):].rsplit(".", 1)
        mods.setdefault(name, {})[attr] = v
    for name, m in mods.items():
        path, url = m.get("path", ""), m.get("url", "")
        if not path or SKIP_SUBMODULES.search(url + " " + path):
            continue
        if subpath and not (path.startswith(subpath) or subpath.startswith(path)):
            continue
        log(f"  [submodule] {path}")
        rc, _, err = run(["git", "-C", str(d), "-c", "protocol.file.allow=always", "submodule", "update", "--init",
                          "--depth", "1", "--", path], timeout=1800)
        if rc:
            rc, _, err = run(["git", "-C", str(d), "submodule", "update", "--init", "--filter=blob:limit=5m", "--", path],
                             timeout=1800)
        if rc:
            log(f"  [submodule] {path} failed: {err.strip()[:200]}")


# --------------------------------------------------------------------------- metadata
def _gh_api(path):
    req = urllib.request.Request(f"https://api.github.com{path}", headers={"Accept": "application/vnd.github+json",
                                                                           "User-Agent": "flawdisc"})
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode()), r.headers


def _days(iso):
    if not iso:
        return ""
    d = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - d).days


def metadata(t: Target, repo_dir: Path, log=print):
    m = {"stars": "", "forks": "", "archived": "", "created": "", "pushed": "", "default_branch": "", "tags": "",
         "releases": "", "first_commit": "", "last_commit": "", "scanned_commit": "", "scanned_commit_date": ""}
    g = lambda *a: run(["git", "-C", str(repo_dir), *a])[1].strip()
    if (repo_dir / ".git").exists() or g("rev-parse", "--git-dir"):
        m["scanned_commit"] = g("rev-parse", "HEAD")[:12]
        m["scanned_commit_date"] = g("log", "-1", "--format=%cI", "HEAD")
        up = "origin/HEAD" if g("rev-parse", "--verify", "-q", "origin/HEAD") else "HEAD"
        m["last_commit"] = g("log", "-1", "--format=%cI", up)
        m["first_commit"] = (g("log", "--reverse", "--format=%cI", up).splitlines() or [""])[0]
        m["upstream_rev"] = g("rev-parse", up)
        if t.url:
            rc, out, _ = run(["git", "ls-remote", "--tags", "--refs", t.url], timeout=120)
            m["tags"] = len(out.splitlines()) if rc == 0 else ""
        else:
            m["tags"] = len(g("tag").splitlines())
    if t.owner:
        try:
            j, _ = _gh_api(f"/repos/{t.owner}/{t.repo}")
            m.update(stars=j.get("stargazers_count", ""), forks=j.get("forks_count", ""), archived=j.get("archived", ""),
                     created=j.get("created_at", ""), pushed=j.get("pushed_at", ""),
                     default_branch=j.get("default_branch", ""))
            rel, hdr = _gh_api(f"/repos/{t.owner}/{t.repo}/releases?per_page=1")
            link = hdr.get("Link") or ""
            lm = re.search(r'[?&]page=(\d+)>; rel="last"', link)
            m["releases"] = int(lm.group(1)) if lm else len(rel)
        except Exception as e:
            log(f"  [meta] GitHub API unavailable ({e}); falling back to git data")
    created = m["created"] or m["first_commit"]
    m["repo_age_days"] = _days(created)
    m["last_commit_age_days"] = _days(m["last_commit"])
    m["scanned_commit_age_days"] = _days(m["scanned_commit_date"])
    return m
