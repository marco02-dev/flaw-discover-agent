"""Dependency analysis.

1. Parse manifests/lockfiles (npm package.json / package-lock / yarn.lock, requirements / pyproject, Cargo,
   go.mod, pubspec, Podfile.lock, gradle) into name -> versions.
2. Match a small, sourced advisory table of RNG/nonce flaws in libraries; escalate when the risky API is called
   in key-generation / signing context in the app.
3. Optionally fetch crypto-relevant npm packages at the resolved version and run the same entropy/nonce engines
   on them; link weak functions inside a package to the app call sites that use them.
"""
from __future__ import annotations

import io
import json
import re
import tarfile
import urllib.request
from pathlib import Path

from .common import Finding, SrcFile, classify, lhs_of, short, words, SEV_RANK

# ecosystem, package, vulnerable-below version, api regex used in app, note, references
ADVISORIES = [
    ("npm", "crypto-js", "4.0.0", r"WordArray\.random\s*\(",
     "crypto-js < 4.0.0 implements WordArray.random() with Math.random() (native crypto RNG only since 4.0.0)",
     "Math.random-backed (engine PRNG, predictable)"),
    ("npm", "elliptic", "6.6.1", r"\.sign\s*\(|keyFromPrivate\s*\(",
     "elliptic < 6.6.1: ECDSA nonce generation flaws on malformed input (GHSA-vjh7-7g9h-fjfh) -> private key extraction",
     "nonce reuse/bias on crafted input"),
    ("crates", "ed25519-dalek", "2.0.0", r"ExpandedSecretKey|\.sign\s*\(",
     "ed25519-dalek < 2.0: double public-key signing oracle (RUSTSEC-2022-0093) -> private key extraction",
     "nonce reuse with attacker-chosen public key"),
    ("pypi", "pycrypto", "2.6.1", r"Crypto\.Random|get_random_bytes|RSA\.generate|DSA\.generate",
     "PyCrypto < 2.6.1: Crypto.Random not re-seeded after fork (CVE-2013-1445) -> repeated random output",
     "repeated output across forked processes"),
]
CRYPTO_PKG = re.compile(r"crypto|random|rand|bip3[29]|mnemonic|elliptic|secp256k1|ed25519|curve25519|nacl|noble|hdkey|"
                        r"hd-?wallet|keyring|keystore|cardano|solana|ecc|ecdsa|schnorr|seed|entropy|signer|bitcoin|"
                        r"bitcore|wallet|eth(?:ereum)?js|ethers|bls|sjcl|forge|jsrsasign|tweetnacl|cosmjs|"
                        r"polkadot|substrate|tron|ripple|xrpl|stellar|near-api|aptos|bip|hdnode|cbor|tx|chain", re.I)
NOT_CRYPTO = re.compile(r"^(?:@types/|@babel/|eslint|prettier|jest|@testing-library|typescript$|webpack|babel-|"
                        r"react-native-vector|@react-navigation|lodash|moment|axios|rxjs|@angular/|react$|react-dom$)")


def _vt(v):
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0])[:3]) or (0,)


def _lt(a, b):
    a, b = _vt(a), _vt(b)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


def _min_from_range(r):
    m = re.search(r"\d+(?:\.\d+){0,2}(?:-[\w.]+)?", r or "")
    return m.group(0) if m else None


def parse_manifests(root: Path):
    """Return {(ecosystem, name): {"versions": set, "direct": bool, "where": [files]}}"""
    deps = {}

    def add(eco, name, ver, where, direct=False, runtime=False):
        if not name or not ver:
            return
        d = deps.setdefault((eco, name), {"versions": set(), "direct": False, "runtime": False, "where": []})
        d["versions"].add(ver)
        d["direct"] |= direct
        d["runtime"] |= runtime
        if where not in d["where"]:
            d["where"].append(where)

    for p in root.rglob("*"):
        if any(part in ("node_modules", ".git", "Pods") for part in p.parts) or not p.is_file():
            continue
        name, rel = p.name, p.relative_to(root).as_posix()
        try:
            if name == "package.json":
                j = json.loads(p.read_text(errors="replace"))
                for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for k, v in (j.get(sec) or {}).items():
                        mv = _min_from_range(v) if isinstance(v, str) else None
                        if mv:
                            add("npm", k, mv, rel, direct=True, runtime=sec != "devDependencies")
            elif name == "package-lock.json":
                j = json.loads(p.read_text(errors="replace"))
                for k, v in (j.get("packages") or {}).items():
                    if k.startswith("node_modules/") and isinstance(v, dict) and v.get("version"):
                        add("npm", k.split("node_modules/")[-1], v["version"], rel)

                def walk(d):
                    for k, v in (d or {}).items():
                        if isinstance(v, dict) and v.get("version"):
                            add("npm", k, v["version"], rel)
                            walk(v.get("dependencies"))
                walk(j.get("dependencies"))
            elif name == "yarn.lock":
                cur = []
                for ln in p.read_text(errors="replace").splitlines():
                    if ln and not ln.startswith((" ", "#")):
                        cur = []
                        for spec in ln.rstrip(":").split(","):
                            spec = spec.strip().strip('"')
                            nm = spec[: spec.rfind("@")] if spec.rfind("@") > 0 else spec
                            cur.append(nm)
                    m = re.match(r'\s+version:?\s+"?([^"\s]+)"?', ln)
                    if m and cur:
                        for nm in set(cur):
                            add("npm", nm, m.group(1), rel)
            elif name in ("requirements.txt", "requirements-dev.txt") or (name.startswith("requirements") and name.endswith(".txt")):
                for ln in p.read_text(errors="replace").splitlines():
                    m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([\w.]+)", ln)
                    if m:
                        add("pypi", m.group(1).lower(), m.group(2), rel, True)
            elif name == "Cargo.lock":
                txt = p.read_text(errors="replace")
                for m in re.finditer(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', txt):
                    add("crates", m.group(1), m.group(2), rel)
            elif name == "Cargo.toml":
                for m in re.finditer(r'^([\w-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")', p.read_text(errors="replace"), re.M):
                    add("crates", m.group(1), _min_from_range(m.group(2) or m.group(3)), rel, True)
            elif name == "go.mod":
                for m in re.finditer(r"^\s*([\w./-]+)\s+(v[\w.\-+]+)", p.read_text(errors="replace"), re.M):
                    add("go", m.group(1), m.group(2).lstrip("v"), rel, True)
            elif name in ("pubspec.lock",):
                txt = p.read_text(errors="replace")
                for m in re.finditer(r"^  ([\w-]+):\n(?:    .*\n)*?    version: \"([^\"]+)\"", txt, re.M):
                    add("pub", m.group(1), m.group(2), rel)
            elif name == "Podfile.lock":
                for m in re.finditer(r"^  - ([\w/+-]+) \(([\d.]+)\)", p.read_text(errors="replace"), re.M):
                    add("cocoapods", m.group(1), m.group(2), rel)
            elif name.endswith((".gradle", ".gradle.kts")):
                for m in re.finditer(r"['\"]([\w.\-]+):([\w.\-]+):([\d][\w.\-]*)['\"]", p.read_text(errors="replace")):
                    add("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel, True)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
    return deps


def _imports_pkg(f: SrcFile, pkg):
    txt = "\n".join(f.code)
    return re.search(r"""(?:require\(\s*|from\s+|import\s+)['"]""" + re.escape(pkg) + r"""(?:/[^'"]*)?['"]""", txt) is not None


def advisory_findings(deps, src):
    out = []
    for eco, pkg, below, api, note, bits in ADVISORIES:
        d = deps.get((eco, pkg))
        if not d:
            continue
        bad = sorted(v for v in d["versions"] if _lt(v, below))
        if not bad:
            continue
        rx = re.compile(api)
        sites = []
        for f in src:
            if eco == "npm" and f.lang != "js":
                continue
            if eco == "pypi" and f.lang != "python":
                continue
            if eco == "crates" and f.lang != "rust":
                continue
            imp = _imports_pkg(f, pkg) if eco == "npm" else True
            for i, ln in enumerate(f.code, 1):
                if rx.search(ln) and (imp or pkg.replace("-", "").lower() in ln.replace("-", "").lower()
                                      or "CryptoJS" in ln):
                    func = f.func_at(i)[0]
                    ctx = classify(func, ln, lhs_of(ln))
                    sites.append((f, i, func, ctx))
        if sites:
            for f, i, func, ctx in sites:
                sev = {"key": "critical", "nonce": "critical", "aux": "high"}.get(ctx, "medium")
                if f.is_test():
                    sev = "low"
                out.append(Finding(
                    severity=sev, confidence="high", category="dependency", rule=f"DEP-{pkg.upper()}",
                    title=f"{pkg}@{','.join(bad)} risky API used for " + {"key": "key/mnemonic generation",
                                                                         "nonce": "signing"}.get(ctx, ctx + " purpose")
                          + (f" in {func}()" if func else ""),
                    file=f.rel, line=i, function=func, context=ctx, est_entropy_bits=bits,
                    evidence=short(f.line(i)), chain=[note, f"declared in: {', '.join(d['where'][:3])}"],
                    origin=f"dep:{pkg}@{bad[0]}"))
        else:
            out.append(Finding(
                severity="medium" if d["direct"] else "low", confidence="medium", category="dependency",
                rule=f"DEP-{pkg.upper()}", title=f"{pkg}@{','.join(bad)} present (risky API not called directly)",
                file=d["where"][0], line=0, context="neutral", est_entropy_bits=bits, evidence=note,
                origin=f"dep:{pkg}@{bad[0]}"))
    return out


# --------------------------------------------------------------------------- npm fetch + scan
def fetch_npm(deps, cache: Path, limit=40, log=print):
    """Download crypto-relevant direct npm deps (resolved version) into cache. Returns [(name, ver, dir)]."""
    got = []
    # every direct runtime dependency is a candidate (no package-name allow-list): crypto-looking names first,
    # then the rest; obvious tooling/UI packages last-resort skipped
    cands = [n for (eco, n), d in deps.items() if eco == "npm" and d["direct"] and (d["runtime"] or CRYPTO_PKG.search(n))
             and not NOT_CRYPTO.search(n)]
    names = sorted(cands, key=lambda n: (not CRYPTO_PKG.search(n), n))
    for name in names[:limit]:
        vers = deps[("npm", name)]["versions"]
        resolved = sorted((v for v in vers if re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", v)), key=_vt)
        if not resolved:
            continue
        ver = resolved[-1]
        d = cache / "npm" / f"{name.replace('/', '__')}@{ver}"
        if not (d / ".ok").exists():
            base = name.split("/")[-1]
            url = f"https://registry.npmjs.org/{name}/-/{base}-{ver}.tgz"
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "flawdisc"}), timeout=30) as r:
                    data = r.read(30_000_000)
                d.mkdir(parents=True, exist_ok=True)
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
                    for m in t.getmembers():
                        if not m.isfile() or ".." in m.name or m.name.startswith("/"):
                            continue
                        if not re.search(r"\.(?:[cm]?js|ts|json)$", m.name) or m.size > 3_000_000:
                            continue
                        dest = d / m.name
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(t.extractfile(m).read())
                (d / ".ok").write_text(url)
            except Exception as e:  # network/registry issues are not fatal
                log(f"  [deps] fetch {name}@{ver} failed: {e}")
                continue
        got.append((name, ver, d))
    return got


def _bindings(f: SrcFile, pkg):
    """Identifiers bound to a package import: default/namespace names and named imports."""
    txt = "\n".join(f.code)
    q = re.escape(pkg) + r"(?:/[^'\"]*)?"
    ns, named = set(), set()
    for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"]" + q + r"['\"]", txt):
        ns.add(m.group(1))
    for m in re.finditer(r"import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s*(?:,\s*\{([^}]*)\})?\s*from\s*['\"]" + q + r"['\"]", txt):
        ns.add(m.group(1))
        if m.group(2):
            named |= {x.split(" as ")[-1].strip() for x in m.group(2).split(",") if x.strip()}
    for m in re.finditer(r"(?:import|const|let|var)\s*\{([^}]*)\}\s*(?:from\s*|=\s*require\(\s*)['\"]" + q + r"['\"]", txt):
        named |= {re.split(r"\s+as\s+|:", x)[-1].strip() for x in m.group(1).split(",") if x.strip()}
    return ns, named


def link_dep_findings(dep_findings_by_pkg, src):
    """dep weak RNG functions -> app call sites in key/nonce context."""
    out = []
    for (pkg, ver), fnds in dep_findings_by_pkg.items():
        weak_funcs = {fd.function for fd in fnds if fd.function and fd.category in ("weak_rng", "weak_entropy")
                      and SEV_RANK[fd.severity] >= SEV_RANK["low"]}
        weak_funcs = {w for w in weak_funcs if len(w) > 2}
        if not weak_funcs:
            continue
        fn_alt = "|".join(map(re.escape, sorted(weak_funcs)))
        for f in src:
            if f.lang != "js" or not _imports_pkg(f, pkg):
                continue
            ns, named = _bindings(f, pkg)
            parts = []
            if ns:
                parts.append(r"(?<![\w$.])(?:" + "|".join(map(re.escape, ns)) + r")(?:\.[\w$]+)*\.(" + fn_alt + r")\s*\(")
            nm = [n for n in named if n in weak_funcs]
            if nm:
                parts.append(r"(?<![\w$.])(" + "|".join(map(re.escape, nm)) + r")\s*\(")
            if not parts:
                continue
            rx = re.compile("|".join(parts))
            for i, ln in enumerate(f.code, 1):
                m = rx.search(ln)
                if not m:
                    continue
                m_name = next(g for g in m.groups() if g)
                func = f.func_at(i)[0]
                ctx = classify(func, ln, lhs_of(ln))
                if ctx not in ("key", "nonce", "aux") or f.is_test():
                    continue
                src_fd = next(fd for fd in fnds if fd.function == m_name)
                out.append(Finding(
                    severity="critical" if ctx in ("key", "nonce") else "high", confidence="high",
                    category="dependency", rule="DEP-WEAK-FUNC-USED",
                    title=f"{pkg}@{ver} {m_name}() is backed by a weak RNG and is used for "
                          + ("key/mnemonic generation" if ctx == "key" else ctx) + (f" in {func}()" if func else ""),
                    file=f.rel, line=i, function=func, context=ctx, est_entropy_bits=src_fd.est_entropy_bits,
                    evidence=short(f.line(i)),
                    chain=[f"{pkg}@{ver}/{src_fd.file}:{src_fd.line} {src_fd.function}(): {src_fd.evidence}"],
                    origin=f"dep:{pkg}@{ver}"))
    return out
