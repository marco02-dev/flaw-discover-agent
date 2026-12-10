"""Compile-path analysis: which RNG implementation is actually linked under the project's build configuration.

Rules
  BUILD-SWPRNG-ACTIVE    an exported RNG provider symbol is implemented by a software PRNG in a preprocessor
                         branch that the project's configuration selects (e.g. HW_RNG=0 -> pseudo-RNG fallback)
  BUILD-GUARD-DEFEATED   a macro configured to 0 is tested with #ifdef/#ifndef/defined(): the presence test passes
                         although the feature is disabled (a "require HW RNG" #error never fires)
  BUILD-INSECURE-RNG     an RNG flagged "not for production"/insecure is selected by a project build flag
  BUILD-ANDROID-PRNG     minSdk < 19 (pre-4.4 SecureRandom seeding bug) and SecureRandom used for keys w/o PRNGFixes
"""
from __future__ import annotations

import re
from collections import defaultdict

from .common import Finding, classify, short, words
from .rules import PROVIDER_NAME, PRNG_SIGNATURE, SECURE_SOURCE, TIME_SEED

RNG_MACRO = re.compile(r"(?<![A-Za-z0-9])(?:RNG|TRNG|HWRNG|RAND|RANDOM|ENTROPY|URANDOM|DRBG)(?![A-Za-z0-9])|"
                       r"(?<=_)(?:RNG|TRNG|HWRNG|RAND|RANDOM|ENTROPY|URANDOM|DRBG)(?![A-Za-z0-9])|NO_PLATFORM_ENTROPY|"
                       r"ENTROPY_HARDWARE_ALT|TEST_NULL_ENTROPY|RAND_PLATFORM_INDEPENDENT|INSECURE", re.I)
C_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)(?:\s+(.*?))?\s*$")
MK_ASSIGN = re.compile(r"^\s*(?:export\s+)?(\w+)\s*[:?+]?=\s*(\S.*?)\s*$")
D_FLAG = re.compile(r"-D\s*(\w+)(?:=(\S+))?")
CMAKE_SET = re.compile(r"\b(?:set|option)\s*\(\s*(\w+)\s+(?:\"[^\"]*\"\s+)?(\w+)", re.I)
KCONFIG = re.compile(r"^\s*(CONFIG_\w+)\s*=\s*(\S+)")
FALSY = {"0", "(0)", "false", "off", "no", "n", "0u", "(0u)"}
TRUTHY = {"1", "(1)", "true", "on", "yes", "y"}


def _norm(v):
    v = (v or "1").strip().strip('"').strip()
    v = re.sub(r"\s*(?://|/\*).*$", "", v).strip()
    return v or "1"


def collect_macros(src, build):
    """name -> list of (value, file, line, is_project, is_default)"""
    defs = defaultdict(list)
    for f in src:
        if f.lang != "c":
            continue
        for i, ln in enumerate(f.code, 1):
            m = C_DEFINE.match(ln)
            if not m or "(" in m.group(1):
                continue
            name = m.group(1)
            if not RNG_MACRO.search(name) and not name.startswith(("MICROPY_PY_", "ESP_", "CONFIG_")):
                continue
            cond = f.cond_at(i)
            is_default = any(c == f"!defined({name})" for c in cond)
            defs[name].append((_norm(m.group(2)), f.rel, i, not f.is_vendored(), is_default))
    for f in build:
        for i, ln in enumerate(f.code, 1):
            for rx in (KCONFIG, MK_ASSIGN):
                m = rx.match(ln)
                if m and RNG_MACRO.search(m.group(1)):
                    defs[m.group(1)].append((_norm(m.group(2)), f.rel, i, not f.is_vendored(), False))
            for m in D_FLAG.finditer(ln):
                if RNG_MACRO.search(m.group(1)):
                    defs[m.group(1)].append((_norm(m.group(2)), f.rel, i, not f.is_vendored(), False))
            for m in CMAKE_SET.finditer(ln):
                if RNG_MACRO.search(m.group(1)):
                    defs[m.group(1)].append((_norm(m.group(2)), f.rel, i, not f.is_vendored(), False))
    return defs


def effective(defs):
    """Pick the configuration the project actually builds with: project (non-vendored) definitions win over
    vendored ones, explicit definitions win over #ifndef defaults."""
    eff = {}
    for name, lst in defs.items():
        for pick in (lambda d: d[3] and not d[4], lambda d: d[3], lambda d: not d[4], lambda d: True):
            cands = [d for d in lst if pick(d)]
            if cands:
                vals = {c[0].lower() for c in cands}
                eff[name] = (vals, cands)
                break
    return eff


def _eval_cond(conds, eff, all_defined):
    """Evaluate a tuple of C preprocessor conditions. Returns True/False/None(unknown)."""
    if not conds:
        return True
    results = []
    for unknown in (0, 1):
        try:
            ok = True
            for c in conds:
                ok = ok and bool(_eval_expr(c, eff, all_defined, unknown))
            results.append(ok)
        except Exception:
            return None
    return results[0] if results[0] == results[1] else None


def _eval_expr(expr, eff, all_defined, unknown):
    e = re.sub(r"defined\s*\(\s*(\w+)\s*\)|defined\s+(\w+)",
               lambda m: "1" if (m.group(1) or m.group(2)) in all_defined else str(unknown), expr)

    def ident(m):
        name = m.group(0)
        if name in ("and", "or", "not"):
            return name
        if name in eff:
            vals = eff[name][0]
            if len(vals) == 1:
                v = next(iter(vals)).strip("()").rstrip("uUlL")
                if v in FALSY:
                    return "0"
                if v in TRUTHY:
                    return "1"
                if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", v):
                    return str(int(v, 0))
        return str(unknown)

    e = e.replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e)
    e = re.sub(r"\b(\d+)[uUlL]+\b", r"\1", e)
    e = re.sub(r"\b[A-Za-z_]\w*\b", ident, e)
    return eval(e, {"__builtins__": {}}, {})


def _body_text(f, dline):
    return "\n".join(f.code[n - 1] for n in f.body(dline, cap=60) if n - 1 < len(f.code))


def analyze(src, build):
    out = []
    defs = collect_macros(src, build)
    eff = effective(defs)
    all_defined = set(defs)
    cfiles = [f for f in src if f.lang == "c"]
    falsy_project = {n: v for n, v in eff.items()
                     if v[0] and v[0] <= FALSY and any(c[3] for c in v[1]) and RNG_MACRO.search(n)}

    # ---- BUILD-GUARD-DEFEATED
    for f in cfiles:
        for i, ln in enumerate(f.code, 1):
            m = re.match(r"^\s*#\s*(ifndef|ifdef)\s+(\w+)|^\s*#\s*(?:el)?if\b.*\bdefined\s*\(?\s*(\w+)", ln)
            if not m:
                continue
            name = m.group(2) or m.group(3)
            if name not in falsy_project:
                continue
            nxt = " ".join(f.code[i:i + 3])
            if re.match(rf"^\s*#\s*define\s+{name}\b", nxt.strip()):
                continue        # the usual  #ifndef X / #define X default  idiom
            cfg = falsy_project[name][1][0]
            is_req = m.group(1) == "ifndef" and re.search(r"#\s*error", nxt)
            rng_use = re.search(r"extern\s+[\w\s*]+\b\w*(?:rng|rand|random|trng)\w*\s*\(|CHIP_TRNG|TRNG|rng_get", "\n".join(f.code))
            sev = "critical" if is_req and rng_use else ("high" if rng_use else "medium")
            out.append(Finding(
                severity=sev, confidence="high" if is_req else "medium", category="compile_path",
                rule="BUILD-GUARD-DEFEATED",
                title=(f"`#{m.group(1) or 'if defined'} {name}` passes although project sets {name}={cfg[0]}"
                       + (" - the 'require hardware RNG' #error never fires" if is_req else "")),
                file=f.rel, line=i, function=f.func_at(i)[0], context="provider",
                est_entropy_bits="", evidence=short(ln + " | " + nxt, 200),
                chain=[f"configured: {cfg[1]}:{cfg[2]}  #define {name} {cfg[0]}",
                       "presence tests (#ifdef/#ifndef/defined) are true for a macro defined as 0; use `#if !NAME`"],
                origin="vendored" if f.is_vendored() else "repo"))

    # ---- BUILD-SWPRNG-ACTIVE
    hw_static = []
    for f in cfiles:
        for dline, name in f.defs:
            head = f.code[dline - 1]
            body = _body_text(f, dline)
            if re.search(r"\b(?:static|STATIC)\b", head) and re.search(r"rng|trng|random", name, re.I) and \
                    SECURE_SOURCE.search(body) and not PRNG_SIGNATURE.search(body):
                hw_static.append((name, f.rel, dline))
    statics_by_file = {}
    for f in cfiles:
        statics_by_file[f.rel] = {name: _body_text(f, dl) for dl, name in f.defs}
    for f in cfiles:
        for dline, name in f.defs:
            if not PROVIDER_NAME.match(name):
                continue
            head = f.code[dline - 1]
            if re.search(r"\b(?:static|STATIC)\b", head):
                continue
            body = _body_text(f, dline)
            if SECURE_SOURCE.search(body) and not PRNG_SIGNATURE.search(body):
                continue
            prng_evidence, seed_text = None, body
            if PRNG_SIGNATURE.search(body):
                prng_evidence = PRNG_SIGNATURE.search(body).group(0)
            else:
                for callee in re.findall(r"\b(\w+)\s*\(", body):
                    cb = statics_by_file[f.rel].get(callee)
                    if callee != name and cb and (PRNG_SIGNATURE.search(cb) or PRNG_SIGNATURE.search(callee)):
                        prng_evidence = f"{callee}() -> " + (PRNG_SIGNATURE.search(callee) or PRNG_SIGNATURE.search(cb)).group(0)
                        seed_text = cb
                        break
            if not prng_evidence:
                continue
            for callee in re.findall(r"\b(\w+)\s*\(", body):      # include callee bodies for seeding analysis
                cb = statics_by_file[f.rel].get(callee)
                if cb and callee != name:
                    seed_text += "\n" + cb
            conds = f.cond_at(dline)
            rng_conds = [c for c in conds if RNG_MACRO.search(c)]
            if not rng_conds:
                continue                       # unconditional PRNG providers are handled by the entropy analyzer
            active = _eval_cond(tuple(rng_conds), eff, all_defined)
            if active is False:
                continue
            used_macros = sorted({n for c in rng_conds for n in re.findall(r"\b[A-Z_][A-Z0-9_]{3,}\b", c) if n in eff})
            cfg_ev = []
            for n in used_macros:
                v = eff[n][1][0]
                cfg_ev.append(f"configured: {v[1]}:{v[2]}  {n} = {v[0]}")
            consumers = _consumers(cfiles, name, f.rel)
            seeded = TIME_SEED.findall(seed_text)
            bits = ("~32-40 (state seeded from " + ", ".join(sorted(set(seeded))[:4]) + ")") if seeded else "deterministic PRNG"
            listed, referenced, bev = _in_build(f, build)
            in_build = listed or referenced or not build
            sev = "critical" if active and consumers and in_build else ("high" if active else "medium")
            if f.is_vendored() and build and not referenced and not listed:
                sev = "medium"          # e.g. a port of a vendored SDK the project never builds
            chain = cfg_ev + [f"branch: #if {' && '.join(rng_conds)} -> {'ACTIVE' if active else 'unknown'}",
                              f"{name}() implemented by software PRNG ({prng_evidence})"] + bev
            chain += [f"consumer: {c}" for c in consumers[:3]]
            for hn, hf, hl in hw_static[:2]:
                chain.append(f"hardware RNG reader {hn}() at {hf}:{hl} is static -> cannot satisfy extern {name}()")
            ks = _key_sites(src)
            chain += [f"key generation site: {k}" for k in ks[:2]]
            out.append(Finding(
                severity=sev, confidence="high" if active and listed and referenced else ("medium" if active else "low"),
                category="compile_path", rule="BUILD-SWPRNG-ACTIVE",
                title=f"exported RNG symbol {name}() resolves to a software PRNG under the project build configuration",
                file=f.rel, line=dline, function=name, context="provider", est_entropy_bits=bits,
                evidence=short(head), chain=chain, origin="vendored" if f.is_vendored() else "repo"))

    # ---- BUILD-INSECURE-RNG
    for f in cfiles:
        txt = "\n".join(f.raw)
        if not re.search(r"NOT SUITABLE FOR PRODUCTION|insecure (?:random|rng)|do not use (?:this )?in production", txt, re.I):
            continue
        for i, ln in enumerate(f.raw, 1):
            if re.search(r"NOT SUITABLE FOR PRODUCTION|insecure (?:random|rng)|do not use (?:this )?in production", ln, re.I):
                conds = f.cond_at(i)
                macros = {n for c in conds for n in re.findall(r"\b[A-Z_][A-Z0-9_]{3,}\b", c)}
                proj = [n for n in macros if n in eff and any(c[3] for c in eff[n][1])]
                if proj and _eval_cond(conds, eff, all_defined):
                    v = eff[proj[0]][1][0]
                    out.append(Finding(severity="critical", confidence="high", category="compile_path",
                                       rule="BUILD-INSECURE-RNG", title=f"insecure RNG selected by project flag {proj[0]}",
                                       file=f.rel, line=i, evidence=short(ln), context="provider",
                                       chain=[f"configured: {v[1]}:{v[2]} {proj[0]}={v[0]}"],
                                       origin="vendored" if f.is_vendored() else "repo"))
                break

    # ---- BUILD-ANDROID-PRNG
    min_sdk = None
    for f in build:
        if f.rel.endswith((".gradle", ".gradle.kts")):
            for i, ln in enumerate(f.code, 1):
                m = re.search(r"minSdk(?:Version)?\s*[=:]?\s*(\d+)", ln)
                if m:
                    v = int(m.group(1))
                    if min_sdk is None or v < min_sdk[0]:
                        min_sdk = (v, f.rel, i)
    if min_sdk and min_sdk[0] < 19:
        jfiles = [f for f in src if f.lang == "java"]
        if not any("PRNGFixes" in "\n".join(f.raw) or "LinuxPRNGSecureRandom" in "\n".join(f.raw) for f in jfiles):
            for f in jfiles:
                for i, ln in enumerate(f.code, 1):
                    if "new SecureRandom" in ln or "SecureRandom.getInstance" in ln:
                        func = f.func_at(i)[0]
                        if classify(func, ln) == "key":
                            out.append(Finding(
                                severity="medium", confidence="medium", category="compile_path",
                                rule="BUILD-ANDROID-PRNG",
                                title=f"SecureRandom key generation with minSdk {min_sdk[0]} (<19) and no PRNGFixes",
                                file=f.rel, line=i, function=func, context="key",
                                est_entropy_bits="weak on Android <=4.3 (CVE-2013-7372)", evidence=short(ln),
                                chain=[f"configured: {min_sdk[1]}:{min_sdk[2]} minSdk={min_sdk[0]}"]))
    return out, eff


def _in_build(f, build):
    """Evidence that f is compiled: (a) a build file lists its basename as a source, (b) the project's own
    (non-vendored) build files point at its directory. Returns (listed, referenced, evidence)."""
    base = f.path.name
    d = f.rel.rsplit("/", 1)[0] if "/" in f.rel else ""
    listed = referenced = None
    for b in build:
        bdir = b.rel.rsplit("/", 1)[0] if "/" in b.rel else ""
        if listed is None and (bdir == d or d.startswith(bdir + "/") or not bdir):
            for i, ln in enumerate(b.code, 1):
                if re.search(r"(?<![\w/.-])" + re.escape(base) + r"\b", ln) or re.search(re.escape(f.rel.split("/", 1)[-1]), ln):
                    listed = f"{b.rel}:{i} {short(ln, 60)}"
                    break
    tail = "/".join(d.split("/")[-2:]) if d else ""
    if tail:
        for b in build:
            if b.is_vendored():
                continue
            for i, ln in enumerate(b.code, 1):
                if tail in ln:
                    referenced = f"{b.rel}:{i} {short(ln, 60)}"
                    break
            if referenced:
                break
    ev = []
    if listed:
        ev.append(f"compiled: {base} listed in {listed}")
    if referenced:
        ev.append(f"selected by project build: {referenced}")
    return bool(listed), bool(referenced), ev


def _consumers(cfiles, name, own):
    res = []
    rx_ext = re.compile(r"extern\s+[\w\s*]+\b" + re.escape(name) + r"\s*\(")
    rx_def = re.compile(r"#\s*define\s+\w+\s*\([^)]*\)\s+" + re.escape(name) + r"\s*\(")
    for f in cfiles:
        if f.rel == own:
            continue
        txt = "\n".join(f.code)
        if name + "(" not in txt.replace(" (", "("):
            continue
        for i, ln in enumerate(f.code, 1):
            if rx_ext.search(ln) or rx_def.search(ln):
                score = sum(w in ("ngu", "seed", "bip39", "key", "crypto", "random", "ecdsa", "secp256k1", "wallet")
                            for w in words(f.rel))
                res.append((score, f"{f.rel}:{i} {short(ln, 80)}"))
    res.sort(key=lambda x: -x[0])
    return [r for _, r in res]


_KEYSITE = re.compile(r"\brandom\w*[.(]", re.I)


def _key_sites(src):
    out = []
    for f in src:
        if f.lang == "c" or f.is_test():
            continue
        for dline, name in f.defs:
            if classify(name, "") != "key":
                continue
            for n in f.body(dline, cap=15):
                ln = f.code[n - 1] if n - 1 < len(f.code) else ""
                if _KEYSITE.search(ln) and not SECURE_SOURCE.search(ln):
                    out.append(f"{f.rel}:{n} {name}(): {short(ln, 80)}")
                    break
        if len(out) >= 3:
            break
    return out
