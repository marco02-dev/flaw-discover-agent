"""Weak RNG / weak entropy detection in source files, with one-hop call-site escalation."""
from __future__ import annotations

import re
from collections import defaultdict

from .common import Finding, SEV_RANK, bump, classify, lhs_of, short, PLATFORM_COND, words, strong_key
from .rules import WEAK_SOURCES, TIME_SEED, SEED_CALL, MT_SEEDED, PROVIDER_NAME

BASE_SEV = {"key": "critical", "nonce": "critical", "provider": "high", "aux": "medium", "neutral": "low", "nonsec": "info"}
CTX_DESC = {"key": "key/seed/mnemonic generation", "nonce": "signature nonce", "provider": "RNG provider used by other code",
            "aux": "auxiliary secret (password/salt/iv/token)", "neutral": "unclassified use", "nonsec": "non-security use"}
BITS = {"Math.random()": "<=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)",
        "rand()/random()": "~31-32 (LCG / small state)", "<random> engine": "<=32 (seeded from one 32-bit value)",
        "java.util.Random": "48 (LCG state)", "random module": "MT19937 (recoverable after 624 outputs)",
        "software PRNG (yasmarang/xorshift)": "<=32-64 (deterministic PRNG state)"}

GO_IMPORT = re.compile(r"""^\s*(?:import\s+)?(\w+\s+)?"math/rand(?:/v2)?"\s*$""")


def _go_alias(f):
    aliases = set()
    for ln in f.code[:200]:
        m = GO_IMPORT.match(ln)
        if m:
            aliases.add((m.group(1) or "rand").strip())
    return aliases


def analyze(files):
    findings: list[Finding] = []
    by_func = defaultdict(list)   # (lang, func) -> findings  (for escalation)
    # a project-local random.py shadows the stdlib module (e.g. MicroPython firmware wrapping a TRNG)
    py_shadow = any(f.lang == "python" and f.path.name == "random.py" and not f.is_test() for f in files)
    for f in files:
        go_alias = _go_alias(f) if f.lang == "go" else set()
        go_rx = (re.compile(r"\b(?:%s)\.(?:Read|Int\w*|Uint\w*|Float\w*|Perm|Shuffle|Seed|New|NewSource|N)\s*\("
                            % "|".join(map(re.escape, go_alias))) if go_alias else None)
        file_ctx_key = False
        local = []
        seen_fn = {}
        for i, ln in enumerate(f.code, 1):
            if not ln.strip() or len(ln) > 1000:      # minified / bundled line
                continue
            hits = []
            for langs, rx, api, bits in WEAK_SOURCES:
                if f.lang in langs and rx.search(ln):
                    hits.append((api, bits))
            if go_rx and go_rx.search(ln):
                hits.append(("math/rand", "non-cryptographic PRNG; often seeded with time (<=64 bits)"))
            if f.lang == "java" and re.search(r"SecureRandom\.getInstance\(\s*\"SHA1PRNG\"", ln):
                body = " ".join(f.code[i - 1:i + 6])
                if "setSeed" in body:
                    hits.append(("SHA1PRNG+setSeed", "deterministic when seeded before first use"))
            if py_shadow and f.lang == "python":
                hits = [h for h in hits if h[0] != "random module"]
            if not hits:
                continue
            api, bits = hits[0]
            func, dline = f.func_at(i)
            lhs = lhs_of(ln)
            ctx = classify(func, ln, lhs)
            if ctx in ("neutral", "aux") and func and PROVIDER_NAME.match(func):
                ctx = "provider"
            sev = BASE_SEV[ctx]
            if ctx == "key" and not strong_key(func, ln, lhs):
                sev = "high"        # generic secret/key, not wallet key material
            notes = []
            cond = [c for c in f.cond_at(i) if PLATFORM_COND.search(c)]
            if cond:
                notes.append("only when " + " && ".join(cond))
                sev = bump(sev, -1) if SEV_RANK[sev] > SEV_RANK["medium"] else sev
            if f.is_test():
                sev = min(bump(sev, -2), "low", key=lambda x: SEV_RANK[x])
                notes.append("test/sample/simulator path")
            dk = (f.rel, func, api)
            if func and dk in seen_fn:
                seen_fn[dk].evidence_extra.append(i)
                continue
            conf = "high" if ctx in ("key", "nonce") and (set(words(ln)) | set(words(lhs))) & _ctx_words(ctx) else "medium"
            fd = Finding(
                severity=sev, confidence=conf,
                category="weak_rng" if ctx != "key" else "weak_entropy",
                rule="WEAK-RNG-" + ctx.upper(),
                title=f"{api} used for {CTX_DESC[ctx]}" + (f" in {func}()" if func else ""),
                file=f.rel, line=i, function=func, context=ctx,
                est_entropy_bits=BITS.get(api, bits),
                evidence=short(f.line(i)) + (f"  [{'; '.join(notes)}]" if notes else ""),
                origin="vendored" if f.is_vendored() else "repo")
            fd.evidence_extra = []      # type: ignore[attr-defined]
            seen_fn[dk] = fd
            fd._platform = bool(cond)   # type: ignore[attr-defined]
            fd._test = f.is_test()      # type: ignore[attr-defined]
            fd._lang = f.lang           # type: ignore[attr-defined]
            local.append(fd)
            if ctx == "key":
                file_ctx_key = True
            if func:
                by_func[(f.lang, func)].append(fd)
        # time-seeded / 32-bit-seeded PRNGs
        for i, ln in enumerate(f.code, 1):
            m = SEED_CALL.search(ln) or MT_SEEDED.search(ln)
            if not m:
                continue
            arg = m.group(m.lastindex)
            rd = re.search(r"random_device|\brd\s*\(\s*\)", arg)
            if not (TIME_SEED.search(arg) or rd or re.fullmatch(r"\s*-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?\s*", arg)):
                continue
            func, _ = f.func_at(i)
            ctx = classify(func, ln, lhs_of(ln))
            kind = "time-seeded" if TIME_SEED.search(arg) else ("32-bit random_device seed" if rd else "constant-seeded")
            sev = "critical" if (file_ctx_key or ctx in ("key", "nonce")) else ("high" if kind == "constant-seeded" else "medium")
            cond = [c for c in f.cond_at(i) if PLATFORM_COND.search(c)]
            if cond:
                sev = bump(sev, -1)
            if f.is_test():
                sev = min(bump(sev, -2), "low", key=lambda x: SEV_RANK[x])
            local.append(Finding(
                severity=sev, confidence="high" if kind != "32-bit random_device seed" else "medium",
                category="weak_entropy", rule="SEED-" + kind.split()[0].upper().replace("-", ""),
                title=f"{kind} PRNG" + (f" in {func}()" if func else ""), file=f.rel, line=i, function=func,
                context=ctx, est_entropy_bits="~25-32 (time window)" if kind == "time-seeded" else "<=32",
                evidence=short(f.line(i)) + (f"  [only when {' && '.join(cond)}]" if cond else ""),
                origin="vendored" if f.is_vendored() else "repo"))
        for fd in local:
            extra = getattr(fd, "evidence_extra", [])
            if extra:
                fd.evidence += f"  [+{len(extra)} more in this function: lines {', '.join(map(str, extra[:6]))}]"
        findings += local
    _escalate(files, findings, by_func)
    return findings


def _ctx_words(ctx):
    from .common import KEY_W, NONCE_W
    return KEY_W if ctx == "key" else NONCE_W


def _escalate(files, findings, by_func):
    """If a weak-RNG function is called where key material / nonces are produced, escalate it."""
    cand = {k: v for k, v in by_func.items() if any(x.context in ("provider", "neutral", "aux") for x in v)}
    if not cand:
        return
    names = sorted({n for _, n in cand if len(n) > 2})
    if not names:
        return
    rx = re.compile(r"(?<![\w$])(" + "|".join(map(re.escape, names)) + r")\s*\(")
    seen = set()
    for f in files:
        for i, ln in enumerate(f.code, 1):
            for m in rx.finditer(ln):
                name = m.group(1)
                if (f.lang, name) not in cand:
                    continue
                caller, cl = f.func_at(i)
                if caller == name and cl == i:
                    continue
                if cl == i:     # this line is a definition
                    continue
                ctx = classify(caller, ln, lhs_of(ln))
                if ctx not in ("key", "nonce") or f.is_test():
                    continue
                strong = ctx == "nonce" or strong_key(caller, ln, lhs_of(ln))
                for fd in cand[(f.lang, name)]:
                    if fd.context not in ("provider", "neutral", "aux") or getattr(fd, "_test", False):
                        continue
                    k = (id(fd), f.rel)
                    if k in seen:
                        continue
                    seen.add(k)
                    cap = "medium" if getattr(fd, "_platform", False) else ("critical" if strong else "high")
                    if SEV_RANK[fd.severity] < SEV_RANK[cap]:
                        fd.severity = cap
                        fd.confidence = "medium"
                        fd.category = "weak_entropy"
                        fd.rule += "+CALLED-FOR-" + ctx.upper()
                    if len(fd.chain) < 5:
                        fd.chain.append(f"{name}() called by {caller or '<top>'}() at {f.rel}:{i} -> {short(ln, 100)}")
