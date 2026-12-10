"""Signature-nonce analysis: nonces derived only from public data, nonces independent of the message
(reuse across signatures), constant nonces and time/counter nonces inside signing functions."""
from __future__ import annotations

import re

from .common import Finding, bump, is_sign_function, short, words
from .rules import (HASH_FN, BASE_MULT, INVERT, SECRET_TOK, MESSAGE_TOK, PUBLIC_CALL, NONCE_NAME, CONST_NONCE,
                    TIME_SEED)

ASSIGN = re.compile(r"^\s*(?:(?:const|let|var|final|auto|val|mut|uint8_t|unsigned\s+char|bignum256|BigInteger|"
                    r"[A-Za-z_][\w:<>]*)\s+)*\*?\s*(?:let\s+)?(?:mut\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]+)?(?:=(?!=)|:=|<-)\s*(.+)$")
CALL_OUT = re.compile(r"\b(sha(?:2|3)?_?(?:256|512)\w*|keccak\w*|blake2[bs]?\w*|hmac\w*)\s*\((.*)\)\s*;")


def _arg_tokens(expr: str):
    expr = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", " ", expr)   # string literals
    expr = PUBLIC_CALL.sub(" ", expr)            # material derived to a public key is public
    expr = re.sub(r"[A-Za-z_$][\w$]*\s*\(", "(", expr)   # call / method names are not inputs
    return set(words(expr))


def _uses(var, text):
    return re.search(r"(?<![\w$.])" + re.escape(var) + r"(?![\w$])", text) is not None


def analyze(files):
    out = []
    for f in files:
        if f.lang in ("build", "solidity"):
            continue
        for dline, fname in f.defs:
            if not is_sign_function(fname):
                continue
            body = list(f.body(dline, cap=90))
            lines = [(n, f.code[n - 1]) for n in body if n - 1 < len(f.code)]
            text_all = "\n".join(l for _, l in lines)
            if not BASE_MULT.search(text_all) and not INVERT.search(text_all) and not re.search(r"\bnonce\b|\bk\b", text_all, re.I):
                continue
            for idx, (n, ln) in enumerate(lines):
                var, expr = None, None
                m = ASSIGN.match(ln)
                if m and HASH_FN.search(m.group(2)):
                    var, expr = m.group(1), m.group(2)
                else:
                    c = CALL_OUT.search(ln)
                    if c and f.lang == "c":
                        args = [a.strip() for a in _split_args(c.group(2))]
                        if len(args) >= 2:
                            var, expr = re.sub(r"[&*\s]", "", args[-1]), ", ".join(args[:-1])
                if var and expr:
                    _check_hash_nonce(f, fname, n, var, expr, lines[idx + 1:], out)
                # constant / time-derived nonce
                if m and NONCE_NAME.match(m.group(1)):
                    rhs = m.group(2)
                    if CONST_NONCE.search(ln) and _used_as_nonce(m.group(1), lines[idx + 1:]):
                        out.append(_mk(f, fname, n, "high", "high", "NONCE-CONSTANT",
                                       f"constant nonce '{m.group(1)}' in {fname}()", "0 (same nonce every signature)"))
                    elif TIME_SEED.search(rhs):
                        out.append(_mk(f, fname, n, "critical", "medium", "NONCE-TIME",
                                       f"nonce '{m.group(1)}' derived from clock/counter in {fname}()", "~25-40 (time window)"))
    return out


def _split_args(s):
    depth, cur, out = 0, "", []
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _derived(var, rest):
    """var plus one hop of variables assigned from expressions that use it (e.g. r = scalar(h))."""
    names = {var}
    for _, ln in rest[:25]:
        m = ASSIGN.match(ln)
        if m and any(_uses(v, m.group(2)) for v in names) and not HASH_FN.search(m.group(2)):
            names.add(m.group(1))
    return names


def _used_as_nonce(var, rest):
    names = _derived(var, rest)
    base = additive = inverted = False
    for _, ln in rest[:40]:
        for v in names:
            if not _uses(v, ln):
                continue
            if BASE_MULT.search(ln):
                base = True
            if INVERT.search(ln) and re.search(INVERT.pattern + r"[^)]*\b" + re.escape(v) + r"\b", ln, re.I):
                inverted = True
            # additive (not multiplied) term:  v + ...  or ... + v   (also scalar(v) + ...)
            if re.search(r"(?<![\w$.*])(?:\w+\()?" + re.escape(v) + r"\)?\s*[+\-](?![+\-=])", ln) or \
               re.search(r"[+\-]\s*(?:\w+\()?" + re.escape(v) + r"(?![\w$])\)?(?!\s*\*)", ln):
                additive = True
    return base, (additive or inverted)


def _check_hash_nonce(f, fname, n, var, expr, rest, out):
    named = bool(NONCE_NAME.match(var))
    base, add_or_inv = _used_as_nonce(var, rest)
    if not (base and add_or_inv) and not (named and (base or add_or_inv)):
        return
    toks = _arg_tokens(expr)
    has_secret = bool(toks & SECRET_TOK)
    has_msg = bool(toks & MESSAGE_TOK)
    if not has_secret:
        out.append(_mk(f, fname, n, "critical", "high" if base and add_or_inv else "medium", "NONCE-PUBLIC-INPUT",
                       f"signature nonce '{var}' = hash of public data only (no secret key/prefix) in {fname}()",
                       "0 (nonce is computable by anyone: private key recoverable from ONE signature)",
                       chain=[f"hash inputs: {short(expr, 120)}", "nonce is base-multiplied (R) and added into s"]))
    elif has_secret and not has_msg and not (toks & {"aux", "rand", "random", "entropy", "counter"}):
        out.append(_mk(f, fname, n, "critical", "medium", "NONCE-MESSAGE-INDEPENDENT",
                       f"signature nonce '{var}' depends only on the key, not the message, in {fname}()",
                       "0 (same nonce for every message: key recoverable from two signatures)",
                       chain=[f"hash inputs: {short(expr, 120)}"]))


def _mk(f, fname, n, sev, conf, rule, title, bits, chain=None):
    if f.is_test():
        sev = bump(sev, -2)
    return Finding(severity=sev, confidence=conf, category="nonce_reuse", rule=rule, title=title, file=f.rel, line=n,
                   function=fname, context="nonce", est_entropy_bits=bits, evidence=short(f.line(n)),
                   chain=chain or [], origin="vendored" if f.is_vendored() else "repo")
