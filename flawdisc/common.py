"""Shared data model, file walking, comment stripping, function index, context classification."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEV = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEV)}

LANG = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".vue": "js", ".svelte": "js",
    ".py": "python",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
    ".cs": "csharp",
    ".go": "go",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".m": "c", ".mm": "c",
    ".ino": "c", ".S": "c",
    ".swift": "swift",
    ".dart": "dart",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".hs": "haskell",
    ".sol": "solidity",
}
BUILD_FILES = re.compile(r"(?:^|/)(?:Makefile|makefile|GNUmakefile|[\w.-]+\.mk|CMakeLists\.txt|[\w.-]+\.cmake|"
                         r"configure\.ac|meson\.build|SConstruct|[\w.-]+\.gradle|[\w.-]+\.gradle\.kts|"
                         r"[\w.-]+\.pbxproj|[\w.-]+\.xcconfig|Kconfig|sdkconfig[\w.-]*|[\w.-]+_defconfig|"
                         r"platformio\.ini|build\.rs|binding\.gyp|webpack[\w.-]*\.js|metro\.config\.js)$")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".idea", ".gradle", "Pods",
             "dist", "out", ".next", "coverage", ".dart_tool", "DerivedData"}
MAX_FILE = 2_000_000

TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|testing|test_?data|fixtures?|mocks?|examples?|"
                       r"demos?|samples?|bench(?:marks?)?|docs?|simulator|unix)(?:/|$)|"
                       r"(?:[._-](?:test|spec|mock)s?\.\w+$)|(?:^|/)test_[^/]+$", re.I)
VENDOR_PATH = re.compile(r"(?:^|/)(?:third[_-]?party|ThirdParty|external|vendor|vendored|deps|lib|libs|"
                         r"submodules?|contrib)(?:/|$)", re.I)


@dataclass
class Finding:
    severity: str
    confidence: str          # high / medium / low
    category: str            # weak_rng | weak_entropy | nonce_reuse | compile_path | dependency | history
    rule: str
    title: str
    file: str
    line: int
    function: str = ""
    context: str = ""        # key | nonce | aux | neutral | nonsec | provider
    est_entropy_bits: str = ""
    evidence: str = ""
    chain: list = field(default_factory=list)
    origin: str = "repo"     # repo | vendored | dep:<name>@<ver>
    introduced_commit: str = ""
    introduced_date: str = ""
    fixed_upstream: str = ""

    def key(self):
        return (self.category, self.file, self.line)

    def to_dict(self):
        return asdict(self)


def bump(sev: str, delta: int) -> str:
    return SEV[max(0, min(len(SEV) - 1, SEV_RANK[sev] + delta))]


# --------------------------------------------------------------------------- files
class SrcFile:
    __slots__ = ("root", "path", "rel", "lang", "raw", "code", "_defs", "_cond")

    def __init__(self, root: Path, path: Path, lang: str, text: str):
        self.root, self.path, self.lang = root, path, lang
        self.rel = path.relative_to(root).as_posix()
        self.raw = text.splitlines()
        self.code = strip_comments(self.raw, lang)
        self._defs = None
        self._cond = None

    # 1-based helpers
    def line(self, n):
        return self.raw[n - 1] if 0 < n <= len(self.raw) else ""

    @property
    def defs(self):
        if self._defs is None:
            self._defs = index_functions(self)
        return self._defs

    def func_at(self, n):
        """Return (name, def_line) of the closest function definition at or above line n."""
        best = ("", 0)
        for ln, name in self.defs:
            if ln <= n:
                best = (name, ln)
            else:
                break
        if best[1] and n - best[1] > 400:
            return ("", 0)
        return best

    def body(self, def_line, cap=120):
        """Lines (1-based numbers) of a function body: until the next definition or cap."""
        nxt = len(self.raw) + 1
        for ln, _ in self.defs:
            if ln > def_line:
                nxt = ln
                break
        end = min(nxt, def_line + cap, len(self.raw) + 1)
        return range(def_line, end)

    @property
    def cond(self):
        """Per-line preprocessor condition stack (C-like languages)."""
        if self._cond is None:
            self._cond = preprocessor_conditions(self.code) if self.lang == "c" else []
        return self._cond

    def cond_at(self, n):
        c = self.cond
        return c[n - 1] if c and 0 < n <= len(c) else ()

    def is_test(self):
        return bool(TEST_PATH.search(self.rel))

    def is_vendored(self):
        return bool(VENDOR_PATH.search(self.rel))


def iter_files(root: Path, include_build=True):
    root = Path(root)
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in fns:
            p = Path(dp) / fn
            ext = p.suffix
            lang = LANG.get(ext) or LANG.get(ext.lower())
            rel = p.relative_to(root).as_posix()
            if not lang and not (include_build and BUILD_FILES.search(rel)):
                continue
            try:
                if p.is_symlink() and not p.resolve().is_relative_to(root.resolve()):
                    continue
                if p.stat().st_size > MAX_FILE:
                    continue
                text = p.read_text(errors="replace")
            except (OSError, ValueError):
                continue
            if "\x00" in text[:4096]:
                continue
            if lang and _minified(text):
                continue
            yield p, (lang or "build"), text


def _minified(text):
    lines = text.count("\n") + 1
    return len(text) > 20000 and len(text) / lines > 1000


def load_files(root: Path):
    src, build = [], []
    for p, lang, text in iter_files(root):
        f = SrcFile(root, p, lang if lang != "build" else "build", text)
        (build if lang == "build" else src).append(f)
    return src, build


# --------------------------------------------------------------------------- comments
_STR = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`')


def strip_comments(lines, lang):
    out, in_block = [], False
    hash_comment = lang in ("python", "ruby", "build")
    dash_comment = lang == "haskell"
    for ln in lines:
        s = ln
        if lang != "build" or True:
            if in_block:
                end = s.find("*/") if not dash_comment else s.find("-}")
                if end < 0:
                    out.append("")
                    continue
                s = " " * (end + 2) + s[end + 2:]
                in_block = False
            # remove strings temporarily so comment markers inside them are ignored
            masked = _STR.sub(lambda m: " " * len(m.group(0)), s)
            if dash_comment:
                i = masked.find("--")
                if i >= 0:
                    s, masked = s[:i], masked[:i]
                j = masked.find("{-")
                if j >= 0:
                    k = masked.find("-}", j + 2)
                    if k < 0:
                        s, in_block = s[:j], True
                    else:
                        s = s[:j] + " " * (k + 2 - j) + s[k + 2:]
            elif hash_comment:
                i = masked.find("#")
                if i >= 0 and not (lang == "build" and masked.lstrip().startswith(("#if", "#def", "#el", "#end", "#inc", "#und"))):
                    s = s[:i]
            else:
                # block comments (possibly several on one line)
                while True:
                    masked = _STR.sub(lambda m: " " * len(m.group(0)), s)
                    j = masked.find("/*")
                    i = masked.find("//")
                    if i >= 0 and (j < 0 or i < j):
                        s = s[:i]
                        break
                    if j < 0:
                        break
                    k = masked.find("*/", j + 2)
                    if k < 0:
                        s, in_block = s[:j], True
                        break
                    s = s[:j] + " " * (k + 2 - j) + s[k + 2:]
        out.append(s)
    return out


# --------------------------------------------------------------------------- function index
_KW = {"if", "for", "while", "switch", "catch", "return", "sizeof", "else", "do", "case", "function", "new",
       "typeof", "await", "defined", "elif", "with", "super", "this", "throw", "delete", "void", "yield",
       "constructor", "import", "require", "assert", "static_assert", "__attribute__", "MP_DEFINE_CONST_FUN_OBJ_0",
       "MP_DEFINE_CONST_FUN_OBJ_1"}
DEF_RX = {
    "js": [re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*[(<]"),
           re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?"
                      r"(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"),
           re.compile(r"^\s*(?:(?:public|private|protected|static|async|readonly|override|get|set)\s+)*"
                      r"\*?([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::\s*[^{;=]+)?\{\s*$"),
           re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?function\s*\*?\s*\("),
           re.compile(r"^\s*(?:(?:public|private|protected|static|readonly)\s+)*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
                      r"\([^)]*\)\s*(?::[^=]+)?=>")],
    "python": [re.compile(r"^\s*(?:async\s+)?def\s+(\w+)")],
    "c": [re.compile(r"^\s*(?:[A-Za-z_][\w*&:<>,]*\s+)*\**\s*([A-Za-z_][\w:~]*)\s*\([^;{}]*\)?\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$")],
    "java": [re.compile(r"^\s*(?:@\w+\s+)*(?:(?:public|private|protected|static|final|synchronized|native|abstract|"
                        r"override|suspend|internal|open|inline|operator)\s+)*(?:fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(\w+)|"
                        r"[\w<>\[\],.? ]+\s+(\w+))\s*\([^;]*$")],
    "csharp": [re.compile(r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|async|override|virtual|"
                          r"sealed|unsafe)\s+)+[\w<>\[\],.? ]+\s+(\w+)\s*\(")],
    "go": [re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*[\[(]")],
    "swift": [re.compile(r"^\s*(?:@\w+\s+)*(?:(?:public|private|fileprivate|internal|open|static|class|final|override|"
                         r"mutating)\s+)*func\s+(\w+)")],
    "dart": [re.compile(r"^\s*(?:(?:static|final|const|external|factory|Future|Stream|async)\s+)*"
                        r"(?:[\w<>?,\[\] ]+\s+)?(\w+)\s*\([^;]*\)\s*(?:async\*?\s*)?(?:\{|=>)")],
    "rust": [re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+(\w+)")],
    "php": [re.compile(r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?(\w+)")],
    "ruby": [re.compile(r"^\s*def\s+(?:self\.)?(\w+[?!]?)")],
    "haskell": [re.compile(r"^([a-z_][\w']*)\s*::")],
    "solidity": [re.compile(r"^\s*function\s+(\w+)")],
}


def index_functions(f: SrcFile):
    rxs = DEF_RX.get(f.lang, [])
    defs = []
    code = f.code
    for i, ln in enumerate(code, 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        for rx in rxs:
            m = rx.match(ln)
            if not m:
                continue
            name = next((g for g in m.groups() if g), "")
            if not name or name in _KW:
                continue
            if f.lang == "c":
                # require an opening brace on this or the next non-empty line; reject calls/prototypes
                if ln.rstrip().endswith(";") or "=" in ln.split("(")[0]:
                    continue
                if not ln.rstrip().endswith("{"):
                    nxt = next((code[j].strip() for j in range(i, min(i + 3, len(code))) if code[j].strip()), "")
                    if not nxt.startswith("{") and not ln.rstrip().endswith(")"):
                        continue
                    if not nxt.startswith("{") and not nxt.startswith(("const", "noexcept")):
                        # K&R / multiline arg list: accept only if a '{' follows soon
                        if not any(code[j].strip().startswith("{") for j in range(i, min(i + 6, len(code)))):
                            continue
                if ln.startswith((" ", "\t")) and not ln.rstrip().endswith("{"):
                    continue
            if f.lang == "js" and re.match(r"\s*(?:if|for|while|switch|catch|return|else)\b", ln):
                continue
            defs.append((i, name))
            break
    return defs


# --------------------------------------------------------------------------- preprocessor
_PP = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")


def preprocessor_conditions(code):
    """For each line, the tuple of active conditions, e.g. ('!defined(_WIN32)', 'MICROPY_HW_ENABLE_RNG==0')."""
    stack, out = [], []
    for ln in code:
        m = _PP.match(ln)
        if m:
            d, expr = m.group(1), m.group(2).strip()
            if d == "ifdef":
                stack.append([f"defined({expr.split()[0] if expr else ''})", []])
            elif d == "ifndef":
                stack.append([f"!defined({expr.split()[0] if expr else ''})", []])
            elif d == "if":
                stack.append([expr, []])
            elif d in ("elif", "else") and stack:
                cur, prev = stack[-1]
                prev = prev + [cur]
                neg = " && ".join(f"!({p})" for p in prev)
                stack[-1] = [(neg + (f" && ({expr})" if d == "elif" else "")), prev]
            elif d == "endif" and stack:
                stack.pop()
            out.append(tuple(c for c, _ in stack))
            continue
        out.append(tuple(c for c, _ in stack))
    return out


PLATFORM_COND = re.compile(r"\b(_WIN32|_WIN64|WIN32|__linux__|__APPLE__|__unix__|__FreeBSD__|__EMSCRIPTEN__|ESP_PLATFORM|"
                           r"ANDROID|__ANDROID__|SIMULATOR|UNIX|TARGET_OS_\w+|DEBUG|TEST\w*|FUZZ\w*|EMULATOR)\b")


# --------------------------------------------------------------------------- context classification
def words(text: str):
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    return [w.lower() for w in re.split(r"[^A-Za-z0-9]+", text) if w]


KEY_W = {"seed", "seeds", "mnemonic", "mnemonics", "entropy", "priv", "private", "privkey", "privatekey", "secret",
         "secrets", "xprv", "xpriv", "wif", "keypair", "passphrase", "keygen", "bip39", "bip32", "masterkey", "sk",
         "prv", "brainwallet", "extendedkey"}
KEY_COMBO = re.compile(r"(?:gen(?:erate)?|new|create|random|make|derive)[_ ]?(?:key|account|wallet|address)s?\b", re.I)
STRONG_KEY_W = {"seed", "seeds", "mnemonic", "mnemonics", "entropy", "priv", "private", "privkey", "privatekey", "xprv",
                "xpriv", "wif", "keypair", "keygen", "bip39", "bip32", "masterkey", "sk", "prv", "brainwallet",
                "extendedkey", "passphrase"}
NONCE_W = {"nonce", "nonces", "ephemeral", "sign", "signature", "schnorr", "ecdsa", "eddsa", "rfc6979", "musig"}
AUX_W = {"salt", "iv", "token", "password", "pwd", "passwd", "pin", "otp", "uuid", "session", "cookie", "auth",
         "csrf", "apikey", "aes", "cipher", "encrypt", "hmac", "mac", "challenge", "pairing", "secure"}
NONSEC_W = {"delay", "jitter", "timeout", "retry", "retries", "poll", "polling", "animation", "anim", "color", "colour",
            "bridge", "bridges", "node", "nodes", "peer", "peers", "server", "servers", "port", "ui", "toast",
            "backoff", "interval", "position", "x", "y", "width", "height", "opacity", "particle", "avatar",
            "placeholder", "shuffle", "sample", "lottery", "game", "dice", "test", "mock", "demo", "fake", "debug",
            "cache", "webbridges", "endpoint", "url", "host", "load", "balance", "loadbalance", "id", "ids", "key_id",
            "request", "requestid", "tick", "ticks", "min", "max", "between", "index", "idx", "pick", "element",
            "stagger", "wait", "fade", "image", "img", "animated", "spinner", "loader", "scroll", "layout"}
NOT_SIGN = {"design", "assign", "signal", "signin", "signup", "signout", "signed", "unsigned", "signum", "sign_in",
            "sign_up", "consign"}


def is_sign_function(name: str) -> bool:
    w = words(name)
    if not w:
        return False
    joined = "".join(w)
    if joined in NOT_SIGN or any(x in NOT_SIGN for x in w):
        return False
    if "sign" in w:
        i = w.index("sign")
        if i + 1 < len(w) and w[i + 1] in ("in", "up", "out", "ed", "al"):
            return False
        return True
    return any(x in ("schnorr", "rfc6979") for x in w) or joined in ("generatek", "deterministick", "getk", "nonce",
                                                                       "gennonce", "generatenonce", "noncegen")


def classify(func: str, line: str, lhs: str = "") -> str:
    """Return key | nonce | aux | nonsec | neutral for a code location."""
    lw = set(words(line)) | set(words(lhs))
    fw = set(words(func))
    if KEY_W & (lw | fw) or KEY_COMBO.search(func) or KEY_COMBO.search(lhs):
        if NONSEC_W & lw and not (KEY_W & lw):
            return "nonsec"
        return "key"
    if is_sign_function(func):
        return "nonce"
    if NONCE_W & lw:
        return "nonsec" if NONSEC_W & (lw | fw) else "nonce"
    if AUX_W & (lw | fw):
        return "aux"
    if NONSEC_W & (lw | fw):
        return "nonsec"
    return "neutral"


ASSIGN_LHS = re.compile(r"(?:\b(?:const|let|var|final|auto|val)\s+)?([A-Za-z_$][\w$.\[\]'\"]*)\s*(?::[^=]*)?(?:\+=|=(?!=))")


def strong_key(func: str, line: str, lhs: str = "") -> bool:
    w = set(words(func)) | set(words(line)) | set(words(lhs))
    return bool(w & STRONG_KEY_W) or bool(KEY_COMBO.search(func) or KEY_COMBO.search(lhs))


def lhs_of(line: str) -> str:
    m = ASSIGN_LHS.search(line)
    return m.group(1) if m else ""


def short(s: str, n=160) -> str:
    s = " ".join(s.strip().split())
    return s if len(s) <= n else s[: n - 1] + "…"
