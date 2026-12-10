"""Synthetic, language-diverse fixtures: each must (or must not) produce a finding. Guards against overfitting
the rules to the four reference incidents."""
from __future__ import annotations

import tempfile
from pathlib import Path

from . import buildcfg, deps, entropy, nonce
from .common import load_files

FIX = {
    # ---- positives
    "go/wallet/keygen.go": """package wallet
import (
    "math/rand"
    "time"
)
func NewPrivateKey() []byte {
    rand.Seed(time.Now().UnixNano())
    key := make([]byte, 32)
    rand.Read(key)
    return key
}
""",
    "py/mnemonic.py": """import random
def generate_mnemonic(words):
    entropy = random.getrandbits(128)
    return to_words(entropy, words)
""",
    "dart/lib/seed.dart": """import 'dart:math';
String generateSeedPhrase() {
  final rnd = Random();
  return List.generate(24, (_) => words[rnd.nextInt(2048)]).join(' ');
}
""",
    "cpp/src/entropy.cpp": """#include <random>
#include <ctime>
std::vector<uint8_t> new_seed_entropy() {
    std::mt19937 twister(time(nullptr));
    std::vector<uint8_t> entropy(32);
    for (auto& b : entropy) b = twister() & 0xff;
    return entropy;
}
""",
    "py/ecdsa_sign.py": """from hashlib import sha256
def ecdsa_sign(priv, z):
    k = int.from_bytes(sha256(priv.to_bytes(32, 'big')).digest(), 'big')
    R = point_mul(G, k)
    r = R.x % N
    s = (inverse(k, N) * (z + r * priv)) % N
    return r, s
""",
    "py/ed_sign.py": """def sign(msg, a, A):
    r = sha512_int(msg) % L
    R = scalarmult_base(r)
    h = sha512_int(R + A + msg) % L
    s = (r + h * a) % L
    return R, s
""",
    "fw/config/board.h": "#define USE_HW_RNG (0)\n",
    "fw/drivers/rng.c": """#include "board.h"
static uint32_t state = 1;
static uint32_t xorshift32(void) { state ^= state << 13; state ^= state >> 17; state ^= state << 5; return state; }
#if USE_HW_RNG
uint32_t random32(void) { return RNG->DR; }
#else
uint32_t random32(void)
{
    return xorshift32();
}
#endif
""",
    "fw/crypto/bip39_gen.c": """extern uint32_t random32(void);
void make_seed(uint8_t *seed) { for (int i = 0; i < 8; i++) ((uint32_t*)seed)[i] = random32(); }
""",
    "app/package.json": '{"dependencies": {"crypto-js": "^3.1.9-1"}}',
    "app/src/wallet.js": """const CryptoJS = require("crypto-js");
export function createMnemonicEntropy() {
  return CryptoJS.lib.WordArray.random(16);
}
""",
    # ---- negatives (must stay quiet)
    "ok/js/seed.js": """export function generateSeed() {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return buf;
}
export function pollDelay() { return 1000 + Math.random() * 500; }
""",
    "ok/py/ed25519_ok.py": """def sign(msg, prefix, a, A):
    r = sha512_int(prefix + msg) % L
    R = scalarmult_base(r)
    h = sha512_int(R + A + msg) % L
    s = (r + h * a) % L
    return R, s
""",
}

EXPECT = [  # (file contains, rule prefix, min severity) ; severity None = must be absent at >= medium
    ("go/wallet/keygen.go", "WEAK-RNG-KEY", "critical"),
    ("go/wallet/keygen.go", "SEED-TIMESEEDED", "critical"),
    ("py/mnemonic.py", "WEAK-RNG-KEY", "critical"),
    ("dart/lib/seed.dart", "WEAK-RNG-KEY", "critical"),
    ("cpp/src/entropy.cpp", "SEED-TIMESEEDED", "critical"),
    ("py/ecdsa_sign.py", "NONCE-MESSAGE-INDEPENDENT", "critical"),
    ("py/ed_sign.py", "NONCE-PUBLIC-INPUT", "critical"),
    ("fw/drivers/rng.c", "BUILD-SWPRNG-ACTIVE", "critical"),
    ("app/src/wallet.js", "DEP-CRYPTO-JS", "critical"),
    ("ok/js/seed.js", "", None),
    ("ok/py/ed25519_ok.py", "", None),
]
ORDER = ["info", "low", "medium", "high", "critical"]


def run_selftest():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, txt in FIX.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt)
        src, build = load_files(root)
        fs = entropy.analyze(src) + nonce.analyze(src) + buildcfg.analyze(src, build)[0]
        app = root / "app"
        asrc, _ = load_files(app)
        for f in deps.advisory_findings(deps.parse_manifests(app), asrc):
            f.file = "app/" + f.file
            fs.append(f)
    ok = True
    for path, rule, sev in EXPECT:
        hits = [f for f in fs if path in f.file and (not rule or f.rule.startswith(rule) or rule in f.rule)]
        if sev is None:
            bad = [f for f in hits if ORDER.index(f.severity) >= ORDER.index("medium")]
            res = not bad
            detail = ", ".join(f"{f.rule}:{f.severity}" for f in bad) or "quiet"
        else:
            res = any(ORDER.index(f.severity) >= ORDER.index(sev) for f in hits)
            detail = ", ".join(f"{f.rule}:{f.severity}" for f in hits) or "no finding"
        ok &= res
        print(f"{'PASS' if res else 'FAIL'}  {path:<26} {rule or '(no medium+ findings)':<28} -> {detail}")
    print("selftest:", "OK" if ok else "FAILED")
    return 0 if ok else 1
