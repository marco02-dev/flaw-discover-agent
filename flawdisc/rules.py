"""Pattern tables: weak RNG sources, time/ID seeding, PRNG signatures, RNG provider names, hash functions."""
import re

# (languages, regex, api label, entropy note)
WEAK_SOURCES = []


def _w(langs, rx, api, bits):
    WEAK_SOURCES.append((frozenset(langs.split()), re.compile(rx), api, bits))


_w("js", r"\bMath\.random\s*\(", "Math.random()", "engine PRNG (xorshift128+), state recoverable from outputs")
_w("js", r"\bcrypto\.pseudoRandomBytes\s*\(", "crypto.pseudoRandomBytes", "non-cryptographic")
_w("js", r"\bseedrandom\s*\(|new\s+Math\.seedrandom|\bnew\s+Chance\s*\(|\bMersenneTwister19937\b|"
         r"\bnew\s+MersenneTwister\s*\(|from\s+['\"]nanoid/non-secure['\"]", "userland PRNG library", "seedable PRNG")
_w("js", r"(?<![\w$])_\.random\s*\(|\blodash\.random\s*\(", "lodash _.random()", "Math.random-backed")
_w("python", r"(?<![\w.])random\.(?:random|randint|randrange|choice|choices|getrandbits|randbytes|sample|shuffle|uniform)\s*\(|"
             r"\brandom\.Random\s*\(", "random module", "MT19937, 19937-bit state recoverable from 624 outputs")
_w("python", r"\b(?:np|numpy)\.random\.(?!default_rng\(\s*secrets)\w+\s*\(", "numpy.random", "MT19937/PCG64 (non-cryptographic)")
_w("java", r"\bnew\s+(?:java\.util\.)?Random\s*\(", "java.util.Random", "48-bit LCG")
_w("java", r"\bThreadLocalRandom\.current\s*\(|\bSplittableRandom\b|\bMath\.random\s*\(", "ThreadLocalRandom/Math.random",
   "non-cryptographic PRNG")
_w("java", r"\bkotlin\.random\.Random\b|(?<![\w.])Random\.(?:Default\.)?next(?:Bytes|Int|Long)\s*\(|(?<![\w.])Random\(\s*\w",
   "kotlin.random.Random", "non-cryptographic PRNG (XorWow)")
_w("csharp", r"\bnew\s+(?:System\.)?Random\s*\(|\bRandom\.Shared\b", "System.Random", "non-cryptographic")
_w("c", r"(?<![\w.>])(?:std::)?(?:rand|random|drand48|lrand48|mrand48|erand48|nrand48|jrand48|rand_r)\s*\(\s*\)?",
   "rand()/random()", "LCG/additive feedback, typically 31-32 bit state")
_w("c", r"\bstd::(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine|ranlux\w+|knuth_b)\b|"
        r"(?<![\w:])(?:mt19937(?:_64)?|minstd_rand0?)\s+\w+\s*[({;]", "<random> engine", "MT19937/LCG; seeded with <=32 bits typically")
_w("c", r"\byasmarang\w*\s*\(|\bxorshift\w*\s*\(|\bxoroshiro\w*\s*\(|\bsplitmix\w*\s*\(", "software PRNG (yasmarang/xorshift)",
   "deterministic software PRNG")
_w("swift", r"\b(?:drand48|srand48|arc4random_stub|GKMersenneTwisterRandomSource|GKLinearCongruentialRandomSource|"
            r"GKARC4RandomSource)\b", "Swift non-crypto PRNG", "non-cryptographic")
_w("dart", r"(?<![\w.])Random\s*\(\s*(?:\w[^)]*)?\)", "dart:math Random()", "non-cryptographic (use Random.secure())")
_w("rust", r"\b(?:SmallRng|XorShiftRng|Pcg32|Pcg64(?:Mcg)?|StepRng|Lcg64Xsh32)\b|\bStdRng::seed_from_u64\s*\(|"
           r"\bseed_from_u64\s*\(", "rand SmallRng/seed_from_u64", "non-cryptographic or low-entropy seed")
_w("go", r"(?!x)x", "math/rand", "")  # handled alias-aware in entropy.py
_w("php", r"\b(?:rand|mt_rand|lcg_value|uniqid|str_shuffle|array_rand)\s*\(", "rand/mt_rand/uniqid", "MT19937/time-based")
_w("ruby", r"(?<![\w.:])(?:Kernel\.)?rand\s*[\(\s]\s*\d|\bRandom\.(?:new|rand)\b", "Kernel#rand", "MT19937")
_w("haskell", r"\b(?:randomIO|randomRIO|newStdGen|getStdGen|mkStdGen|randomRs?)\b", "System.Random", "non-cryptographic (SplitMix)")
_w("solidity", r"\bblock\.(?:timestamp|difficulty|prevrandao|number)\b.*\bkeccak256\b|\bkeccak256\s*\([^)]*block\.(?:timestamp|difficulty)",
   "on-chain block values", "public/miner-influenced")

TIME_SEED = re.compile(r"\btime\s*\(\s*(?:NULL|0|nullptr)?\s*\)|Date\.now|new\s+Date\(\)\.getTime|currentTimeMillis|nanoTime|"
                       r"getpid|time\.time|time\.Now\(\)|UnixNano|Instant\.now|DateTime\.(?:Now|UtcNow)|TickCount|"
                       r"microtime|performance\.now|gettimeofday|\bclock\s*\(|HAL_GetTick|SysTick|RTC->|millis\s*\(|"
                       r"micros\s*\(|UNIQUE_ID|UID_BASE|esp_timer_get_time|xTaskGetTickCount|GetTickCount|"
                       r"DateTime\.now\(\)|\bclock_gettime\b")
SEED_CALL = re.compile(r"\b(srand48|srandom|srand|mt_srand|seed_from_u64|setSeed|manual_seed|NewSource|rand\.Seed|"
                       r"random\.seed|Random\s*\(|mkStdGen|seed)\s*\(([^;]*)")
MT_SEEDED = re.compile(r"\bmt19937(?:_64)?\s+\w+\s*[({]\s*([^;]*)")

# names of functions that *provide* randomness to the rest of a codebase
PROVIDER_NAME = re.compile(r"^(?:_+)?(?:rng_?\w*|trng\w*|hw_?rng\w*|random_?(?:buffer|bytes|32|64|u32|u64|uniform|fill|get|"
                           r"word|number|init)\w*|get_?random\w*|gen_?random\w*|secure_?random\w*|random_?bytes\w*|"
                           r"fill_?random\w*|crypto_?random\w*|getRandom(?:Bytes|Values|Int|Number|Buffer|Words?|Data|U?Int\d+)?|getrandom|randombytes\w*|"
                           r"esp_random|sys_?rand\w*|os_?random\w*|platform_?random\w*|entropy_?\w*|random)$", re.I)

# software PRNG signatures used to decide a provider is NOT a hardware/OS CSPRNG
PRNG_SIGNATURE = re.compile(r"yasmarang|xorshift|xoroshiro|splitmix|\bLCG\b|linear congruential|1103515245|69069|"
                            r"6364136223846793005|0x5DEECE66D|25214903917|1664525|1013904223|mersenne|mt19937|"
                            r"pseudo[- ]?(?:random|rng)|\bprng\b|(?<![\w.>])(?:rand|random)\s*\(\s*\)|"
                            r"\bpad\s*=\s*\(pad\s*<<", re.I)
SECURE_SOURCE = re.compile(r"getRandomValues|randomBytes|randomFillSync|SecureRandom|Random\.secure|secrets\.|os\.urandom|"
                           r"crypto/rand|OsRng|getrandom\s*\(|/dev/u?random|BCryptGenRandom|CryptGenRandom|RtlGenRandom|"
                           r"SecRandomCopyBytes|arc4random|RAND_bytes|esp_fill_random|RNG->DR|TRNG|rng_get_or_fault|"
                           r"randombytes_buf|ThreadLocalRandom\.current\(\)\.nextBytes|crypto\.randomUUID|"
                           r"System\.Security\.Cryptography\.RandomNumberGenerator|RandomNumberGenerator\.(?:Create|Fill|GetBytes)")

# signing / nonce analysis
HASH_FN = re.compile(r"\b(sha(?:2|3)?_?(?:224|256|384|512)\w*|sha512h?|keccak\w*|blake2[bs]?\w*|blake3\w*|"
                     r"createHash|hash(?:Message|ToScalar|Bytes)?|digest|hmac\w*|ripemd\w*|poseidon\w*)\s*\(", re.I)
BASE_MULT = re.compile(r"(?:\bpublicKey|\bgetPublicKey|scalarmult_?base|scalarMultBase|ge_scalarmult_base|BASE\.multiply|"
                       r"\bG\.mul\w*|\bG\.multiply|\.BASE\b|point_?mul|multiplyBase|mulBase|basePoint|base_point|"
                       r"secp256k1_ecmult_gen|ecmult_gen|\.g\.mul|keyFromPrivate|ec_?mul_?base|scalar_?mult_?base|"
                       r"ed25519_?publickey|crypto_scalarmult_base|ProjectivePoint\.BASE|ExtendedPoint\.BASE|"
                       r"G\s*\*|\*\s*G\b|ED25519_BASEPOINT\w*|RISTRETTO_BASEPOINT\w*|&\s*G\b|mul_g|mulG|"
                       r"point_from_scalar|derive_?public)", re.I)
INVERT = re.compile(r"\b(?:invert|inverse|modInverse|invm|inv|mod_inv|modinv|ModInverse|invmod)\s*\(", re.I)
SECRET_TOK = {"secret", "priv", "private", "privkey", "privatekey", "sk", "seed", "prefix", "kr", "kl", "extended",
              "expanded", "key", "keys", "skey", "secretkey", "x", "d", "aux", "rand", "random", "entropy", "noncekey",
              "signingkey", "keypair", "kp", "scalar"}
MESSAGE_TOK = {"message", "msg", "m", "data", "tx", "payload", "body", "z", "e", "txhash", "sighash", "msghash",
               "challenge", "content", "preimage", "digest", "hash", "h1", "msg32", "sig_hash"}
PUBLIC_CALL = re.compile(r"(?:get_?)?public_?(?:key|point)?\w*\s*\([^()]*(?:\([^()]*\)[^()]*)*\)|\bpub\w*\b", re.I)
NONCE_NAME = re.compile(r"^(?:k|r|nonce\w*|kValue|k_?bytes|ephemeral\w*|rnd|r_?scalar|r_?bytes|kinv|k_?inv|secret_?nonce)$", re.I)
CONST_NONCE = re.compile(r"=\s*(?:\d+n?|0x[0-9a-fA-F]+n?|BigInt\(\s*\d+\s*\)|new\s+Uint8Array\(\s*\d+\s*\)|"
                         r"Buffer\.alloc\(\s*\d+\s*\)|bytes\(\s*\d+\s*\)|\[\s*0\s*\]\s*\*\s*\d+|b['\"]\\x00|"
                         r"\{\s*0\s*\})\s*;?\s*$")
