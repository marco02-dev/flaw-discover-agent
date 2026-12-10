# flawdisc report: RRWallet

- target: `https://github.com/tinyhill666/RRWallet/tree/a126f8c3c97c60b3ce2a559626219a835393e467`
- scanned commit: `a126f8c3c97c` (2020-02-13T06:52:15+08:00)
- stars: 1, tags: 0, releases: 0
- repo age: 2491 days, last commit: 2491 days ago
- files scanned: 453, history commits examined: 1
- findings: critical 1, high 6, medium 3, low 4, info 2

## [CRITICAL] crypto-js@3.1.9-1 random() is backed by a weak RNG and is used for key/mnemonic generation in generateRandomMnemonic()
- rule `DEP-WEAK-FUNC-USED` | category `dependency` | confidence high | origin dep:crypto-js@3.1.9-1
- location: `src/module/wallet/account/HDAccount.js:441` in `generateRandomMnemonic()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `const randomBytes = CryptoJS.lib.WordArray.random(byteLength);`
  - crypto-js@3.1.9-1/[crypto-js@3.1.9-1]/package/crypto-js.js:318 random(): return result * (Math.random() > .5 ? 1 : -1);  [+1 more in this function: lines 323]

## [HIGH] dependency crypto-js@3.1.9-1: Math.random() used for RNG provider used by other code in random()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin dep:crypto-js@3.1.9-1
- location: `[crypto-js@3.1.9-1]/package/core.js:318` in `random()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `return result * (Math.random() > .5 ? 1 : -1);  [+1 more in this function: lines 323]`

## [HIGH] dependency crypto-js@3.1.9-1: Math.random() used for RNG provider used by other code in random()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin dep:crypto-js@3.1.9-1
- location: `[crypto-js@3.1.9-1]/package/crypto-js.js:318` in `random()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `return result * (Math.random() > .5 ? 1 : -1);  [+1 more in this function: lines 323]`

## [HIGH] dependency jsencrypt@3.0.0-beta.1: Math.random() used for RNG provider used by other code in rng_get_byte()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin dep:jsencrypt@3.0.0-beta.1
- location: `[jsencrypt@3.0.0-beta.1]/package/_site/bin/jsencrypt.js:2793` in `rng_get_byte()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `var random = Math.floor(65536 * Math.random());`

## [HIGH] dependency jsencrypt@3.0.0-beta.1: Math.random() used for RNG provider used by other code in rng_get_byte()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin dep:jsencrypt@3.0.0-beta.1
- location: `[jsencrypt@3.0.0-beta.1]/package/bin/jsencrypt.js:2793` in `rng_get_byte()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `var random = Math.floor(65536 * Math.random());`

## [HIGH] Math.random() used for unclassified use in guid()
- rule `WEAK-RNG-NEUTRAL+CALLED-FOR-KEY` | category `weak_entropy` | confidence medium | origin dep:react-native@0.59.10
- location: `[react-native@0.59.10]/package/Libraries/vendor/core/guid.js:20` in `guid()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `return 'f' + (Math.random() * (1 << 30)).toString(16).replace('.', '');`
  - guid() called by <top>() at package/Libraries/vendor/core/Map.js:100 -> SECRET_SIZE_PROP = '$size' + guid();

## [HIGH] Math.random() used for RNG provider used by other code in getRandomString()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin repo
- location: `src/module/crypto/crypto.js:14` in `getRandomString()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `pwd += chars.charAt(Math.floor(Math.random() * maxPos));`
  - getRandomString() called by publicEncrypt() at src/module/crypto/crypto.js:27 -> let secretKey = this.getRandomString(32);
- introduced: `a126f8c3c97c` on 2020-02-12

## [MEDIUM] rand()/random() used for RNG provider used by other code in random32()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin vendored
- location: `ios/rrwallet/Service/Wallet/ethers/ethers/ThirdParty/trezor-crypto/rand.c:51` in `random32()`
- effective entropy: ~31-32 (LCG / small state)
- evidence: `return ((rand() % 0xFF) | ((rand() % 0xFF) << 8) | ((rand() % 0xFF) << 16) | ((rand() % 0xFF) << 24));  [only when defined(_WIN32)]`

## [MEDIUM] rand()/random() used for RNG provider used by other code in random_buffer()
- rule `WEAK-RNG-PROVIDER` | category `weak_rng` | confidence medium | origin vendored
- location: `ios/rrwallet/Service/Wallet/ethers/ethers/ThirdParty/trezor-crypto/rand.c:78` in `random_buffer()`
- effective entropy: ~31-32 (LCG / small state)
- evidence: `buf[i] = rand() % 0xFF;  [only when defined(_WIN32)]`
  - random_buffer() called by mnemonic_generate() at ios/rrwallet/Service/Wallet/ethers/ethers/ThirdParty/trezor-crypto/bip39.c:54 -> random_buffer(data, 32);

## [MEDIUM] Math.random() used for auxiliary secret (password/salt/iv/token) in generateUUID()
- rule `WEAK-RNG-AUX` | category `weak_rng` | confidence medium | origin repo
- location: `src/util/device.js:28` in `generateUUID()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `var r = (Math.random() * 16) | 0,`
