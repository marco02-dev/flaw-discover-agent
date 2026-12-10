# flawdisc report: Qubic

- target: `https://github.com/qubic/wallet/tree/8eb8ac2622276e5e34bcc36fd6b48c5b44c71487`
- scanned commit: `8eb8ac262227` (2026-08-13T03:11:22+02:00)
- stars: , tags: 61, releases: 
- repo age: 1037 days, last commit: 1 days ago
- files scanned: 99, history commits examined: 6
- findings: critical 2, info 3

## [CRITICAL] Math.random() used for key/seed/mnemonic generation in seedGen()
- rule `WEAK-RNG-KEY` | category `weak_entropy` | confidence high | origin repo
- location: `src/app/main/edit-seed/seed-edit.component.ts:234` in `seedGen()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `seed += letters[Math.floor(Math.random() * letterSize)];`
- introduced: `8099347842c9` on 2024-02-06
- upstream change after scanned commit: 09dd288 2026-10-18 fix: use cryptographically secure seed generation

## [CRITICAL] Math.random() used for key/seed/mnemonic generation in seedGen()
- rule `WEAK-RNG-KEY` | category `weak_entropy` | confidence high | origin repo
- location: `src/app/public/create-vault/create-vault.component.ts:157` in `seedGen()`
- effective entropy: <=52 bits/call; xorshift128+ state recoverable (JSC/Safari, V8)
- evidence: `seed += letters[Math.floor(Math.random() * letterSize)];`
- introduced: `8099347842c9` on 2024-02-06
- upstream change after scanned commit: 09dd288 2026-10-18 fix: use cryptographically secure seed generation
