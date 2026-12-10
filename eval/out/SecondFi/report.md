# flawdisc report: SecondFi

- target: `https://github.com/TibaneLabs/cardano_secondfi_analysis/tree/master/npm_trantor`
- scanned commit: `701e2a12c738` (2026-06-27T20:14:26+09:00)
- stars: 0, tags: 0, releases: 
- repo age: 165 days, last commit: 165 days ago
- files scanned: 382, history commits examined: 1
- findings: critical 1, info 1

## [CRITICAL] signature nonce 'h' = hash of public data only (no secret key/prefix) in sign()
- rule `NONCE-PUBLIC-INPUT` | category `nonce_reuse` | confidence high | origin repo
- location: `src/package/blockchain/crypto/ed25519/curve.ts:35` in `sign()`
- effective entropy: 0 (nonce is computable by anyone: private key recoverable from ONE signature)
- evidence: `const h = sha512(message)`
  - hash inputs: sha512(message)
  - nonce is base-multiplied (R) and added into s
- introduced: `e64ef270bcec` on 2026-06-27
