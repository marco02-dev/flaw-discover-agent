# flaw-discover-agent (`flawdisc`)

Finds **weak entropy, weak RNG and signature-nonce reuse** in wallet repositories by looking at:

| Analyzer | What it checks | Rules |
|---|---|---|
| source (`entropy.py`) | non-crypto RNGs (Math.random, rand, mt19937, java.util.Random, math/rand, dart Random(), System.Random, ...) feeding seeds / mnemonics / private keys / nonces; time-, constant- or 32-bit-seeded PRNGs; one-hop call-site escalation | `WEAK-RNG-*`, `SEED-*` |
| signing (`nonce.py`) | nonce = hash(public data only) -> key from 1 sig; nonce independent of the message -> key from 2 sigs; constant / clock nonces | `NONCE-*` |
| compile path (`buildcfg.py`) | evaluates the project's RNG macros (board headers, Makefiles, CMake, Kconfig, gradle) and determines which RNG implementation is linked: software-PRNG fallbacks selected by config, `#ifdef/#ifndef` guards defeated by `X=0`, "not for production" RNGs, Android minSdk<19 | `BUILD-*` |
| dependencies (`deps.py`) | lockfile versions vs. RNG/nonce advisories (crypto-js<4, elliptic<6.6.1, ed25519-dalek<2, pycrypto<2.6.1); downloads crypto-related npm deps and scans them, linking weak package functions to app key-generation call sites | `DEP-*` |
| history (`history.py`) | blame (when each flaw was introduced), secure->weak RNG regressions, weak keygen that existed only in the past (exposure window), and fixes that landed upstream after the scanned commit | `HIST-*` |
| metadata (`repo.py`) | stars, tags, releases, repo age, last commit age (GitHub API + `git ls-remote`; set `GITHUB_TOKEN` to lift the API rate limit) | |

## Usage

```bash
cd /root/work/flaw-discover-agent

# one repo (pinned commit and sub-directory are honoured)
python3 -m flawdisc scan https://github.com/qubic/wallet/tree/8eb8ac2622276e5e34bcc36fd6b48c5b44c71487 -o runs/qubic

# a list (TSV/CSV/plain - the first URL on each line is used, first column = name)
python3 -m flawdisc scan --list /root/work/incident.txt -o runs/incidents

# a local directory
python3 -m flawdisc scan /path/to/wallet -o runs/local

# from anywhere
/root/work/flaw-discover-agent/flawdisc.sh scan <target> -o <out>
```

Options: `--no-advisories` (pure discovery: dependency flaws are found only by downloading and scanning the
package code, never from the known-version table), `--min-severity {info,low,medium,high,critical}` (CSV filter, default low), `--no-history`,
`--no-fetch-deps`, `--no-submodules`, `--max-commits N`, `--workdir DIR` (default `./.cache`).

### Outputs (`-o DIR`)
- `findings.csv`: one row per flaw: `repo, url, scanned_commit, severity, confidence, category, rule, title,
  file, line, function, context, est_entropy_bits, evidence, chain, origin, introduced_commit, introduced_date,
  fixed_upstream, stars, tags, releases, repo_age_days, last_commit_age_days, repo_created, last_commit_date,
  scanned_commit_date`
- `summary.csv`: one row per repo: verdict, counts by severity, flaw classes, top finding, stars, tags,
  releases, repo_age_days, last_commit_age_days, ...
- `<repo>/report.md` and `<repo>/findings.json`: full evidence chains.

## Claude Code agent

`.claude/agents/flaw-discover.md` wraps the scanner. The agent runs it, reads the code behind every
critical or high hit to verify it, does a short manual sweep for anything the regexes missed, and writes
`verified_findings.csv` with `verdict` and `analyst_note` columns. Start `claude` in this folder and ask, e.g.:

> use the flaw-discover agent on https://github.com/<owner>/<wallet>

To make it available in every project: `cp .claude/agents/flaw-discover.md ~/.claude/agents/`

## Evaluation

```bash
python3 -m flawdisc selftest          # 11 synthetic multi-language positive/negative fixtures
python3 eval/run_eval.py              # rescans eval/incidents.tsv and grades it against eval/expected.json
python3 eval/run_eval.py --reuse      # grade the last run without rescanning
python3 eval/run_eval.py --no-advisories   # ablation: dependency + compile-path discovery only
```

Current result: **6/6 critical root causes found**, also with `--no-advisories` (Qubic x2, RRWallet, COLDCARD x2, SecondFi). In every
incident repo the only critical findings are the root causes. Known-good controls `bitcoinjs/bip39` and
`paulmillr/noble-curves` report 0 critical and 0 high.

## Limits
Regex and heuristic engine: flow-insensitive, with name-based call linking (one hop) and no type
resolution. The compile-path evaluator uses the project's own (non-vendored) macro definitions as the build
configuration and approximates unknown macros. Treat medium and low findings as review leads, and have the
agent or a human confirm criticals before disclosure.
