<a href="https://cryptorot.tech"><img src="docs/img/hero.svg" alt="CryptoRot: find the RSA in your code before 2030" width="100%"></a>

<p align="center">
  <a href="https://cryptorot.tech"><b>Scan a repo</b></a> &nbsp;·&nbsp;
  <a href="#add-it-to-every-pull-request">GitHub Action</a> &nbsp;·&nbsp;
  <a href="#ask-claude">Claude</a> &nbsp;·&nbsp;
  <a href="#the-benchmark">Benchmark</a> &nbsp;·&nbsp;
  <a href="https://cryptorot.tech/how-it-works">How it works</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
</p>

<br>

<a href="https://cryptorot.tech"><img src="docs/img/scan.svg" alt="examples/weak_crypto.py pasted into cryptorot.tech: 7 findings, 3 broken today, 1 standards deadline and 3 quantum-vulnerable, each with a due year and a proof" width="100%"></a>

<p align="center"><sub>That is <a href="examples/weak_crypto.py">examples/weak_crypto.py</a> pasted into cryptorot.tech. The MD5 hash on line 13 is built from 2 strings, so grep and pattern tools never see it.</sub></p>

<br>

## 556 to 5

We ran CryptoRot, Bandit and Semgrep on 240 open-source Python projects, 42 million lines, and read every finding by hand.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/proof-dark.svg">
  <img src="docs/img/proof-light.svg" alt="556 RSA, elliptic curve and DSA keys found by CryptoRot against 5 for Bandit and 7 for Semgrep. On 40 held-out projects CryptoRot found 122 confirmed weak-crypto lines against 25 and 24, with 82% of its findings confirmed against 57% and 56%." width="100%">
</picture>

The last round was a blind test, with 40 projects picked after the rules were frozen. CryptoRot found 122 confirmed weak-crypto lines there, Semgrep 25, Bandit 24 and Snyk Code 21, and none of them caught a confirmed line that CryptoRot missed. We also ran the 5 free post-quantum scanners we could install on the same projects. The best of them found 96. Between them they caught 5 lines CryptoRot 0.7.1 missed, and 0.7.2 catches all 5. Every project, commit and label, with the reason behind each one, is published at [cryptorot.tech/compare](https://cryptorot.tech/compare).

<br>

## The clock is already running

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/timeline-dark.svg">
  <img src="docs/img/timeline-light.svg" alt="Timeline from 2026 to 2035: MD5, SHA-1 signatures, ECB and hardcoded keys are broken today, Google, Microsoft and Cloudflare target 2029, NIST deprecates RSA and elliptic curves in 2030 and disallows them after 2035" width="100%">
</picture>

On 2 December 2026 the NSA told national security systems to move to post-quantum cryptography immediately, and 8 of the largest tech companies backed the call the next day ([what it says](https://cryptorot.tech/nsa-post-quantum-advisory)). In 2019 breaking RSA-2048 was estimated to need 20 million qubits, and the latest estimate is 22,593. Every migration plan starts with the same job, a list of every place your code uses RSA, elliptic curves and old hashes, and CryptoRot writes that list for you.

<br>

## What it finds

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/table-dark.svg">
  <img src="docs/img/table-light.svg" alt="16 algorithms CryptoRot dates: MD5, MD4, RC4, DES, Triple DES, ECB mode, keys in code and short keys are broken today. SHA-1, RSA, Diffie-Hellman, ECDH and X25519 are due in 2030. ECDSA, EdDSA and DSA are due in 2031." width="100%">
</picture>

It reads `hashlib`, `hmac`, `cryptography`, PyCryptodome, `rsa`, `python-ecdsa`, PyNaCl and `coincurve`, follows imports, aliases and strings built at runtime, and tells you when it could not resolve something so a gap never passes as clean code.

<br>

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-dark.svg">
  <img src="docs/img/how-light.svg" alt="4 steps: read the code, follow every name back to its import, find what the call protects, then date it against the standard that retires it" width="100%">
</picture>

CryptoRot is a rule engine with 0 AI inside it. It parses your code, follows every name back to where it came from and checks the result against rules written from cited standards, so the same code always gets the same findings. Your code is never sent to an AI provider. Each finding comes with:

| | |
|:--|:--|
| **A due year** | from the standard that sets it: NIST IR 8547, CNSA 2.0, SP 800-131A or the RFC that retired the algorithm |
| **The fix for that use** | ML-KEM for key exchange, ML-DSA for signatures, AES-GCM for old ciphers, SHA-256 for old hashes |
| **A proof** | a line number for every step from the import to the call |
| **A way to check it** | what a false alarm looks like and how to mark one with `# cryptorot: ignore` |

Export everything as a CycloneDX 1.6 CBOM, SARIF 2.1.0, JSON, CSV or an [OMB M-23-02 federal inventory](https://cryptorot.tech/federal).

<br>

## Start in 1 minute

### Scan in the browser

Paste a GitHub link or some Python at **[cryptorot.tech](https://cryptorot.tech)**. There is nothing to install.

### Add it to every pull request

Save this as `.github/workflows/cryptorot.yml`:

```yaml
name: CryptoRot
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  cryptorot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rock3rzz/cryptorot@v1
```

The pull request gets a comment listing any weak or quantum-vulnerable crypto it adds and fails if it finds some. Old debt elsewhere in the code is counted without ever blocking a merge. Set `mode: sarif` to send every finding to the Security tab instead.

### Ask Claude

CryptoRot runs as an MCP server, so Claude can check a repository in the middle of a conversation:

```
claude mcp add --transport http cryptorot https://api.cryptorot.tech/mcp
```

<br>

## The benchmark

| Round | Projects | CryptoRot confirmed | Precision | Bandit | Semgrep |
|:--|--:|--:|--:|--:|--:|
| 3 | 20 | 423 | 95% | 159 | 164 |
| 4 | 100 | 407 | 87% | 163 | 171 |
| 5 | 40 | 125 | 84% | 32 | 22 |
| **6, blind** | **40** | **122** | **82%** | **24** | **25** |

Bandit and Semgrep columns count confirmed lines each tool found. Rounds 1 and 2 used earlier versions of the engine and are on the [compare page](https://cryptorot.tech/compare) with the rest.

<br>

## FAQ

<details>
<summary><b>Is my code stored?</b></summary>
<br>
No. Pasted code and repositories are scanned in memory and deleted when the scan ends. GitHub links are read through the public archive, with no login and no write access.
<br><br>
</details>

<details>
<summary><b>Is it free?</b></summary>
<br>
Yes. You get 2 repository scans a day without an account and 5 with a free one, and pasted code does not count toward either. Paid plans for teams are in development.
<br><br>
</details>

<details>
<summary><b>Which languages?</b></summary>
<br>
Python today. Kotlin and Java come next, then TypeScript, JavaScript, Go, C, Swift and Rust, each with its own benchmark round before it ships. <a href="https://cryptorot.tech">Leave your email</a> to hear when they land.
<br><br>
</details>

<details>
<summary><b>Is it open source?</b></summary>
<br>
This repository holds the GitHub Action, the docs and the benchmark summary under the MIT license. The scanning engine runs as a hosted service.
<br><br>
</details>

<details>
<summary><b>It got something wrong</b></summary>
<br>
<a href="../../issues/new?template=false-alarm.yml">Report a false alarm</a> or <a href="../../issues/new?template=missed.yml">a missed finding</a>. Every report turns into a rule or a test.
<br><br>
</details>

<br>

## Roadmap

- [x] Python, with keys in use, DSA and HMAC
- [x] Pull request gate, SARIF, CBOM and federal inventory
- [x] MCP server for Claude
- [x] Blind benchmark against Bandit and Semgrep
- [ ] Kotlin and Java
- [ ] TypeScript and JavaScript
- [ ] Go
- [ ] C and C++
- [ ] Swift
- [ ] Rust
- [ ] Pull requests that apply the fix

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/rule-dark.svg">
  <img src="docs/img/rule-light.svg" alt="" width="100%">
</picture>

<p align="center"><sub>Built by rk &nbsp;·&nbsp; <a href="mailto:rot@cryptorot.tech">rot@cryptorot.tech</a> &nbsp;·&nbsp; <a href="https://cryptorot.tech">cryptorot.tech</a></sub></p>
