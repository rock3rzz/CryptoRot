<p align="center">
  <a href="https://cryptorot.tech">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/img/banner-dark.png">
      <img alt="CryptoRot: find the RSA in your code before 2030" src="docs/img/banner-light.png" width="100%">
    </picture>
  </a>
</p>

<p align="center"><b>Find every RSA key, elliptic curve and broken hash in your Python, with the year each one has to go.</b></p>

<p align="center">
  <a href="https://cryptorot.tech"><img alt="Try it" src="https://img.shields.io/badge/try_it-cryptorot.tech-ce461a?style=flat-square"></a>
  <a href="https://cryptorot.tech/compare"><img alt="Benchmark" src="https://img.shields.io/badge/benchmark-407%2F407_real_lines-1f6353?style=flat-square"></a>
  <a href="#no-ai-in-the-scanner"><img alt="No AI" src="https://img.shields.io/badge/AI_in_the_scanner-0-14161a?style=flat-square"></a>
  <a href="https://cryptorot.tech/nist-ir-8547"><img alt="NIST IR 8547" src="https://img.shields.io/badge/dated_against-NIST_IR_8547-966c1e?style=flat-square"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-supported-3776ab?style=flat-square">
  <a href="https://github.com/cryptorot/cryptorot/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/cryptorot/cryptorot?style=flat-square&color=ce461a"></a>
</p>

<p align="center">
  <a href="https://cryptorot.tech">Website</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="https://cryptorot.tech/how-it-works">How it works</a> ·
  <a href="CHANGELOG.md">Version history</a>
</p>

<p align="center"><img src="docs/img/demo.gif" alt="CryptoRot scanning Python code: an MD5 hash built from 2 strings, a hardcoded key, ECB mode and an RSA key, each with a due date and a proof" width="100%"></p>

## Why now

- **2 December 2026:** the NSA told national security systems to move to post-quantum cryptography immediately, after AI labs disclosed discoveries affecting some encryption in use. Amazon, Apple, Google, Microsoft, OpenAI and others backed it the next day. [What it says](https://cryptorot.tech/nsa-post-quantum-advisory)
- **2030:** NIST deprecates RSA and elliptic curves. Federal high-value systems need post-quantum key exchange by 31 December 2030.
- **2035:** NIST disallows them completely.

Every one of those plans starts with the same step: an inventory of where your code uses RSA, elliptic curves and old hashes. CryptoRot builds it for you.

## Quick start

**In the browser.** Paste a GitHub link or some Python at [cryptorot.tech](https://cryptorot.tech). Nothing to install.

**On every pull request.** Add `.github/workflows/cryptorot.yml`:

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
      - uses: cryptorot/cryptorot@v1
```

The pull request gets a comment listing any weak or quantum-vulnerable crypto it adds, and fails if there is some. Old debt elsewhere in the code is counted and never blocks a merge. Set `mode: sarif` to send every finding to the Security tab instead.

**In Claude.** CryptoRot runs as an MCP server, so you can ask Claude to check a repository mid-conversation:

```
claude mcp add --transport http cryptorot https://api.cryptorot.tech/mcp
```

## What it finds

| Finding | Examples | Due |
|---|---|---|
| Broken hashes and ciphers | MD5, MD4, RC4, DES, Triple DES, ECB mode | Today |
| Hardcoded keys | A key or secret written in the source | Today |
| Undersized keys | RSA under 2048 bits, curves under 224 bits | Today |
| SHA-1 | Signatures, certificates, integrity checks | 2030 |
| RSA | Key generation, loading, signing, encryption | 2030, gone by 2035 |
| Elliptic curves and DSA | ECDSA, EdDSA, ECDH, X25519, DSA | 2030 to 2031, gone by 2035 |
| Diffie-Hellman | Finite-field key exchange | 2030, gone by 2035 |

It understands `hashlib`, `hmac`, `cryptography`, PyCryptodome, `rsa`, `python-ecdsa`, PyNaCl and `coincurve`, follows imports, aliases and strings built at runtime, and says so when it cannot resolve something instead of calling the code clean.

## Benchmark

<p align="center"><img src="docs/img/benchmark.png" alt="Real weak-crypto lines found in 100 projects: CryptoRot 407, Semgrep 171, Bandit 163" width="100%"></p>

We scan real open-source projects at pinned commits, read every finding in the code they ship and mark it real or false alarm. 160 projects so far. In the latest round of 100 (Sentry, Airflow, Home Assistant, aws-cli, azure-cli, django-allauth, sqlmap, calibre and more) CryptoRot found all 407 real weak-crypto lines. Bandit found 163 and Semgrep 171, and of the 166 RSA, elliptic curve and DSA lines they found 1 and 2. Precision was 61%: most false alarms are an MD5 or SHA-1 that only builds an ID, which Bandit and Semgrep flag too.

Every project, commit, label and the reason for it is on [cryptorot.tech/compare](https://cryptorot.tech/compare).

## No AI in the scanner

CryptoRot is a rule engine. It parses your code and checks it against rules written from cited standards, so the same code always gets the same findings and every finding comes with the steps that produced it. A language model can invent a finding or skip a real one without saying so, and in an audit or a regulated codebase you cannot afford either. Your code is never sent to an AI provider.

## Every finding comes with

- **A due year** from the standard that sets it: NIST IR 8547, CNSA 2.0, SP 800-131A or the RFC that retired the algorithm.
- **The fix** for that use: ML-KEM for key exchange, ML-DSA for signatures, AES-GCM for old ciphers, SHA-256 for old hashes.
- **A proof** with a line number for every step from the import to the call.
- **How to check it,** what a false alarm looks like and how to mark one with `# cryptorot: ignore`.

Export as a CycloneDX 1.6 CBOM, SARIF 2.1.0, JSON, CSV or an [OMB M-23-02 federal inventory](https://cryptorot.tech/federal).

## FAQ

**Is my code stored?** No. Pasted code and repositories are scanned in memory and deleted when the scan ends. GitHub links are read through the public archive, with no login or write access.

**Is it free?** Yes. 2 repository scans a day without an account and 5 with a free one. Pasted code does not count. Paid plans for teams are in development.

**Which languages?** Python today. JavaScript and TypeScript are next. [Get told when they ship](https://cryptorot.tech).

**Is it open source?** This repository holds the GitHub Action, the docs and the benchmark summary under the MIT license. The scanning engine runs as a hosted service.

**Something is wrong.** [Report a false alarm](../../issues/new?template=false-alarm.yml) or [a missed finding](../../issues/new?template=missed.yml). Every report becomes a rule or a test.

## Roadmap

- [x] Python, with keys in use, DSA and HMAC (0.6)
- [x] Pull request gate, SARIF, CBOM, federal inventory
- [x] MCP server for Claude
- [ ] JavaScript and TypeScript
- [ ] Java and Go
- [ ] Auto-fix pull requests

## Star history

<a href="https://star-history.com/#cryptorot/cryptorot&Date"><img src="https://api.star-history.com/svg?repos=cryptorot/cryptorot&type=Date" alt="Star history" width="100%"></a>

<p align="center"><sub>Built by rk · <a href="mailto:rot@cryptorot.tech">rot@cryptorot.tech</a> · <a href="https://cryptorot.tech">cryptorot.tech</a></sub></p>
