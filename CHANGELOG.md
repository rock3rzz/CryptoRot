# Version history

What changed in CryptoRot, newest first. The scanner uses no AI: every change is a rule that was written and tested.

## 0.6.0, 4 December 2026

Benchmark round 3 on 20 apps and protocol libraries showed the scanner only saw keys being created. Real apps mostly load a key and use it, so 0.6 reads keys in use.

|  | 0.5 | 0.6 |
|---|---|---|
| Real weak-crypto lines found in round 3 | 151 of 423 | 423 of 423 |
| RSA, elliptic curve and DSA keys found | 21 of 223 | 223 of 223 |
| Broken-today lines found (MD5, RC4, DES and more) | 101 of 159 | 159 of 159 |
| google-auth | 0 findings | 6 findings |
| Self-test | 82 planted mistakes, 0 missed | 93 planted mistakes, 0 missed |

### Scanner

- Keys that are loaded or used now count: RSA paddings and number classes, PyCryptodome import_key, python-rsa sign and verify, PyNaCl, coincurve and Electrum keys.
- DSA is its own finding type. FIPS 186-5 stopped approving it for new signatures in 2023.
- HMAC with MD5 or SHA-1 passed as digestmod is reported, and so is PyCrypto's old SHA name for SHA-1.
- Example folders that ship inside a package, such as impacket/examples, count as shipped code.
- Files that start with a byte order mark are read. 3 files in Microsoft's msal were skipped before.
- One finding per line and algorithm, so nested calls on one line are not counted twice.

### Benchmark

- Round 3: 20 projects, 3.2 million lines, 514 findings in shipped code labelled: 423 real, 74 false alarms, 17 borderline. Precision 85%.
- Bandit found 159 of the 423 real lines and Semgrep 164. On RSA, elliptic curve and DSA keys they found 2 each.

### Website and service

- Version history page, no-AI statement, NSA post-quantum advisory guide and homepage numbers across every round.
- Security fixes: real client address behind Cloudflare for rate limits, a cap on how far an upload may expand, spreadsheet formula injection blocked in CSV and Excel exports, an hourly cap on sign-in emails and a Turnstile check on sign-in codes.

## 0.5.0, 3 December 2026

Round 2 found 6 real lines that Bandit and Semgrep caught and CryptoRot had no rule for. 0.5 adds those rules and turns the reports into files people can hand to an auditor.

### Scanner

- Rules for MD4, RC4, DES and Triple DES.
- Every finding says how to check it, what a false flag looks like and how to mark one with a # cryptorot: ignore comment.

### Exports

- Designed JSON report, CycloneDX 1.6 CBOM, SARIF 2.1.0 and CSV, checked against their official schemas.
- Federal inventory export with the OMB M-23-02 fields, as a spreadsheet and a print-ready report.

### Website and service

- Scan a public GitHub repository from its link.
- CI endpoint and a GitHub Actions workflow that checks pull requests.
- MCP server so Claude can run a scan in a conversation.
- Accounts with Google or an email code, 5 repository scans a day.

## 0.4.0, 9 November 2026

A rebuilt engine that reads the code as a tree, follows each name to its value and shows its working.

### Scanner

- Import aliases, constant folding, keyword arguments and one-hop parameter tracking.
- A proof trail for every finding and a list of places it cannot resolve.
- Every finding dated against a cited standard: today, 2030, 2031 or 2035.
- The engine runs on our server, so the web page ships no rules.

### Benchmark

- Round 1: 20 open-source projects pinned by commit, 52 shipped findings labelled, precision 61%.
- Round 2: 20 more projects run through CryptoRot, Bandit, Semgrep and CodeQL.
- Self-test of 82 planted weaknesses: 0.3 found 27, 0.4 finds 77 and reports the other 5 as unresolved.

## 0.3, September 2026

First version: a command-line scanner with pattern rules for weak hashes, ECB mode, hardcoded keys and RSA or elliptic curve key generation.
