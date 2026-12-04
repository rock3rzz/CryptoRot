# Version history

What changed in CryptoRot, newest first. The scanner uses no AI: every change is a rule that was written and tested.

## 0.7.0, 4 December 2026

Round 4 scored 61% precision. Most false alarms were an MD5 or SHA-1 that only names a file, a cache entry or a record. 0.7 tells those apart, and on 40 projects picked after the rules were locked it scored 82% and missed nothing Bandit or Semgrep found.

|  | 0.6.1 | 0.7 |
|---|---|---|
| Round 4 precision, 100 projects | 61% | 87% |
| Round 3 precision, 20 projects | 88% | 95% |
| Confirmed lines lost across rounds 2 to 4 | – | 0 |
| Round 6 precision, 40 projects the rules never saw | Not run | 82% |
| Confirmed lines Bandit or Semgrep caught that CryptoRot missed, round 6 | Not run | 0 |
| Self-test | 94 planted mistakes, 0 missed | 97 planted mistakes, 0 missed, 13 clean controls passed |

### Scanner

- An MD5 or SHA-1 that only builds an ID, a cache key, a file name or a checksum is listed in the inventory and left out of the debt count. The proof trail says why.
- Anything secret going into the hash, such as a password, token, salt or signing key, keeps the finding, and so does a hash kept as raw bytes, the form confirmed cryptography uses.
- The WebSocket handshake hash, which RFC 6455 defines and which protects nothing, is no longer reported.
- DES in ECB mode on one line is one finding now, the DES one.

### Benchmark

- Round 5: 40 projects including Superset, Streamlit, Gradio, MLflow, Prowler, Checkov and PGPy. 120 confirmed lines, precision 83%. pypykatz computes Windows hashes with MD4 from the unicrypto library, which CryptoRot has no rule for yet: 4 lines Bandit found and we missed, listed on the Compare page.
- Round 6, the blind test: 40 projects picked after 0.7 was locked, including pretix, Indico, Seahub, Keylime, Sigstore and LocalStack. 122 confirmed lines. Bandit found 24, Semgrep 25. Precision 82%, against 56% and 57% for the other two on the same lines.
- Across rounds 3 to 6 CryptoRot found 556 RSA, elliptic curve and DSA keys. Bandit found 5 and Semgrep 7.

### Website

- New Benchmark and Compare pages, built around the blind test.

## 0.6.1, 4 December 2026

Benchmark round 4 on 100 more projects found two gaps: files written in Python 3.14 syntax were skipped, and constants that hold a name were read as hardcoded keys. 0.6.1 fixes both.

|  | 0.6.0 | 0.6.1 |
|---|---|---|
| Files using the Python 3.14 except syntax, round 4 | 614 skipped and listed as blind spots | All read |
| Hardcoded-key findings that were only a name, round 4 | 56 | 0, with no confirmed key lost |
| Round 3 precision | 85% | 88% |
| Self-test | 93 planted mistakes, 0 missed | 94 planted mistakes, 0 missed |

### Scanner

- Python 3.14 lets an except clause list exceptions without brackets. Those files used to fail to parse. Home Assistant alone had 445 of them.
- A constant whose value is a dotted, colon or dashed name, such as a cache key or a settings path, is no longer reported as a hardcoded key.
- Celery style t/unit and t/integration folders count as tests. Example folders also include docs_src, samples, demo and tutorial.

### Benchmark

- Round 4: 100 projects in 8 groups, from web frameworks and login libraries to Sentry, Airflow, Home Assistant and calibre. 22.5 million lines and 679 findings in shipped code labelled: 407 confirmed, 257 false alarms, 15 borderline. Precision 61%.
- Bandit found 163 of the 407 confirmed lines and Semgrep 171. On the 166 RSA, elliptic curve and DSA lines they found 1 and 2.
- Most false alarms are an MD5 or SHA-1 that only builds an ID or a cache key. Bandit flagged 218 of those same lines and Semgrep 241. Telling those apart is the next piece of work.
- Round 3 rescanned on 0.6.1: 498 findings, 423 confirmed, 58 false alarms, 17 borderline.

### Website

- The Benchmark page lists every round in one table, and the Projects page lists all 160 projects with their counts.

## 0.6.0, 4 December 2026

Benchmark round 3 on 20 apps and protocol libraries showed the scanner only saw keys being created. Confirmed apps mostly load a key and use it, so 0.6 reads keys in use.

|  | 0.5 | 0.6 |
|---|---|---|
| Confirmed weak-crypto lines found in round 3 | 151 of 423 | 423 of 423 |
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

- Round 3: 20 projects, 3.2 million lines, 514 findings in shipped code labelled: 423 confirmed, 74 false alarms, 17 borderline. Precision 85%.
- Bandit found 159 of the 423 confirmed lines and Semgrep 164. On RSA, elliptic curve and DSA keys they found 2 each.

### Website and service

- Version history page, no-AI statement, NSA post-quantum advisory guide and homepage numbers across every round.
- Security fixes: confirmed client address behind Cloudflare for rate limits, a cap on how far an upload may expand, spreadsheet formula injection blocked in CSV and Excel exports, an hourly cap on sign-in emails and a Turnstile check on sign-in codes.

## 0.5.0, 3 December 2026

Round 2 found 6 confirmed lines that Bandit and Semgrep caught and CryptoRot had no rule for. 0.5 adds those rules and turns the reports into files people can hand to an auditor.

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
