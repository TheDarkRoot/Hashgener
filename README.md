<p align="center"><a href="https://github.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Banner.png" width="250"></a></p>
<h2 align="center"><b>Hashgener v4.4.0</b></h2>
<p align="center">
  <a href="https://github.com/TheDarkRoot/Hashgener/actions/workflows/ci.yml"><img src="https://github.com/TheDarkRoot/Hashgener/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://github.com/TheDarkRoot/Hashgener/releases/latest"><img src="https://img.shields.io/github/v/release/TheDarkRoot/Hashgener?label=release" alt="release"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue" alt="python">
  <img src="https://img.shields.io/badge/hash%20types-45%20%2B%20JWT%20%2F%20NTLMv2%20%2F%20Kerberos%20%2F%20WPA-brightgreen" alt="hash types">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/TheDarkRoot/Hashgener" alt="license"></a>
</p>
<h4 align="center">A unified hash toolkit — generate 45 hash types, crack them online &amp; offline, and audit password strength, all from one CLI.</h4>
<p align="center">
  <a href="https://t.me/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Telegram.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://instagram.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Instagram.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://twitter.com/TDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Twitter.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://github.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Github.png" width="30"></a>
</p>
<hr>
<p align="center"><a href="#description">Description</a> &bull; <a href="#features">Features</a> &bull; <a href="#hash-types">Hash Types</a> &bull; <a href="#requirements">Requirements</a> &bull; <a href="#installation">Installation</a> &bull; <a href="#usage">Usage</a> &bull; <a href="#updating">Updating</a> &bull; <a href="#development">Development</a> &bull; <a href="#security">Security</a> &bull; <a href="#license">License</a></p>
<p align="center"><b>🌐 English</b> &bull; <a href="README.tr.md">Türkçe</a></p>
<hr>

# Description

- **Hashgener** is a unified command-line hash toolkit that bundles three tools behind one entry point: a **generator** (Hashgen), a **cracker** (Hasher) and an **orchestrator** (Hashgener) that drives both and adds combined workflows.
- Written in **Python 3** with a small, well-defined set of dependencies (`passlib`, `bcrypt`, `argon2-cffi`, `cryptography`) that are **installed automatically on first run** — you never see a "module missing / pip install X" prompt, and if a package can't be installed the tool keeps working and only the affected algorithm degrades cleanly.
- It generates **45 hash types** (raw digests, database and crypt/password schemes), cracks all of them (including salted bcrypt / Argon2 / scrypt / crypt via verification), and additionally handles four **structured formats**: **JWT**, **NetNTLMv2**, **Kerberos** (RC4 + AES) and **WPA/WPA2** (PMKID + 4-way handshake). It can extract handshakes from `.pcap` / `.pcapng` / `.hccapx` captures and hand heavy jobs off to **GPU hashcat**.
- Beyond raw hashing it offers **HMAC**, parametrised crypt output (rounds/salt), nested digests, base64 output, streaming **file & directory checksums** with `sha256sum`-compatible verification, **JWT signing**, a **password-strength audit** with an HTML report, an attack **benchmark** and a live terminal **dashboard**.
- Developer of this software: **[@TheDarkRoot](https://github.com/TheDarkRoot)**
- Official social media accounts: [@Telegram](https://t.me/TheDarkRoot) &bull; [@Instagram](https://instagram.com/TheDarkRoot) &bull; [@Twitter](https://twitter.com/TDarkRoot) &bull; [@Github](https://github.com/TheDarkRoot)

> ***Warning: This is a security tool intended for authorized use only. Use it exclusively on hashes, passwords and captures that you own or have explicit written permission to test. Unauthorized password cracking is illegal in most jurisdictions. The author is not responsible for any misuse.***

# Features

- [x] **One entry point, three tools:** `hashgener` runs an interactive menu or dispatches to the generator, the cracker, or combined workflows (round-trip, audit, auto, benchmark, dashboard).
- [x] **Fully automated setup:** dependencies install themselves silently on first run; a second run adds no overhead. Works offline with graceful degradation.
- [x] **Real Python package** with `hashgener`, `hashgen` and `hasher` console commands (`pip install .`), plus backward-compatible `Hashgener.py` / `Hashgen/Hashgen.py` / `Hasher/Hasher.py` launchers.
- [x] **Validated against reality:** the Kerberos RC4/AES and WPA implementations are tested against hashcat's own example hashes; **115 automated tests** run in CI on Python 3.10-3.14, with `ruff` as a blocking lint gate.
- [x] **Cross-platform terminal UI:** live progress bars with speed & ETA, colour-aware aligned tables and bordered panels — working in Windows PowerShell / VS Code as well as Linux/macOS, and honouring `NO_COLOR` / `FORCE_COLOR`.
- [x] **Bundled starter wordlist:** a fresh or fully offline install can crack common and regional passwords locally right away, before any remote repo or online lookup.

### 🔑 Generator (Hashgen)

| Feature | What it does |
|---|---|
| **45 hash types** | Raw digests, database hashes and crypt/password schemes, printed grouped by category, or a subset with `-a`. |
| **HMAC** | Keyed hashing (`--hmac --key`) for any raw digest (HMAC-MD5/SHA1/SHA256/SHA512…). |
| **Parametrised crypt** | `--rounds`/`--cost` and `--salt` for bcrypt, sha256/512-crypt, Argon2, PBKDF2… |
| **Nested & encoded** | `--iterations N` for `md5(md5(x))`-style chaining; `--base64` output; `--upper`. |
| **Files & checksums** | Streaming file/folder hashing (`-f`, `-r`) that handles huge files, output compatible with `sha256sum`, and verification with `--check`. |
| **JWT signing** | `--jwt --key <secret> [--payload … --alg HS256]` produces a signed token. |
| **Identify & verify** | `-I` guesses a hash's type; `--verify <hash>` reports which algorithm a string matches. |
| **Output** | `--json`, `--csv`, `-q` (quiet), `-o` to a file; `--batch` and stdin for many inputs. |

### 🔓 Cracker (Hasher)

| Feature | What it does |
|---|---|
| **All 45 types natively** | Raw digests **and** salted schemes (bcrypt, Argon2, scrypt, md5/sha256/sha512-crypt, PHPASS, PBKDF2…) cracked by verification — no bridge needed. |
| **Hybrid attack chain** | potfile → online databases → cached remote repos (SecLists + a regional-TR list) → local wordlist, then optional mask / hybrid / combinator / brute-force. |
| **Rules** | Named levels (`--rules light/standard/full`) and **hashcat-style rule files** (`--rules-file`). |
| **Masks & more** | `--mask`, `--hybrid`, `--combinator`, `--stdin`, multi-wordlist and whole directories, `user:hash` files. |
| **Sessions** | `--session` / `--restore` with periodic auto-checkpoint; pre-run **time estimates** for mask/brute. |
| **Potfile** | `--show`, and `--export-pot` / `--import-pot` in hashcat / john / plain / csv formats. |
| **Output** | `--json`, `--csv`, `-o`, `-q`, end-of-run summary for multi-hash files. |

### 🧩 Modern / structured formats

| Format | `-t` name | hashcat modes |
|---|---|---|
| **JWT** (HS256/384/512) | `jwt` | — |
| **NetNTLMv2** | `netntlmv2` | 5600 |
| **Kerberos RC4** (AS-REP / TGS) | `krb5` | 18200 / 13100 |
| **Kerberos AES128/256** | `krb5` | 19600 / 19700 / 32100 / 32200 |
| **WPA/WPA2 PMKID** | `wpa` | 22000 (`WPA*01`) |
| **WPA/WPA2 handshake** | `wpa` | 22000 (`WPA*02`) |

### 📡 Captures & GPU hand-off

| Feature | What it does |
|---|---|
| **Capture parsing** | `--extract` / `--cap` read `.pcap`, `.cap`, `.pcapng` and `.hccapx`, pull out the 4-way handshake and produce ready-to-crack `WPA*02` lines. |
| **GPU hashcat** | `--hashcat` hands the job to a locally installed hashcat (choosing the right `-m` mode automatically); `--emit-hashcat` just prints the command. |

### 🎛️ Orchestrator (Hashgener)

| Command | What it does |
|---|---|
| **round-trip** | Generate 45 hashes of a string, pick one, crack it instantly. |
| **audit** | Hash + crack a list of passwords to measure strength, with a zxcvbn-style score and an optional **HTML report**. |
| **auto** | Detects whether the input is a hash (→ crack) or plain text (→ generate) and routes it. |
| **benchmark** | Candidates/sec per hash type (shows the md5-vs-bcrypt speed gap). |
| **dashboard** | A live, dependency-free terminal status board (potfile, type counts, speed). |
| **--mode** | `fast` / `standard` / `deep` smart profiles for the crack-based workflows. |

# Hash Types

**Raw digests:** MD4, MD5, SHA1, SHA224, SHA256, SHA384, SHA512, SHA3-256, SHA3-512, BLAKE2b, BLAKE2s, RIPEMD160, CRC32, ADLER32, NTLM
**Database:** MySQL 3.2.3 / 4.1, MSSQL 2000 / 2005, LanManager, Windows NT-Hash, Oracle11, Cisco Type 7
**Crypt / password:** DES / BSDi / BIG / Crypt16, MD5/SHA1/SHA256/SHA512 crypt, Sun MD5, Apr MD5, PHPASS, PBKDF2 (CTA / Dlitz / Atlassian / Django ×2 / Grub), SCRAM, BSD nthash, FSHP, **bcrypt, Argon2, scrypt**
**Structured:** JWT, NetNTLMv2, Kerberos (RC4 + AES), WPA/WPA2 (PMKID + handshake)

> Salted KDFs (bcrypt / Argon2 / Kerberos-AES / WPA) are intentionally slow and are cracked by verification — use a wordlist, not brute-force, and `--hashcat` for large jobs.

# Requirements

- **Python 3.10+** (tested on 3.10-3.14).
- Dependencies `passlib`, `bcrypt`, `argon2-cffi` and `cryptography` — **installed automatically** on first run, or ahead of time with `pip install -r requirements.txt`.
- Optional: a local **hashcat** install for `--hashcat` GPU hand-off.

# Installation

```sh
git clone https://github.com/TheDarkRoot/Hashgener.git
cd Hashgener
python3 Hashgener.py          # first run auto-installs dependencies
```

Install as a package (adds the `hashgener`, `hashgen`, `hasher` commands):

```sh
pip install .
hashgener --help
```

You can run it any of these equivalent ways:

```sh
python3 Hashgener.py ...       # launcher (keeps the folder layout working)
python3 -m hashgener ...        # module form
hashgener ...                   # console command (after pip install)
```

Project layout:

```
Hashgener/
├─ hashgener/              # the package (real code)
│  ├─ core/               # colors, UI widgets, dependency bootstrap, utils
│  ├─ modern/             # JWT, NetNTLMv2, Kerberos, WPA, capture parsing
│  ├─ data/               # bundled starter wordlist
│  ├─ generator.py        # hash generator (45 types)
│  ├─ cracker.py          # hash cracker (online + offline)
│  ├─ orchestrator.py     # unified entry point
│  └─ tui.py              # live dashboard
├─ Hashgener.py           # launcher
├─ Hashgen/Hashgen.py     # launcher (backward compatible)
├─ Hasher/Hasher.py       # launcher (backward compatible)
└─ tests/                 # 115 automated tests
```

# Usage

### Orchestrator

```sh
hashgener                               # interactive menu
hashgener gen -s "password123"          # generate 45 hashes
hashgener crack -H <hash>               # crack (type auto-detected)
hashgener auto <hash|text>              # detect and route
hashgener round-trip "monkey" --mode fast
hashgener audit --batch passwords.txt --type md5 --report report.html
hashgener benchmark md5 sha256 bcrypt
hashgener dashboard
```

### Generator (Hashgen)

```sh
hashgen -s "secret"                      # all 45 hashes
hashgen -s "secret" -a md5,sha256,bcrypt # pick algorithms
hashgen -s "msg" -a sha256 --hmac --key "k"   # HMAC
hashgen -s "pw" -a bcrypt --rounds 12         # cost / rounds
hashgen -s "x" -a md5 --iterations 2          # md5(md5(x))
hashgen -f big.iso -a sha256 -q               # -> "hash  path" (like sha256sum)
hashgen -f ./dir -r -a sha256 -q > sums.sha256
hashgen --check sums.sha256                    # verify files (OK / FAILED)
hashgen --jwt --key "secret" --payload '{"user":"admin"}'
hashgen -I 5f4dcc3b5aa765d61d8327deb882cf99    # identify a hash
```

### Cracker (Hasher)

```sh
hasher -H <hash>                               # auto-detect + crack
hasher -H <hash> -t sha256 --rules full        # rule mangling
hasher -H <hash> -t md5 --mask '?l?l?l?d?d'    # mask + ETA
hasher -f hashes.txt --username                # user:hash files
hasher --cap capture.pcapng -w rockyou.txt     # extract + crack a Wi-Fi handshake
hasher --cap capture.pcapng --hashcat -w rockyou.txt   # hand off to GPU hashcat
hasher --show                                  # list cracked (potfile)
hasher --export-pot out.txt --export-format hashcat
hasher -i                                      # full type & option reference
```

Each tool prints its own `--help` / `-i` with the complete flag list.

# Updating

- **Git checkout:** `git pull` in the repo folder.
- **Installed package:** `pip install -U .` (or `pip install -U hashgener`).
- What changed in each version: [CHANGELOG.md](CHANGELOG.md).

# Development

```sh
pip install -r requirements.txt
pip install pytest ruff
pytest -q          # 115 tests
ruff check .
```

GitHub Actions runs, for every push, pull request and tag: byte-compilation, an import check, **ruff** and the **pytest** suite on Python 3.10 / 3.11 / 3.12 / 3.13 / 3.14. [CONTRIBUTING.md](CONTRIBUTING.md) describes the layout and how to add a hash type, a modern cracker or a locale of the docs.

# Security

- This is a security tool; use it only where you are authorized. See the ethics notice above and [SECURITY.md](SECURITY.md).
- The cracker can query **third-party online databases**, which sends the hash (never the plaintext) to external services. Disable it with `--no-online` whenever that is not acceptable.
- Secrets passed on the command line (keys, API keys) are visible in your shell history — prefer environment variables (`HASHES_API_KEY`, `MD5DECRYPT_EMAIL`/`MD5DECRYPT_CODE`) where supported.
- How to report a vulnerability: [SECURITY.md](SECURITY.md).

# License

Released under the [GNU General Public License v3.0](LICENSE) © 2026 TheDarkRoot.
