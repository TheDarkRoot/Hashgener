# Hashgener

**Unified hash toolkit — a 45-algorithm generator (Hashgen), an all-in-one cracker (Hasher), and an orchestrator (Hashgener) that drives both.**

Fully automated: on first run the required Python packages are installed silently, so you never see a *"module missing / pip install X"* prompt. If a package can't be installed (e.g. offline), the tool keeps working and only the affected algorithm is skipped cleanly.

```
Hashgener/
├─ hashgener/              # the installable package (real code lives here)
│  ├─ core/               # shared colors, dependency bootstrap, utils
│  ├─ modern/             # JWT, NetNTLMv2, Kerberos RC4, WPA-PMKID crackers
│  ├─ generator.py        # hash generator (45 types)
│  ├─ cracker.py          # hash cracker (all types, online + offline)
│  ├─ orchestrator.py     # unified entry point
│  └─ tui.py              # live dashboard
├─ Hashgener.py           # launcher  (python Hashgener.py ...)
├─ Hashgen/Hashgen.py     # launcher  (backward compatible)
└─ Hasher/Hasher.py       # launcher  (backward compatible)
```

Run it any of these ways — all equivalent:

```bash
python Hashgener.py ...        # launcher script (keeps the old layout working)
python -m hashgener ...         # module form
hashgener ...                   # console command (after `pip install .`)
```

---

## ⚠️ Ethics & legal notice

This is a security tool for **authorized use only**. Use it exclusively on hashes and passwords that **you own** or that you have **explicit written permission** to test. Unauthorized password cracking is illegal in most jurisdictions.

Note on privacy: the cracker can query **third-party online databases**. This sends the hash (not the plaintext) to external services. Disable it with `--no-online` whenever that is not acceptable.

The authors assume no liability for misuse.

---

## Requirements

- Python 3.9+
- Optional (auto-installed): `passlib`, `bcrypt`, `argon2-cffi`

## Install

```bash
git clone https://github.com/TheDarkRoot/Hashgener.git
cd Hashgener
python3 Hashgener.py            # first run auto-installs dependencies
```

Install as a package (adds `hashgener`, `hashgen`, `hasher` commands):

```bash
pip install .
hashgener --help
```

Or use the helper launcher (Linux / Termux):

```bash
bash install.sh
```

Docker:

```bash
docker build -t hashgener .
docker run --rm -it hashgener --help
```

---

## Quick start

```bash
# Interactive menu
python3 Hashgener.py

# Generate 45 hashes of a string
python3 Hashgener.py gen -s "password123"

# Crack a hash (type auto-detected; all 45 types supported)
python3 Hashgener.py crack -H 5f4dcc3b5aa765d61d8327deb882cf99

# Smart dispatch: hash -> crack, text -> generate
python3 Hashgener.py auto 5f4dcc3b5aa765d61d8327deb882cf99

# Password strength audit with an HTML report
python3 Hashgener.py audit --batch passwords.txt --type md5 --report report.html

# Benchmark attack speed per algorithm
python3 Hashgener.py benchmark md5 sha256 bcrypt
```

---

## Hashgener (orchestrator)

| Command | What it does |
|---|---|
| `gen [args]` | Run **Hashgen** with all its flags |
| `crack [args]` | Run **Hasher** with all its flags |
| `round-trip <text>` | Generate 45 hashes, pick one, crack it instantly |
| `audit [words] [--batch f]` | Hash + crack each password → strength scorecard |
| `auto <hash\|text>` | Detect and route automatically |
| `benchmark [types...]` | Candidates/sec per hash type |
| `dashboard` | Live terminal status board (potfile, types, speed) |
| *(no args)* | Interactive menu |

**Smart modes** (for `crack` / `round-trip` / `auto` / `audit`):

- `--mode fast` — shortlist repo (quick)
- `--mode standard` — all repos + light rules
- `--mode deep` — all repos + full leetspeak rules + hybrid mask (`?d?d`)

**Audit** options: `--type <htype>`, `--batch <file>`, `--report <file.html>`, `--online`.
The audit scores each password with a zxcvbn-style heuristic (pool entropy + common-pattern penalty), capped low when the cracker actually finds it.

---

## Hashgen (generator)

```bash
python3 Hashgen/Hashgen.py -s "secret"                      # all 45 hashes
python3 Hashgen/Hashgen.py -s "secret" -a md5,sha256        # pick algorithms
python3 Hashgen/Hashgen.py -s "secret" -a crypt             # a whole category
python3 Hashgen/Hashgen.py -s "secret" --verify <hash>      # verify a match
echo "secret" | python3 Hashgen/Hashgen.py -a sha256 -q

# keyed, parametrised and encoded output
python3 Hashgen/Hashgen.py -s "msg" -a sha256 --hmac --key "k"   # HMAC
python3 Hashgen/Hashgen.py -s "pw" -a bcrypt --rounds 12         # cost/rounds
python3 Hashgen/Hashgen.py -s "x" -a md5 --iterations 2          # md5(md5(x))
python3 Hashgen/Hashgen.py -s "hi" -a sha256 --base64           # base64 output

# files & checksums (streaming, handles huge files)
python3 Hashgen/Hashgen.py -f big.iso -a sha256 -q              # -> "hash  path"
python3 Hashgen/Hashgen.py -f ./dir -r -a sha256 -q > sums.sha256
python3 Hashgen/Hashgen.py --check sums.sha256                   # verify (OK/FAILED)

# sign a JWT
python3 Hashgen/Hashgen.py --jwt --key "secret" --payload '{"user":"admin"}'
```

Flags: `-a/--algo`, `-f/--file`, `-r/--recursive`, `--batch`, `--verify`, `--check`, `--hmac`/`--key`, `--rounds`/`--salt`, `--iterations`, `--base64`, `--jwt`/`--payload`/`--alg`, `--json`, `--csv`, `-q/--quiet`, `--upper`, `-I/--identify`, `-o/--output`.

## Hasher (cracker)

Attack chain: **potfile → online DBs → cached remote repos (SecLists + regional-tr) → local wordlist**, then optional mask / hybrid / combinator / brute-force.

```bash
python3 Hasher/Hasher.py -H <hash>                         # auto-detect + crack
python3 Hasher/Hasher.py -H <hash> -t sha256 --rules full  # rule mangling
python3 Hasher/Hasher.py -H <hash> -t md5 --mask '?l?l?l?d?d'   # mask + ETA
python3 Hasher/Hasher.py -f hashes.txt --username          # user:hash files
python3 Hasher/Hasher.py --show                            # list cracked (potfile)
python3 Hasher/Hasher.py -H <hash> -t bcrypt --emit-hashcat     # GPU handoff cmd
python3 Hasher/Hasher.py --export-pot out.txt --export-format hashcat
python3 Hasher/Hasher.py --import-pot external.pot
```

Highlights: 45 hash types natively (including salted bcrypt/argon2/scrypt/crypt via verify), `--rules`/`--rules-file` (hashcat-style), `--mask`/`--hybrid`/`--combinator`, `--stdin`, `--session`/`--restore`, `--json`/`--csv`/`-o`, multi-wordlist & directories, pre-run time estimates, and a `hashcat`/`john` command emitter for GPU offload.

### Supported hash types (45)

**Raw digests:** MD4, MD5, SHA1, SHA224, SHA256, SHA384, SHA512, SHA3-256, SHA3-512, BLAKE2b, BLAKE2s, RIPEMD160, CRC32, ADLER32, NTLM
**Database:** MySQL 3.2.3 / 4.1, MSSQL 2000 / 2005, LanManager, Windows NT-Hash, Oracle11, Cisco Type 7
**Crypt / password:** DES / BSDi / BIG / Crypt16, MD5/SHA1/SHA256/SHA512 crypt, Sun MD5, Apr MD5, PHPASS, PBKDF2 (CTA/Dlitz/Atlassian/Django×2/Grub), SCRAM, BSD nthash, FSHP, **bcrypt, Argon2, scrypt**

> Salted KDFs (bcrypt/argon2/…) are cracked by verification and are intentionally slow — use a wordlist, not brute-force. For large jobs, use `--emit-hashcat` to hand off to a GPU.

### Modern / structured formats

In addition to the 45 classic types, the cracker handles four structured formats (auto-detected, cracked via wordlist/rules/mask):

| Type | `-t` name | hashcat modes | Input format |
|---|---|---|---|
| **JWT** (HS256/384/512) | `jwt` | — | the full `eyJ...` token |
| **NetNTLMv2** | `netntlmv2` | 5600 | `user::domain:challenge:ntproof:blob` |
| **Kerberos RC4** | `krb5` | 18200 / 13100 | `$krb5asrep$23$...` / `$krb5tgs$23$...` |
| **Kerberos AES128/256** | `krb5` | 19600 / 19700 / 32100 / 32200 | `$krb5tgs$18$u$realm$chk$edata` etc. |
| **WPA/WPA2 PMKID** | `wpa` | 22000 (WPA\*01) | `WPA*01*PMKID*AP*STA*ESSID***` |
| **WPA/WPA2 handshake** | `wpa` | 22000 (WPA\*02) | `WPA*02*MIC*AP*STA*ESSID*ANONCE*EAPOL*MP` |

Kerberos AES and WPA key-version-3 (AES-CMAC) use the `cryptography` package (auto-installed). The Kerberos RC4/AES implementations are validated against hashcat's official example hashes.

### Capture files (live 4-way handshakes)

Extract WPA/WPA2 handshakes straight from captures — `.pcap`, `.cap`, `.pcapng`, and `.hccapx`:

```bash
python3 Hasher/Hasher.py --extract capture.pcapng          # print the WPA*02 lines
python3 Hasher/Hasher.py --cap capture.pcapng -w rockyou.txt   # extract AND crack
python3 Hasher/Hasher.py --cap handshake.hccapx -w rockyou.txt
```

The parser handles classic libpcap (raw 802.11 or radiotap), pcapng Enhanced Packet Blocks, and hccapx. For damaged or unusual captures, `hcxpcapngtool` remains the most robust converter.

### GPU hand-off to hashcat

If hashcat is installed, `--hashcat` hands the job straight to it (GPU speed), picking the right `-m` mode automatically — including Kerberos (by etype/AS-REP vs TGS), WPA (22000), JWT (16500) and NetNTLMv2 (5600):

```bash
python3 Hasher/Hasher.py -H '$krb5tgs$18$...' --hashcat -w rockyou.txt
python3 Hasher/Hasher.py --cap capture.pcapng --hashcat -w rockyou.txt
python3 Hasher/Hasher.py -H <hash> -t md5 --emit-hashcat     # just print the command
```

```bash
python3 Hasher/Hasher.py -H "eyJhbGciOiJIUzI1NiJ9.e30.sig" -w rockyou.txt   # JWT secret
python3 Hasher/Hasher.py -H '$krb5asrep$23$user@REALM:...' -w rockyou.txt   # AS-REP roast
```

---

## Development

```bash
pip install -r requirements.txt
pip install pytest ruff
pytest -q          # round-trip & identify tests
ruff check .
```

CI runs on every push (see `.github/workflows/ci.yml`).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
Author: [TheDarkRoot](https://github.com/TheDarkRoot)
