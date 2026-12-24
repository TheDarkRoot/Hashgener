# Contributing to Hashgener

Contributions, bug reports and new features are welcome.

## Design Principles

1. **Few, well-defined dependencies, auto-installed:** runtime code relies only on `passlib`, `bcrypt`, `argon2-cffi` and `cryptography`, and these are installed automatically on first run (`hashgener/core/bootstrap.py`). If a dependency can't be installed the tool must keep working and only the affected algorithm may degrade — never crash and never nag the user to `pip install`.
2. **Python 3.10+ compatible syntax.**
3. **Memory-friendly:** hash files by streaming (`hashgen -f`), never by loading the whole file into memory.
4. **Correctness is validated against reality:** cryptographic implementations (Kerberos RC4/AES, WPA, NetNTLMv2, JWT) are tested against hashcat's official example hashes or RFC vectors, not only self-generated ones.
5. **Security hygiene:** never print or log API keys, secrets or passwords. The online lookups send only the hash (never the plaintext) to third parties, and `--no-online` must always turn them off.
6. **English in code:** comments, docstrings and messages are in English.

## Project Layout

```
hashgener/              the package (real code)
├─ core/
│  ├─ colors.py         shared ANSI color system (apply(globals(), enabled))
│  ├─ bootstrap.py      silent dependency auto-installer (ensure(...))
│  └─ util.py           md4, hexish and other small helpers
├─ generator.py         Hashgen — generation, HMAC, files/checksums, JWT signing
├─ cracker.py           Hasher — the full attack pipeline and all hash types
├─ orchestrator.py      Hashgener — menu + gen/crack/round-trip/audit/auto/benchmark/dashboard
├─ tui.py               live terminal dashboard (stdlib only)
└─ modern/
   ├─ jwt.py            JWT HMAC-secret cracker + signer
   ├─ ntlmv2.py         NetNTLMv2 (5600)
   ├─ kerberos.py       Kerberos RC4 + AES (18200/13100/19600/19700/32100/32200)
   ├─ wpa.py            WPA/WPA2 PMKID + 4-way handshake (22000)
   └─ capture.py        .pcap / .pcapng / .hccapx -> WPA*02 lines

Hashgener.py            launcher -> hashgener.orchestrator
Hashgen/Hashgen.py      launcher -> hashgener.generator
Hasher/Hasher.py        launcher -> hashgener.cracker
tests/                  the test suite and synthetic-capture / vector fixtures
```

- The three tools share **one** color system and **one** dependency bootstrap through `hashgener/core`. Add new shared helpers there, not in each module.
- The cracker handles all 45 classic types natively (salted schemes via passlib `verify`). The orchestrator calls the generator and cracker as ordinary package modules — there is **no** runtime monkey-patching.

## Running the Tests and Checks

```sh
pip install -r requirements.txt
pip install pytest ruff
pytest -q
ruff check .
```

GitHub Actions runs, for every push, pull request and tag:

| Check | What it catches |
|---|---|
| **Byte-compile + import check** | syntax errors and broken package wiring |
| **Ruff** | unused code, import order, common bugs |
| **Pytest** on Python 3.10 / 3.11 / 3.12 / 3.13 / 3.14 | behavior and crypto regressions |

Rules: new features come with tests. Cryptographic additions must include a test with a known vector (a hashcat example hash or an RFC vector) wherever one exists — see `tests/data/` and `tests/test_core.py`.

## Adding a Classic Hash Type

1. **Generator:** add it to `BUILTIN` (raw digests) or `PASSLIB` (crypt schemes) in `hashgener/generator.py`, and to the right list in `RAW_ORDER` / `DB_ORDER` / `CRYPT_ORDER`.
2. **Cracker:** make sure `digest_line` (raw) or `VERIFY_SCHEMES` (salted) in `hashgener/cracker.py` handles it, and add detection to `identify` / `_detect_prefix` and an alias to `TYPE_ALIASES`.
3. Add a round-trip test (generate → crack) and, for raw digests, a check that it matches `hashlib`.

## Adding a Modern / Structured Cracker

1. Create `hashgener/modern/<name>.py` exposing `HTYPE`, `detect(line) -> bool`, `make_checker(line) -> callable(candidate) -> bool`, and `make_example(...)` for tests.
2. Register the module and its aliases in `hashgener/modern/__init__.py` (`_MODULES`, `ALIASES`).
3. Validate the crypto against a **real** vector (hashcat example hash or RFC) in `tests/`, not only a self-generated one.
4. Add the hashcat mode mapping in `cracker.HASHCAT_MODES` / `hashcat_mode()` so `--hashcat` and `--emit-hashcat` work.

## Updating the Documentation

- `README.md` (English) and `README.tr.md` (Turkish) must stay in sync; update both.
- Add a `CHANGELOG.md` entry for every user-visible change.
- Bump the version in `hashgener/__init__.py`, `hashgener/orchestrator.py`, `pyproject.toml`, and the component (`generator.py` / `cracker.py`) you changed.
