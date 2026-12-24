# Changelog

All notable changes to Hashgener are listed here. Versions follow [Semantic Versioning](https://semver.org/). What Hashgener can do is described in the [README](README.md).

## [4.3.0] — 2026-12-24

### Added
- **Hashgen (generator) 2.4.0:**
  - **HMAC** keyed hashing (`--hmac --key`) for any raw digest.
  - **Parametrised crypt** output: `--rounds`/`--cost` and `--salt` for bcrypt, sha256/512-crypt, Argon2, PBKDF2…
  - **Nested digests** (`--iterations N`, e.g. `md5(md5(x))`) and **base64** output (`--base64`).
  - **Streaming file & directory hashing** (`-f`, `-r`) that handles very large files without loading them into memory, with `sha256sum`-compatible output.
  - **Checksum verification** (`--check`) with `OK` / `FAILED` / `MISSING` and a script-friendly exit code.
  - **JWT signing** (`--jwt --key --payload --alg`).

## [4.2.1] — 2026-12-24

### Fixed
- Potfile cache silently failed for hash types whose value contains `:` (NetNTLMv2, Kerberos AS-REP). The parser now reads the type before the first `:` and the password after the last `:`, and stays compatible with legacy two-field (`hash:password`) lines.
- Removed the now-misleading per-file self-update from Hashgen; it points to `git pull` / `pip install -U` instead.
- Lint cleanups (unused imports/variables, import order).

## [4.2.0] — 2026-12-24

### Added
- **Capture parsing** — `--extract` / `--cap` read `.pcap`, `.cap`, `.pcapng` and `.hccapx`, extract the WPA/WPA2 4-way handshake and produce ready-to-crack `WPA*02` lines.
- **GPU hand-off** — `--hashcat` runs a locally installed hashcat, choosing the right `-m` mode automatically (Kerberos by etype/role, WPA 22000, JWT 16500, NetNTLMv2 5600, and the classic types).

## [4.1.0] — 2026-12-24

### Added
- **Kerberos AES** (etype 17/18): AS-REP roasting and Kerberoasting (hashcat modes 19600 / 19700 / 32100 / 32200), validated against hashcat's example hashes.
- **WPA/WPA2 4-way handshake** (`WPA*02`, EAPOL MIC) in addition to PMKID.

### Changed
- `cryptography` added to the auto-installed dependencies (for Kerberos AES / WPA AES-CMAC); the RC4 and PMKID paths stay stdlib-only.

## [4.0.0] — 2026-12-24

First unified-package release.

### Added
- **Real Python package** (`hashgener/`) with a shared `core/` (colors, dependency bootstrap, utils), `hashgener`/`hashgen`/`hasher` console commands and `python -m hashgener`.
- **Modern crackers:** JWT (HS256/384/512), NetNTLMv2 (5600), Kerberos RC4 (18200/13100) and WPA/WPA2 PMKID (22000).
- **Orchestrator workflows:** round-trip, password **audit** with a zxcvbn-style score and an HTML report, smart **auto** dispatch, **benchmark** and a live **dashboard** (TUI).

### Changed
- Dropped the old runtime monkey-patch bridge: the cracker now handles all 45 types natively, so the orchestrator is a clean dispatcher. Backward-compatible `Hashgener.py` / `Hashgen/Hashgen.py` / `Hasher/Hasher.py` launchers are kept.

### Fixed
- Broken SecLists repository URLs (`darkweb2017`, Spanish list) replaced with live lists (`rockyou-75`, `000webhost`).

## Earlier work

Before the package refactor the three tools shipped separately: **Hashgen** grew from a 45-type generator to add algorithm/category selection, verify mode, JSON/CSV/quiet output and the fully-automated dependency bootstrap; **Hasher** gained native cracking of all 45 types (including salted schemes), online databases, cached SecLists repos, rule/mask/hybrid/combinator attacks, sessions and potfile import/export.
