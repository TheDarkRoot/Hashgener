# Security Policy

## Authorized use only

Hashgener is an offensive-security tool. Use it **only** on hashes, passwords, tokens and network captures that you **own** or that you have **explicit written permission** to test. Unauthorized password cracking and interception of network traffic are illegal in most jurisdictions. The author accepts no liability for misuse.

## Supported versions

Only the **latest release** receives fixes. Update with `git pull` or `pip install -U hashgener` before reporting an issue.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately:

- GitHub: **Security → Report a vulnerability** on [TheDarkRoot/Hashgener](https://github.com/TheDarkRoot/Hashgener/security/advisories/new), or
- Telegram: [@TheDarkRoot](https://t.me/TheDarkRoot).

Include the Hashgener version, your platform and Python version, and steps to reproduce. Remove any real hashes, tokens, passwords and personal data before sending logs. Fixes are released and credited in the [changelog](CHANGELOG.md) unless you prefer otherwise.

## Data handling

- **Online lookups send the hash, never the plaintext,** to third-party databases (nitrxgen, hashtoolkit, hashes.com, md5decrypt). On a public service, whoever runs it sees the hashes you query. Disable all of this with `--no-online`.
- **API keys and service credentials** are read from environment variables where possible (`HASHES_API_KEY`, `MD5DECRYPT_EMAIL`, `MD5DECRYPT_CODE`); a key passed on the command line is visible in your shell history and process list — prefer the environment variables.
- **Cracked results (potfile)** and **session checkpoints** are stored under your user data directory (`~/.local/share/tdr-hasher/`). They contain cracked plaintext passwords; treat them as sensitive and do not commit them. The project `.gitignore` already excludes `*.pot`, `*.restore` and audit reports.
- **Captures** (`.pcap` / `.pcapng` / `.hccapx`) and the handshakes extracted from them contain material that identifies specific networks and devices. Keep them private.
- The tool itself does not phone home; the only outbound traffic is the optional online lookups and the SecLists wordlist downloads (both from public endpoints, both disableable with `--no-online` / `--no-remote`).

## Cryptographic notes

- The salted and modern schemes (bcrypt, Argon2, scrypt, Kerberos AES, WPA) are deliberately slow by design; cracking them in pure Python is far slower than on a GPU. Use `--hashcat` to hand large jobs to a local hashcat install.
- The Kerberos (RC4 and AES) and WPA implementations are verified against hashcat's official example hashes and RFC 3962 key-derivation vectors in the test suite, so their output can be trusted to match standard tooling.

## Dependencies

- Runtime dependencies are `passlib`, `bcrypt`, `argon2-cffi` and `cryptography`, installed automatically on first run. Pin or vendor them yourself if you need an audited supply chain. There are no other third-party runtime dependencies.
