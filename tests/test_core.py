"""Tests for the hashgener package: core, generator, cracker, and modern crackers."""
from __future__ import annotations

import hashlib
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from hashgener import cracker as ha  # noqa: E402
from hashgener import generator as hg  # noqa: E402
from hashgener.core import util  # noqa: E402
from hashgener.modern import jwt, kerberos, ntlmv2, wpa  # noqa: E402

RAW_TYPES = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
             "sha3_256", "sha3_512", "blake2b", "blake2s"]


# ---- core ----
def test_core_md4_and_is_hex():
    assert len(util.md4_hex(b"abc")) == 32
    # Valid hex: mixed, all-digit, all-letter (all are legal hash shapes).
    assert util.is_hex("deadbee1")
    assert util.is_hex("123456")          # all digits is still hex
    assert util.is_hex("abcdef")          # all letters is still hex
    assert not util.is_hex("")            # empty
    assert not util.is_hex("xyz123")      # non-hex letter
    assert util.hexish("123456")          # backwards-compatible alias


def test_identify_all_digit_and_all_letter_hashes():
    """Regression: all-digit / all-letter hex hashes must still be detected."""
    assert ha.identify("1" * 32) == ["md4", "md5", "nthash", "lmhash", "ntlm"]
    assert ha.identify("a" * 32) == ["md4", "md5", "nthash", "lmhash", "ntlm"]
    assert ha.identify("9" * 40) == ["sha1", "ripemd160"]
    assert ha.identify("12345678") == ["crc32", "adler32"]   # all-digit CRC32
    assert hg.guess_type("1" * 32) == ["MD5", "MD4", "Windows NT-Hash"]
    assert hg.guess_type("12345678") == ["CRC32", "ADLER32"]  # all-digit CRC32


def test_potfile_handles_colons(tmp_path):
    """Regression: potfile cache must work for hashes containing ':' (NetNTLMv2/Kerberos)."""
    pot = str(tmp_path / "t.pot")
    nt = ntlmv2.make_example("monkey")
    ha.pot_save("netntlmv2", nt, "monkey", pot)
    ha.pot_save("md5", "5f4dcc3b5aa765d61d8327deb882cf99", "password", pot)
    assert ha.pot_lookup("netntlmv2", nt, pot) == "monkey"
    assert ha.pot_lookup("md5", "5f4dcc3b5aa765d61d8327deb882cf99", pot) == "password"
    # legacy two-field (imported hashcat pot) line still resolves
    with open(pot, "a") as f:
        f.write("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824:hello\n")
    assert ha.pot_lookup("sha256",
                         "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", pot) == "hello"


def test_hashgen_order_is_45():
    assert len(hg.ORDER) == 45


# ---- raw digests ----
@pytest.mark.parametrize("htype", RAW_TYPES)
def test_digest_matches_hashlib(htype):
    assert ha.digest_line(htype, "password") == hashlib.new(htype, b"password").hexdigest()


@pytest.mark.parametrize("htype", RAW_TYPES)
def test_roundtrip_raw(htype):
    target = ha.digest_line(htype, "monkey")
    assert ha.crack_wordlist(htype, target, ["foo", "monkey", "bar"], quiet=True) == "monkey"


def test_generator_matches_cracker_md5():
    val, ok = hg.compute("MD5", b"secret")
    assert ok and val == ha.digest_line("md5", "secret")


# ---- Hashgen 2.4 features: HMAC / base64 / iterations / rounds / files / JWT ----
def test_gen_hmac():
    import hashlib as _h
    import hmac as _hm
    val, ok = hg.compute("SHA256", b"message", hmac_key="secret")
    assert ok and val == _hm.new(b"secret", b"message", _h.sha256).hexdigest()


def test_gen_base64():
    import base64 as _b
    import hashlib as _h
    val, ok = hg.compute("SHA256", b"hi", b64=True)
    assert ok and val == _b.b64encode(_h.sha256(b"hi").digest()).decode()


def test_gen_iterations():
    import hashlib as _h
    val, ok = hg.compute("MD5", b"x", iterations=2)
    expected = _h.md5(_h.md5(b"x").hexdigest().encode()).hexdigest()
    assert ok and val == expected


def test_gen_bcrypt_rounds():
    if not hg.HAVE_PASSLIB:
        import pytest as _p
        _p.skip("passlib not installed")
    val, ok = hg.compute("bcrypt", b"pw", rounds=5)
    assert ok and val.startswith("$2b$05$")


def test_gen_file_hash_and_check(tmp_path):
    import hashlib as _h
    f = tmp_path / "data.bin"
    f.write_bytes(b"hello world")
    got = hg.hash_file(str(f), "SHA256")
    assert got == _h.sha256(b"hello world").hexdigest()
    # checksum verify
    sums = tmp_path / "sums.sha256"
    sums.write_text(f"{got}  {f}\n")
    assert hg.check_files(str(sums), "SHA256", quiet=True) == 0
    f.write_bytes(b"tampered")
    assert hg.check_files(str(sums), "SHA256", quiet=True) == 1


def test_gen_jwt_sign_roundtrip():
    from hashgener.modern import jwt as _j
    tok = _j.sign({"user": "admin"}, "monkey", "HS256")
    assert ha.identify(tok) == ["jwt"]
    assert ha.crack_wordlist("jwt", tok, ["foo", "monkey", "bar"], quiet=True) == "monkey"


# ---- detection ----
def test_identify_common():
    assert ha.identify("5f4dcc3b5aa765d61d8327deb882cf99") == ["md4", "md5", "nthash", "lmhash", "ntlm"]
    assert ha.identify("$6$abc$def") == ["sha512_crypt"]
    assert ha.identify("$2b$12$" + "a" * 53) == ["bcrypt"]


# ---- salted / crypt ----
@pytest.mark.parametrize("scheme", ["md5_crypt", "sha256_crypt", "sha512_crypt", "phpass", "bcrypt"])
def test_roundtrip_salted(scheme):
    if not ha.HAVE_PASSLIB:
        pytest.skip("passlib not installed")
    target = ha.get_crypt_handler(ha.VERIFY_SCHEMES[scheme]).hash("monkey")
    assert ha.crack_wordlist(scheme, target, ["foo", "monkey", "bar"], quiet=True) == "monkey"


# ---- attack modes ----
def test_mask():
    target = ha.digest_line("md5", "ab12")
    found, _ = ha.crack_stream("md5", target, ha.iter_mask("?l?l?d?d"), quiet=True, label="mask")
    assert found == "ab12"


def test_rule_ops():
    assert ha.apply_rule_ops("hello", ha.parse_rule_line("$1")) == "hello1"
    assert ha.apply_rule_ops("hello", ha.parse_rule_line("c")) == "Hello"
    assert ha.apply_rule_ops("hello", ha.parse_rule_line("so0")) == "hell0"


# ---- modern crackers (JWT / NetNTLMv2 / Kerberos RC4 / WPA PMKID) ----
MODERN = [
    ("jwt", jwt, {}),
    ("netntlmv2", ntlmv2, {}),
    ("krb5", kerberos, {}),
    ("wpa", wpa, {}),
]


@pytest.mark.parametrize("htype,mod,kw", MODERN)
def test_modern_roundtrip(htype, mod, kw):
    line = mod.make_example("monkey", **kw)
    assert ha.identify(line) == [htype]
    found = ha.crack_wordlist(htype, line, ["foo", "monkey", "bar"], quiet=True)
    assert found == "monkey"


@pytest.mark.parametrize("htype,mod,kw", MODERN)
def test_modern_negative(htype, mod, kw):
    line = mod.make_example("s3cr3t-unlikely", **kw)
    found = ha.crack_wordlist(htype, line, ["foo", "bar", "baz"], quiet=True)
    assert found is None


def test_kerberos_rc4_tgs_usage():
    line = kerberos.make_example("monkey", usage=2)
    assert ha.crack_wordlist("krb5", line, ["monkey"], quiet=True) == "monkey"


# ---- Kerberos AES validated against REAL hashcat example hashes (password 'hashcat') ----
_DATA = os.path.join(os.path.dirname(__file__), "data")


def _load_vectors(fname):
    out = []
    with open(os.path.join(_DATA, fname)) as f:
        for ln in f:
            ln = ln.strip()
            if ln and "|" in ln:
                out.append(tuple(ln.split("|", 1)))
    return out


@pytest.mark.parametrize("mode,line", _load_vectors("kerberos_vectors.txt"))
def test_kerberos_real_vectors(mode, line):
    """RC4 (18200) and AES128/256 AS-REP/TGS (19600/19700/32100/32200)."""
    assert ha.identify(line) == ["krb5"]
    assert ha.crack_wordlist("krb5", line, ["wrong", "hashcat", "nope"], quiet=True) == "hashcat"


@pytest.mark.parametrize("label,line", _load_vectors("wpa_vectors.txt"))
def test_wpa_real_pmkid(label, line):
    assert ha.identify(line) == ["wpa"]
    assert ha.crack_wordlist("wpa", line, ["hashcat", "hashcat!", "x"], quiet=True) == "hashcat!"


@pytest.mark.parametrize("keyver", [1, 2])
def test_wpa_handshake_roundtrip(keyver):
    line = wpa.make_handshake_example("monkey", keyver=keyver)
    assert ha.identify(line) == ["wpa"]
    assert ha.crack_wordlist("wpa", line, ["foo", "monkey", "bar"], quiet=True) == "monkey"


# ---- capture parsing (.hccapx / .pcap / .pcapng) ----
import _capbuild  # noqa: E402

from hashgener.modern import capture  # noqa: E402


@pytest.mark.parametrize("builder", ["build_hccapx", "build_pcap", "build_pcapng"])
def test_capture_extract_and_crack(tmp_path, builder):
    blob = getattr(_capbuild, builder)("monkey", "TestNet", "aabbccddeeff", "112233445566")
    p = tmp_path / "cap.bin"
    p.write_bytes(blob)
    lines = capture.parse_file(str(p))
    assert len(lines) >= 1
    assert any(ha.crack_wordlist("wpa", ln, ["foo", "monkey", "bar"], quiet=True) == "monkey"
               for ln in lines)


# ---- hashcat mode mapping ----
def test_hashcat_modes():
    assert ha.hashcat_mode("md5") == 0
    assert ha.hashcat_mode("bcrypt") == 3200
    assert ha.hashcat_mode("jwt") == 16500
    assert ha.hashcat_mode("wpa") == 22000
    assert ha.hashcat_mode("netntlmv2") == 5600
    assert ha.hashcat_mode("krb5", "$krb5asrep$23$u@R:a$b") == 18200
    assert ha.hashcat_mode("krb5", "$krb5tgs$18$u$r$c$e") == 19700
    assert ha.hashcat_mode("krb5", "$krb5asrep$18$u$r$c$e") == 32200
