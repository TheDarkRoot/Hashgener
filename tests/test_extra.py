"""Extra coverage: UI widgets, colors, detection, orchestrator, robustness."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from hashgener import cracker as ha  # noqa: E402
from hashgener import generator as hg  # noqa: E402
from hashgener import orchestrator as orch  # noqa: E402
from hashgener.core import colors, ui  # noqa: E402
from hashgener.modern import ntlmv2, wpa  # noqa: E402


# ---------------- core.ui ----------------
def test_ui_strip_and_vlen():
    ui.configure(True)
    colored = f"{ui.GG}hello{ui.W}"
    assert ui.strip_ansi(colored) == "hello"
    assert ui.vlen(colored) == 5
    assert ui.vlen("plain") == 5


@pytest.mark.parametrize("align", ["left", "right", "center"])
def test_ui_pad_visible_width(align):
    ui.configure(True)
    cell = f"{ui.RR}ab{ui.W}"           # 2 visible chars, many ANSI bytes
    padded = ui.pad(cell, 10, align)
    assert ui.vlen(padded) == 10         # alignment is on *visible* width


def test_ui_bar_clamps_and_sizes():
    ui.configure(False)                  # no color -> plain glyphs
    assert ui.vlen(ui.bar(0.0, 20)) == 20
    assert ui.vlen(ui.bar(1.0, 20)) == 20
    assert ui.vlen(ui.bar(2.0, 20)) == 20   # over-range clamps to full width
    assert ui.vlen(ui.bar(-5, 20)) == 20


def test_ui_formatters():
    assert ui.fmt_rate(2_500_000) == "2.50 MH/s"
    assert ui.fmt_rate(2500).endswith("kH/s")
    assert ui.fmt_rate(42) == "42 H/s"
    assert ui.fmt_eta(0) == "00:00"
    assert ui.fmt_eta(125) == "02:05"
    assert ui.fmt_eta(3661) == "1:01:01"
    assert ui.fmt_count(1234567) == "1,234,567"


def test_ui_progress_line_has_bar_and_pct():
    ui.configure(False)
    line = ui.progress_line(500, 1.0, 1000)
    assert "50.0%" in line and "500" in line


def test_ui_panel_borders_align():
    ui.configure(False)
    out = ui.panel("Title", ["a", "longer line here", "b"]).splitlines()
    widths = {ui.vlen(ln) for ln in out}
    assert len(widths) == 1              # every border row is the same width


def test_ui_table_columns_align():
    ui.configure(False)
    out = ui.table(["A", "BB"], [["1", "22"], ["333", "4"]]).splitlines()
    # header + rule + 2 rows
    assert len(out) == 4


# ---------------- core.colors ----------------
def test_colors_decisions():
    assert colors.should_color(no_color=True) is False
    assert colors.should_color(structured=True) is False


def test_colors_no_color_env(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert colors.supports_color() is False


def test_colors_apply_reset_is_pure():
    g = {}
    colors.apply(g, True)
    assert g["W"] == "\033[0m"           # real reset, not '0;1'
    g2 = {}
    colors.apply(g2, False)
    assert g2["W"] == "" and g2["GG"] == ""


# ---------------- generator ----------------
@pytest.mark.parametrize("h,expected", [
    ("$2b$12$" + "a" * 53, ["bcrypt"]),
    ("$argon2id$v=19$m=65536,t=3,p=4$abc$def", ["Argon2"]),
    ("$6$salt$hash", ["SHA512 Crypt"]),
    ("$1$salt$hash", ["MD5 Crypt"]),
    ("*" + "A" * 40, ["MySQL 4.1"]),
    ("1" * 32, ["MD5", "MD4", "Windows NT-Hash"]),
    ("12345678", ["CRC32", "ADLER32"]),
    ("not a hash!!", []),
])
def test_generator_guess_type(h, expected):
    assert hg.guess_type(h) == expected


def test_generator_resolve_labels():
    assert hg.resolve_labels("md5,sha256") == ["MD5", "SHA256"]
    assert hg.resolve_labels("raw") == hg.RAW_ORDER
    assert len(hg.resolve_labels("all")) == len(hg.ORDER)
    assert len(hg.resolve_labels(None)) == len(hg.ORDER)


def test_generator_resolve_labels_unknown_exits():
    with pytest.raises(SystemExit):
        hg.resolve_labels("definitely-not-an-algo")


def test_generator_verify_detects_md5():
    import hashlib
    target = hashlib.md5(b"secret").hexdigest()
    assert "MD5" in hg.verify(b"secret", target)


def test_generator_compute_checksums():
    v, ok = hg.compute("CRC32", b"hello world")
    assert ok and v == "0d4a1185"


# ---------------- cracker detection ----------------
@pytest.mark.parametrize("h,expected", [
    ("$6$a$b", "sha512_crypt"),
    ("$5$a$b", "sha256_crypt"),
    ("$1$a$b", "md5_crypt"),
    ("$apr1$a$b", "apr_md5_crypt"),
    ("$2y$10$" + "x" * 53, "bcrypt"),
    ("$argon2i$v=19$x", "argon2"),
    ("{PKCS5S2}abcdef", "atlassian_pbkdf2_sha1"),
    ("pbkdf2_sha256$123$s$h", "django_pbkdf2_sha256"),
])
def test_cracker_detect_prefix(h, expected):
    assert ha._detect_prefix(h) == expected


def test_cracker_parse_pot_line():
    assert ha._parse_pot_line("md5:5f4dcc3b:password") == ("md5", "5f4dcc3b", "password")
    # legacy 2-field
    assert ha._parse_pot_line("deadbeef:secret") == ("", "deadbeef", "secret")
    # type + hash that itself contains ':'
    t, _h, pw = ha._parse_pot_line("netntlmv2:u::d:aa:bb:cc:monkey")
    assert t == "netntlmv2" and pw == "monkey"
    assert ha._parse_pot_line("") is None


def test_cracker_norm_case():
    assert ha._norm("mysql41", "*abc") == "*ABC"
    assert ha._norm("ntlm", "ABCDEF") == "abcdef"


def test_cracker_resolve_remote_targets():
    assert ha.resolve_remote_targets("all") == list(ha.REMOTE_REPOS.items())
    assert ha.resolve_remote_targets("seclists-shortlist")[0][0] == "seclists-shortlist"
    assert ha.resolve_remote_targets("https://x/y")[0] == ("custom-url", "https://x/y")


# ---------------- cracker attack primitives ----------------
def test_mask_parse_and_count():
    assert ha.mask_total_combos("?d?d") == 100
    assert ha.mask_total_combos("ab?d") == 10
    pools = ha.parse_mask("?d??x")        # ?? -> literal '?'
    assert pools[1] == "?" and pools[2] == "x"


def test_rule_levels_are_supersets():
    light = set(ha.apply_rules("test", "light"))
    standard = set(ha.apply_rules("test", "standard"))
    full = set(ha.apply_rules("test", "full"))
    assert light <= standard <= full
    assert "test" in light and "Test" in light


@pytest.mark.parametrize("rule,expected", [
    ("u", "HELLO"), ("c", "Hello"), ("r", "olleh"),
    ("d", "hellohello"), ("$!", "hello!"), ("^x", "xhello"),
    ("so0", "hell0"), ("@l", "heo"),
])
def test_apply_rule_ops(rule, expected):
    assert ha.apply_rule_ops("hello", ha.parse_rule_line(rule)) == expected


# ---------------- orchestrator ----------------
def test_strength_score_cracked_vs_strong():
    s_weak, _lbl_weak, _ = orch.strength_score("123456", True, "repo:seclists-shortlist")
    s_strong, _, ent = orch.strength_score("Zx9$kQ!7mN2&vLpW", False, None)
    assert s_weak == 0 and s_strong >= 3 and ent > 60


def test_label_to_htype_and_make_hash():
    assert orch.label_to_htype(hg, ha, "MD5") == "md5"
    assert orch.make_hash(ha, "md5", "secret") == ha.digest_line("md5", "secret")


def test_expand_mode_args():
    out = orch.expand_mode_args(["-H", "x", "--mode", "fast"])
    assert "--remote-wl" in out and "seclists-shortlist" in out and "--mode" not in out


def test_expand_mode_args_invalid_exits():
    with pytest.raises(SystemExit):
        orch.expand_mode_args(["--mode", "nope"])


def test_get_opt_extracts_value():
    val, rest = orch._get_opt(["a", "--mode", "deep", "b"], "--mode", "standard")
    assert val == "deep" and rest == ["a", "b"]
    val2, rest2 = orch._get_opt(["a", "b"], "--mode", "standard")
    assert val2 == "standard" and rest2 == ["a", "b"]


def test_auto_type_prefers_common(monkeypatch):
    # ambiguous 32-hex, non-interactive -> md5 preferred
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert orch._auto_type(ha, "a" * 32) == "md5"


# ---------------- modern detect hardening ----------------
def test_modern_detect_rejects_malformed():
    assert ntlmv2.detect("user::DOM:1122:" + "a" * 32 + ":zzzz") is False   # non-hex blob
    assert ntlmv2.detect("user::DOM:1122:" + "a" * 32 + ":aabb") is True
    assert wpa.detect("WPA*02*" + "a" * 32 + "*ap*sta*essid*nonce*short*00") is False


# ---------------- capture robustness ----------------
def test_capture_garbage_returns_empty(tmp_path):
    p = tmp_path / "junk.bin"
    p.write_bytes(os.urandom(2000))
    assert ha._capture.parse_file(str(p)) == []        # must not raise


def test_capture_truncated_hccapx(tmp_path):
    p = tmp_path / "t.hccapx"
    p.write_bytes(b"HCPX" + b"\x00" * 50)              # too short for a record
    assert ha._capture.parse_file(str(p)) == []


def test_capture_missing_file_raises(tmp_path):
    with pytest.raises(OSError):
        ha._capture.parse_file(str(tmp_path / "nope.pcap"))
