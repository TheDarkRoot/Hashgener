"""Synthetic WPA capture builders for tests (hccapx / pcap / pcapng)."""
from __future__ import annotations

import hashlib
import hmac
import struct

from hashgener.modern import wpa


def build_handshake(psk, essid, ap, sta, keyver=2):
    anonce = bytes(range(64, 96))
    snonce = bytes(range(96, 128))

    def eapol(nonce, mic=b"\x00" * 16, ack=False, mic_set=False):
        f = bytearray(121)
        f[0] = 2
        f[1] = 3
        f[2:4] = struct.pack(">H", 117)
        f[4] = 2
        ki = keyver | (1 << 7 if ack else 0) | (1 << 8 if mic_set else 0)
        f[5:7] = struct.pack(">H", ki)
        f[17:49] = nonce
        f[81:97] = mic
        return bytes(f)

    m1 = eapol(anonce, ack=True)
    m2_nomic = eapol(snonce, mic_set=True)
    pmk = hashlib.pbkdf2_hmac("sha1", psk.encode(), essid.encode(), 4096, 32)
    kck = wpa._prf512(keyver, pmk, bytes.fromhex(sta), bytes.fromhex(ap), snonce, anonce)
    mic = hmac.new(kck, m2_nomic, hashlib.sha1).digest()[:16]
    m2 = m2_nomic[:81] + mic + m2_nomic[97:]
    return anonce, m1, m2, mic


def build_hccapx(psk, essid, ap, sta):
    anonce, _m1, m2, mic = build_handshake(psk, essid, ap, sta)
    rec = b"HCPX" + struct.pack("<I", 4) + struct.pack("B", 0) + struct.pack("B", len(essid))
    rec += essid.encode().ljust(32, b"\x00") + struct.pack("B", 2) + mic
    rec += bytes.fromhex(ap) + anonce + bytes.fromhex(sta) + m2[17:49]
    rec += struct.pack("<H", len(m2)) + m2.ljust(256, b"\x00")
    return rec


def _data(from_ds, to_ds, ap, sta, eapol):
    fc = bytes([0x08, (0x02 if from_ds else 0) | (0x01 if to_ds else 0)])
    a1, a2, a3 = (sta, ap, ap) if from_ds else (ap, sta, ap)
    hdr = fc + b"\x00\x00" + bytes.fromhex(a1) + bytes.fromhex(a2) + bytes.fromhex(a3) + b"\x00\x00"
    return hdr + bytes.fromhex("aaaa03000000888e") + eapol


def _beacon(ap, essid):
    hdr = b"\x80\x00\x00\x00" + b"\xff" * 6 + bytes.fromhex(ap) * 2 + b"\x00\x00"
    return hdr + b"\x00" * 8 + b"\x64\x00\x01\x04" + b"\x00" + bytes([len(essid)]) + essid.encode()


def _rt(frame):
    return b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame


def build_pcap(psk, essid, ap, sta):
    _, m1, m2, _ = build_handshake(psk, essid, ap, sta)
    frames = [_beacon(ap, essid), _data(True, False, ap, sta, m1), _data(False, True, ap, sta, m2)]
    out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 127)
    for fr in frames:
        pkt = _rt(fr)
        out += struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt
    return out


def build_pcapng(psk, essid, ap, sta):
    _, m1, m2, _ = build_handshake(psk, essid, ap, sta)
    frames = [_beacon(ap, essid), _data(True, False, ap, sta, m1), _data(False, True, ap, sta, m2)]

    def block(bt, body):
        pad = (-len(body)) % 4
        total = 12 + len(body) + pad
        return struct.pack("<II", bt, total) + body + b"\x00" * pad + struct.pack("<I", total)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(0x00000001, struct.pack("<HHI", 127, 0, 262144))
    for fr in frames:
        pkt = _rt(fr)
        out += block(0x00000006, struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + pkt + b"\x00" * ((-len(pkt)) % 4))
    return out
