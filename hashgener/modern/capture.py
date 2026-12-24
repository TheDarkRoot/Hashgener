"""Extract WPA/WPA2 handshakes from capture files into hashcat 22000 lines.

Supports:
  .hccapx                      (hashcat handshake binary)
  .pcap / .cap                 (classic libpcap, raw 802.11 or radiotap)
  .pcapng                      (pcapng Enhanced Packet Blocks)

Returns a list of `WPA*02*...` lines ready for the cracker or hashcat.
For complex or damaged captures, hcxpcapngtool remains the most robust option.
"""
from __future__ import annotations

import struct

_EAPOL_MARKER = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"  # LLC/SNAP + EtherType 0x888e
_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def parse_hccapx(data: bytes) -> list[str]:
    lines = []
    for off in range(0, len(data) - 392, 393):
        rec = data[off:off + 393]
        if rec[:4] != b"HCPX":
            continue
        mp = rec[8]
        essid_len = rec[9]
        essid = rec[10:10 + essid_len]
        keymic = rec[43:59]
        mac_ap = rec[59:65]
        nonce_ap = rec[65:97]
        mac_sta = rec[97:103]
        eapol_len = struct.unpack("<H", rec[135:137])[0]
        eapol = rec[137:137 + eapol_len]
        lines.append("WPA*02*%s*%s*%s*%s*%s*%s*%02x" % (
            keymic.hex(), mac_ap.hex(), mac_sta.hex(), essid.hex(),
            nonce_ap.hex(), eapol.hex(), mp))
    return lines


def _frames(data: bytes):
    """Yield (linktype, frame_bytes) from classic pcap or pcapng."""
    if data[:4] in _PCAP_MAGICS:
        en = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        linktype = struct.unpack(en + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            _, _, incl, _ = struct.unpack(en + "IIII", data[off:off + 16])
            off += 16
            if incl <= 0 or off + incl > len(data):
                break
            yield linktype, data[off:off + incl]
            off += incl
    elif data[:4] == _PCAPNG_MAGIC:
        off = 0
        linktype = 127
        while off + 12 <= len(data):
            btype, blen = struct.unpack("<II", data[off:off + 8])
            if blen < 12 or off + blen > len(data):
                break
            body = data[off + 8:off + blen - 4]
            if btype == 0x00000001:  # Interface Description Block
                linktype = struct.unpack("<H", body[0:2])[0]
            elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
                caplen = struct.unpack("<I", body[12:16])[0]
                yield linktype, body[20:20 + caplen]
            off += blen


def _strip_link(linktype: int, pkt: bytes) -> bytes:
    if linktype == 127 and len(pkt) >= 4:  # radiotap
        return pkt[struct.unpack("<H", pkt[2:4])[0]:]
    return pkt  # 105 = raw 802.11


def parse_pcap(data: bytes) -> list[str]:
    ssids: dict[str, bytes] = {}
    m1: dict[tuple, bytes] = {}
    out: list[str] = []
    for linktype, pkt in _frames(data):
        fr = _strip_link(linktype, pkt)
        if len(fr) < 24:
            continue
        fc0, fc1 = fr[0], fr[1]
        ftype = (fc0 >> 2) & 3
        subtype = (fc0 >> 4) & 0xf
        to_ds = fc1 & 0x01
        from_ds = fc1 & 0x02
        if ftype == 0 and subtype == 8:  # beacon -> SSID
            bssid = fr[16:22].hex()
            body = fr[36:]
            i = 0
            while i + 2 <= len(body):
                t, ln = body[i], body[i + 1]
                if t == 0:
                    ssids[bssid] = body[i + 2:i + 2 + ln]
                    break
                i += 2 + ln
            continue
        idx = fr.find(_EAPOL_MARKER)
        if idx < 0:
            continue
        eapol = fr[idx + len(_EAPOL_MARKER):]
        if len(eapol) < 97:
            continue
        if from_ds and not to_ds:
            ap, sta = fr[10:16].hex(), fr[4:10].hex()
        else:
            ap, sta = fr[4:10].hex(), fr[10:16].hex()
        mic = eapol[81:97]
        nonce = eapol[17:49]
        if mic == b"\x00" * 16:          # M1 from AP -> ANonce
            m1[(ap, sta)] = nonce
        else:                            # M2 from STA -> MIC + SNonce
            anonce = m1.get((ap, sta))
            if anonce is None:
                continue
            essid = ssids.get(ap, b"")
            out.append("WPA*02*%s*%s*%s*%s*%s*%s*00" % (
                mic.hex(), ap, sta, essid.hex(), anonce.hex(), eapol.hex()))
    return out


def parse_file(path: str) -> list[str]:
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == b"HCPX" or path.lower().endswith(".hccapx"):
        return parse_hccapx(data)
    if data[:4] in _PCAP_MAGICS or data[:4] == _PCAPNG_MAGIC:
        return parse_pcap(data)
    if path.lower().endswith((".pcap", ".cap", ".pcapng")):
        return parse_pcap(data)
    # last resort: try both
    return parse_hccapx(data) or parse_pcap(data)
