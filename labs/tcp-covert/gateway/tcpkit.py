#!/usr/bin/env python3
"""
tcpkit.py  --  Minimal, dependency-free IPv4 + TCP header construction and
parsing for the tcp-covert Labtainer exercise.

We deliberately avoid scapy: building the 20-byte headers by hand (a) keeps the
lab reproducible with nothing beyond the Python standard library, and (b) is the
whole pedagogical point -- students see exactly which header field carries the
covert data.  Only the fields the lab needs are modelled.
"""
import socket
import struct


# --------------------------------------------------------------------------
# checksums
# --------------------------------------------------------------------------
def _checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return (~s) & 0xFFFF


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------
def build_ip(src, dst, payload_len, proto=socket.IPPROTO_TCP, ttl=64, ip_id=0):
    ver_ihl = (4 << 4) | 5
    total = 20 + payload_len
    hdr = struct.pack('!BBHHHBBH4s4s',
                      ver_ihl, 0, total, ip_id, 0, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    chk = _checksum(hdr)
    return struct.pack('!BBHHHBBH4s4s',
                       ver_ihl, 0, total, ip_id, 0, ttl, proto, chk,
                       socket.inet_aton(src), socket.inet_aton(dst))


def parse_ip(data):
    if len(data) < 20:
        return None
    ver_ihl = data[0]
    ihl = (ver_ihl & 0x0F) * 4
    (total,) = struct.unpack('!H', data[2:4])
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    return {'ihl': ihl, 'total': total, 'proto': proto,
            'src': src, 'dst': dst, 'payload': data[ihl:total] if total else data[ihl:]}


# --------------------------------------------------------------------------
# TCP
#
# header dict keys:
#   sport, dport, seq, ack, offset(words), reserved(4b), flags(dict or bits),
#   flag_urg/flag_ack/flag_psh/flag_rst/flag_syn/flag_fin, window, urg_ptr
# --------------------------------------------------------------------------
_FLAG_BITS = {'flag_fin': 0x01, 'flag_syn': 0x02, 'flag_rst': 0x04,
              'flag_psh': 0x08, 'flag_ack': 0x10, 'flag_urg': 0x20}


def build_tcp(src, dst, h, payload=b''):
    """Build a TCP segment (header+payload) with correct checksum.
    `h` is a dict of fields; missing fields default sensibly."""
    sport = h['sport']
    dport = h['dport']
    seq = h.get('seq', 0)
    ack = h.get('ack', 0)
    reserved = h.get('reserved', 0) & 0x0F
    offset = h.get('offset', 5)
    data_off = (offset << 4) | (reserved & 0x0F)
    flags = 0
    for name, bit in _FLAG_BITS.items():
        if h.get(name):
            flags |= bit
    window = h.get('window', 64240)
    urg_ptr = h.get('urg_ptr', 0)

    hdr = struct.pack('!HHLLBBHHH',
                      sport, dport, seq, ack, data_off, flags,
                      window, 0, urg_ptr)
    pseudo = struct.pack('!4s4sBBH',
                         socket.inet_aton(src), socket.inet_aton(dst),
                         0, socket.IPPROTO_TCP, len(hdr) + len(payload))
    chk = _checksum(pseudo + hdr + payload)
    hdr = struct.pack('!HHLLBBHHH',
                      sport, dport, seq, ack, data_off, flags,
                      window, chk, urg_ptr)
    return hdr + payload


def parse_tcp(data):
    """Parse a TCP segment (no IP header).  Returns a header dict or None."""
    if len(data) < 20:
        return None
    (sport, dport, seq, ack, data_off, flags,
     window, chk, urg_ptr) = struct.unpack('!HHLLBBHHH', data[:20])
    offset = (data_off >> 4) & 0x0F
    reserved = data_off & 0x0F
    h = {'sport': sport, 'dport': dport, 'seq': seq, 'ack': ack,
         'offset': offset, 'reserved': reserved, 'window': window,
         'urg_ptr': urg_ptr, 'checksum': chk}
    for name, bit in _FLAG_BITS.items():
        h[name] = 1 if (flags & bit) else 0
    h['payload'] = data[offset * 4:]
    return h
