#!/usr/bin/env python3
"""Take the ClientHello out of `openssl s_client -msg` output and print it
field by field (RFC 9846 section 4.2.2), the way section 10.4 reads it.
    python3 dissect.py s_client-capture.txt"""
import sys

NAMES = {0: "server_name", 10: "supported_groups", 11: "ec_point_formats",
         13: "signature_algorithms", 22: "encrypt_then_mac",
         23: "extended_master_secret", 35: "session_ticket",
         43: "supported_versions", 45: "psk_key_exchange_modes",
         51: "key_share"}
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
          0x1303: "TLS_CHACHA20_POLY1305_SHA256",
          0x00ff: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"}


def client_hello(path):
    lines, out, on = open(path).read().splitlines(), [], False
    for line in lines:
        if line.startswith(">>>") or line.startswith("<<<"):
            on = "ClientHello" in line
            continue
        if on:
            out += bytes.fromhex(line.strip())
    return bytes(out)


def short(b):
    h = b.hex(" ")
    return h if len(b) <= 6 else f"{b[:4].hex(' ')} ... {b[-2:].hex(' ')}"


def row(b, what, indent=""):
    print(f"{indent}{short(b):<28} {what}")


def main():
    ch = client_hello(sys.argv[1])
    n = int.from_bytes(ch[1:4], "big")
    row(ch[:4], f"handshake type {ch[0]} (ClientHello), length {n}")
    row(ch[4:6], "legacy_version 3.3")
    row(ch[6:38], "random, 32 bytes")
    sid = ch[38]
    row(ch[38:39 + sid], f"legacy_session_id: length {sid}, then {sid} bytes")
    p = 39 + sid
    cl = int.from_bytes(ch[p:p + 2], "big")
    suites = [SUITES.get(int.from_bytes(ch[p + 2 + i:p + 4 + i], "big"), "?")
              for i in range(0, cl, 2)]
    row(ch[p:p + 2 + cl], f"cipher_suites: {cl} bytes, " + ", ".join(suites))
    p += 2 + cl
    row(ch[p:p + 1 + ch[p]], "legacy_compression_methods: 1 byte, 0")
    p += 1 + ch[p]
    el = int.from_bytes(ch[p:p + 2], "big")
    row(ch[p:p + 2], f"extensions: {el} bytes")
    p += 2
    while p < len(ch):
        t = int.from_bytes(ch[p:p + 2], "big")
        ln = int.from_bytes(ch[p + 2:p + 4], "big")
        data = ch[p + 4:p + 4 + ln]
        row(ch[p:p + 4 + ln], f"{NAMES.get(t, t)} ({t}), {ln} bytes", "  ")
        p += 4 + ln
    assert p == len(ch) == n + 4


main()
