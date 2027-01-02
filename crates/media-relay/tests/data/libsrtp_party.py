"""A party of one call whose SRTP is the host's libsrtp 2, through ctypes.

    libsrtp_party.py <suite> <own key> <relay's key> <own ip:port> <relay ip:port> <speaks|echoes>

Keys are the master key and salt in base64. The one that speaks sends 120
RTP packets from number 65,480, across a rollover, and a report after each
tenth. The one that echoes sends back what it opens, under its own key. The
speaker waits for each echo, and prints how many were what it said. Every packet
has one SSRC; the end is told by a report whose last byte is 0xff.
"""

import base64
import ctypes
import socket
import struct
import sys

SETS = {
    "AES_CM_128_HMAC_SHA1_80": "srtp_crypto_policy_set_rtp_default",
    "AEAD_AES_128_GCM": "srtp_crypto_policy_set_aes_gcm_128_16_auth",
    "AEAD_AES_256_GCM": "srtp_crypto_policy_set_aes_gcm_256_16_auth",
}
ANY_INBOUND, ANY_OUTBOUND = 2, 3
LIB = ctypes.CDLL("libsrtp2.so.1")


class Ssrc(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("value", ctypes.c_uint)]


class CryptoPolicy(ctypes.Structure):
    _fields_ = [
        ("cipher_type", ctypes.c_uint32),
        ("cipher_key_len", ctypes.c_int),
        ("auth_type", ctypes.c_uint32),
        ("auth_key_len", ctypes.c_int),
        ("auth_tag_len", ctypes.c_int),
        ("sec_serv", ctypes.c_int),
    ]


class Policy(ctypes.Structure):
    _fields_ = [
        ("ssrc", Ssrc),
        ("rtp", CryptoPolicy),
        ("rtcp", CryptoPolicy),
        ("key", ctypes.c_char_p),
        ("keys", ctypes.c_void_p),
        ("num_master_keys", ctypes.c_ulong),
        ("deprecated_ekt", ctypes.c_void_p),
        ("window_size", ctypes.c_ulong),
        ("allow_repeat_tx", ctypes.c_int),
        ("enc_xtn_hdr", ctypes.c_void_p),
        ("enc_xtn_hdr_count", ctypes.c_int),
        ("next", ctypes.c_void_p),
    ]


def called(name, *arguments):
    status = getattr(LIB, name)(*arguments)
    if status != 0:
        raise SystemExit(f"{name}: libsrtp status {status}")


def context(suite, key, direction):
    policy = Policy()
    for of in (policy.rtp, policy.rtcp):
        getattr(LIB, SETS[suite])(ctypes.byref(of))
    policy.ssrc.type = direction
    policy.key = base64.b64decode(key + "==")
    policy.window_size = 1024
    made = ctypes.c_void_p()
    called("srtp_create", ctypes.byref(made), ctypes.byref(policy))
    return made


def is_report(packet):
    return 192 <= packet[1] <= 223


def through(made, verb, packet):
    buffer = ctypes.create_string_buffer(packet, len(packet) + 64)
    length = ctypes.c_int(len(packet))
    name = f"srtp_{verb}_rtcp" if is_report(packet) else f"srtp_{verb}"
    called(name, made, buffer, ctypes.byref(length))
    return buffer.raw[: length.value]


def said():
    for n in range(120):
        header = struct.pack("!BBHII", 0x80, 0, (65_480 + n) % 65_536, 160 * n, 0x1234)
        yield header + bytes((n + at) % 256 for at in range(160))
        if n % 10 == 9:
            last = 0xFF if n == 119 else n
            yield struct.pack("!BBHI", 0x81, 201, 7, 0x1234) + bytes([n] * 23 + [last])


def main():
    suite, own, relay_key, at, relay, role = sys.argv[1:]
    LIB.srtp_init()
    sends = context(suite, own, ANY_OUTBOUND)
    opens = context(suite, relay_key, ANY_INBOUND)
    wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ip, port = at.split(":")
    wire.bind((ip, int(port)))
    ip, port = relay.split(":")
    wire.connect((ip, int(port)))
    wire.settimeout(5)
    print("ready", flush=True)
    if role == "echoes":
        last = False
        while not last:
            packet = through(opens, "unprotect", wire.recv(2048))
            wire.send(through(sends, "protect", packet))
            last = is_report(packet) and packet[-1] == 0xFF
        return
    sys.stdin.readline()
    heard = 0
    for packet in said():
        wire.send(through(sends, "protect", packet))
        heard += through(opens, "unprotect", wire.recv(2048)) == packet
    print(heard, flush=True)


main()
