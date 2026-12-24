#!/usr/bin/env python3
"""Generate six failed SMB network logons to test "VANTAGE Windows Failed Logons by Source".

Local logon failures carry no source address, so they can never match a rule grouped by source.ip.
This sends real network logons (type 3) for an invented, nonexistent account: no account can be locked
out and no valid credential is used. Private lab targets only; the attempt count is fixed.

usage: failed-network-logon-test.py TARGET_PRIVATE_IP
"""
import ipaddress
import os
import socket
import struct
import sys
import time

ATTEMPTS = 6
MORE_PROCESSING, LOGON_FAILURE = 0xC0000016, 0xC000006D

def header(command, message_id, session_id):
    return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, command, 1, 0, 0, message_id, 0xFEFF, 0, session_id, b"")

def exchange(sock, packet):
    sock.sendall(struct.pack(">I", len(packet)) + packet)
    def read(size):
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("target closed the connection")
            data += chunk
        return data
    return read(struct.unpack(">I", read(4))[0] & 0xFFFFFF)

def session_setup(sock, message_id, session_id, token):
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token
    reply = exchange(sock, header(1, message_id, session_id) + body)
    return struct.unpack_from("<I", reply, 8)[0], struct.unpack_from("<Q", reply, 40)[0], reply

def attempt(target, user):
    with socket.create_connection((target, 445), timeout=8) as sock:
        negotiate = struct.pack("<HHHHI16sQH", 36, 1, 1, 0, 0, os.urandom(16), 0, 0x0210)
        exchange(sock, header(0, 0, 0) + negotiate)
        flags = 0x00088207 | 0x20000000 | 0x80000000
        first = b"NTLMSSP\0" + struct.pack("<II", 1, flags) + bytes(16)
        status, session, reply = session_setup(sock, 1, 0, first)
        if status != MORE_PROCESSING:
            raise RuntimeError(f"unexpected negotiation status 0x{status:08x}")
        challenge = reply[reply.index(b"NTLMSSP\0"):]
        length, _, offset = struct.unpack_from("<HHI", challenge, 40)
        info = challenge[offset:offset + length]
        # Random proof: the account does not exist, so no password is involved.
        filetime = int((time.time() + 11644473600) * 10**7)
        nt = os.urandom(16) + struct.pack("<BBHIQ8sI", 1, 1, 0, 0, filetime, os.urandom(8), 0) + info + bytes(4)
        fields = [bytes(24), nt, ".".encode("utf-16le"), user.encode("utf-16le"), "VANTAGE-TEST".encode("utf-16le"), b""]
        position, descriptors, payload = 64, b"", b""
        for field in fields:
            descriptors += struct.pack("<HHI", len(field), len(field), position + len(payload))
            payload += field
        third = b"NTLMSSP\0" + struct.pack("<I", 3) + descriptors + struct.pack("<I", struct.unpack_from("<I", challenge, 20)[0]) + payload
        return session_setup(sock, 2, session, third)[0]

def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    target = ipaddress.IPv4Address(sys.argv[1])
    if not any(target in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise SystemExit("refusing: target must be a private lab address")
    user = "vantage_anon_none"  # invented account with a fixed alias in the pipeline
    for number in range(1, ATTEMPTS + 1):
        status = attempt(str(target), user)
        print(f"attempt {number}: 0x{status:08x}" + (" logon failure, as expected" if status == LOGON_FAILURE else ""))
        if status == 0:
            raise SystemExit("unexpected success; stopping")
        time.sleep(1)
    print("test account name:", user)

if __name__ == "__main__":
    main()
