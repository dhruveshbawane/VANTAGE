"""Build small packet files with invented traffic and run Suricata on them offline (container without network or privileges)."""
import json
import pathlib
import re
import socket
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE = "jasonish/suricata:8.0"
FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32

def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

def packet(src, dst, sport, dport, flags, seq=1, ack=0, data=b""):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    tcp = tcp[:16] + struct.pack("!H", checksum(a + b + struct.pack("!BBH", 0, 6, len(tcp) + len(data)) + tcp + data)) + tcp[18:] + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, a, b)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01" + b"\x08\0" + ip + tcp

def request(src, dst, sport, path, agent="detection-test/1.0", status=404, dport=80):
    """One complete HTTP connection."""
    ask = f"GET {path} HTTP/1.1\r\nHost: {dst}\r\nUser-Agent: {agent}\r\n\r\n".encode()
    reply = f"HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok".encode()
    out = lambda flags, seq, ack, data=b"": packet(src, dst, sport, dport, flags, seq, ack, data)
    back = lambda flags, seq, ack, data=b"": packet(dst, src, dport, sport, flags, seq, ack, data)
    a, b = 1 + len(ask), 1 + len(reply)
    return [out(SYN, 0, 0), back(SYN | ACK, 0, 1), out(ACK, 1, 1), out(PSH | ACK, 1, 1, ask), back(PSH | ACK, 1, a, reply), out(FIN | ACK, a, b), back(FIN | ACK, b, a + 1), out(ACK, a + 1, b + 1)]

def session(src, dst, sport, dport, data):
    """A TCP connection in which only the client sends data."""
    return [packet(src, dst, sport, dport, SYN, 0), packet(dst, src, dport, sport, SYN | ACK, 0, 1), packet(src, dst, sport, dport, ACK, 1, 1), packet(src, dst, sport, dport, PSH | ACK, 1, 1, data),
            packet(dst, src, dport, sport, ACK, 1, 1 + len(data)), packet(src, dst, sport, dport, FIN | ACK, 1 + len(data), 1), packet(dst, src, dport, sport, FIN | ACK, 1, 2 + len(data)), packet(src, dst, sport, dport, ACK, 2 + len(data), 2)]

def analyse(packets, home, known, rules, gap=0.01, memory="1500m"):
    """Return the EVE records Suricata writes for the packets, and the last lines of its log."""
    template = (ROOT / "ops/ids/vantage-suricata.yaml.template").read_text()
    names = sorted(p.stem for p in rules.glob("emerging-*.rules")) if rules else []
    wanted = re.search(r'^files="([^"]+)"', (ROOT / "ops/ids/install-suricata.sh").read_text(), re.M)[1].split()
    values = {"HOME_NET": home, "KNOWN_HOSTS": known, "INTERFACE": "none0", "LOG_DIR": "/tmp/log", "RULE_DIR": "/tmp/rules", "CLASSIFICATION": "/etc/suricata/classification.config",
              "RULE_FILES": "\n".join(f"  - {n}.rules" for n in names if n in wanted)}
    for key, value in values.items():
        template = template.replace(f"@{key}@", value)
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        folder.chmod(0o755)
        (folder / "config.yaml").write_text(template)
        with open(folder / "test.pcap", "wb") as file:
            file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for number, data in enumerate(packets):
                at = 1767225600 + number * gap
                file.write(struct.pack("<IIII", int(at), int(at % 1 * 1e6), len(data), len(data)) + data)
        mounts = ["-v", f"{folder}:/in:ro", "-v", f"{ROOT / 'rules/ids'}:/local:ro"] + (["-v", f"{rules}:/open:ro"] if rules else [])
        done = subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--user", "suricata", "--memory", memory, *mounts, "--entrypoint", "sh", IMAGE, "-c",
            "mkdir -p /tmp/log /tmp/rules; cp /local/*.rules /tmp/rules; [ -d /open ] && cp /open/emerging-*.rules /tmp/rules; "
            "suricata -c /in/config.yaml -r /in/test.pcap -l /tmp/log --runmode single >/tmp/out 2>&1; code=$?; cat /tmp/log/eve.json; echo; echo ==; grep -vi flowbit /tmp/out | tail -25; cat /sys/fs/cgroup/memory.peak; exit $code"],
            capture_output=True, text=True, timeout=110)
    records, _, log = done.stdout.partition("\n==\n")
    return [json.loads(l) for l in records.splitlines() if l.startswith("{")], log + done.stderr, done.returncode
