#!/usr/bin/env python3
"""Test the Linux side of ops/campaign over a real SSH connection: setup, key limits, listener, scan request, removal. Needs Docker.
A temporary container plays the machine. Its firewall, nmap and service manager are stand-ins; no scan is sent."""
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ops/campaign"))
import machine_manager

results = []
def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[-500:]}"))

def sh(*command, **more):
    return subprocess.run(command, capture_output=True, text=True, **more)

work = pathlib.Path(tempfile.mkdtemp())
name = f"campaign-test-{time.time_ns() // 10**6}"
key = work / "key"
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
setup = work / "setup"
(setup / "linux").mkdir(parents=True); (setup / "tests").mkdir()
shutil.copy(ROOT / "ops/campaign/endpoint/setup-linux.sh", setup)
shutil.copy(ROOT / "ops/campaign/endpoint/job.py", setup / "linux")
for file in ("port-test-listener.py", "ids-scan-test.sh"):
    shutil.copy(ROOT / "ops/validation/detection" / file, setup / "tests")
STUBS = r"""
mkdir -p /run/sshd /state
cat > /usr/local/bin/systemctl <<'S'
#!/bin/sh
case "$*" in
  "list-unit-files") echo "ssh.service enabled" ;;
  *is-active*elastic-agent*) echo active ;;
  *is-active*ssh.socket*) exit 3 ;;
  *is-active*ssh*) pgrep -x sshd >/dev/null ;;
  "enable --now ssh") /usr/sbin/sshd ;;
esac
S
cat > /usr/local/bin/ufw <<'S'
#!/bin/sh
f=/state/ufw; touch $f
case "$1" in
  status) echo "Status: active"; echo "22/tcp ALLOW Anywhere" ;;
  show) cat $f ;;
  allow) echo "ufw $*" | sed "s/comment \(.*\)/comment '\1'/" >> $f ;;
  delete) shift; grep -vF "ufw $* " $f > $f.n; mv $f.n $f ;;
esac
S
printf '#!/bin/sh\necho "$*" >> /state/nmap\n' > /usr/local/bin/nmap
chmod +x /usr/local/bin/*
"""
(setup / "scenarios").mkdir()
(setup / "scenarios/S22.sh").write_text((ROOT / "ops/campaign/scenarios/template.sh").read_text().replace("S00", "S22"))
try:
    sh("docker", "run", "-d", "--rm", "--name", name, "--memory", "512m", "-v", f"{setup}:/setup:ro", "ubuntu:26.04", "sleep", "900", check=True)
    inside = lambda text: sh("docker", "exec", name, "bash", "-c", text)
    done = inside("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo iproute2 python3 procps >/dev/null")
    if done.returncode:
        raise SystemExit("the container could not install its packages: " + done.stderr[-300:])
    inside(STUBS)
    info = json.loads(sh("docker", "inspect", name).stdout)[0]["NetworkSettings"]["Networks"]["bridge"]
    address, siem = info["IPAddress"], info["Gateway"]
    public = " ".join((work / "key.pub").read_text().split()[:2])
    (setup / "campaign-setup.conf").write_text(f'SIEM="{siem}"\nKEY="{public}"\nSCAN_TARGET="{siem.rsplit(".", 1)[0]}.201"\nMSI_SHA256="x"\n')
    done = inside("cd /setup && bash setup-linux.sh")
    check("setup ends with PASS", done.returncode == 0 and "PASS: this machine is ready" in done.stdout, done.stdout + done.stderr)
    check("a server started by the setup accepts keys only", "PasswordAuthentication no" in inside("cat /etc/ssh/sshd_config.d/10-vantage-campaign.conf").stdout)
    check("setup can be repeated", inside("cd /setup && bash setup-linux.sh").returncode == 0)
    machine = machine_manager.Machine("linux", {"address": address, "alias": "x"}, key, work / "known")
    facts = machine.check("check-0001")
    check("check over real SSH", facts["role"] == "linux" and facts["agent"] and facts["leftovers"] == [], facts)
    raw = lambda *more: sh("ssh", "-i", str(key), "-F", "none", "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={work / 'known'}", "-o", "LogLevel=ERROR", *more, stdin=subprocess.DEVNULL, timeout=20)
    for text in ("id", "start abcd check; id", "start abcd $(id)", "start ../../x check", "start abcd scan targets=" + address, "start abcd listener client=198.51.100.1", "start abcd listener client=" + siem + " x=1", "status ../../etc"):
        done = raw(f"labcampaign@{address}", text)
        check(f"refused: {text.replace(address, 'A').replace(siem, 'S')}", '"refused"' in done.stdout and "uid=" not in done.stdout + done.stderr, done.stdout + done.stderr)
    done = raw(f"labcampaign@{address}")
    check("no shell", "uid=" not in done.stdout and '"refused"' in done.stdout, done.stdout)
    check("no port forwarding", sh("timeout", "8", "ssh", "-i", str(key), "-F", "none", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-o", f"UserKnownHostsFile={work / 'known'}", "-N", "-R", "18022:127.0.0.1:22", f"labcampaign@{address}").returncode not in (0, 124))
    other = work / "other"; subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    try:
        machine_manager.Machine("linux", {"address": address}, other, work / "known").status("abcd"); reason = "accepted"
    except machine_manager.Unavailable as error:
        reason = str(error)
    check("a different key is refused with a clear reason", "one-time setup" in reason, reason)
    check("the key is bound to the address of the SIEM", f'from="{siem}"' in inside("cat ~labcampaign/.ssh/authorized_keys").stdout)

    machine.start("job-listener-1", "listener", client=siem)
    answer = machine.wait("job-listener-1", 20, 1, until="listening for")
    rules = inside("cat /state/ufw").stdout
    check("listener: two temporary firewall rules, then listening", rules.count("campaign port test") == 2 and answer["state"] == "running", rules + str(answer))
    machine.start("job-listener-1", "listener", client=siem)
    check("the same job ID does not run twice", inside("pgrep -fc 'port-test-listener.py'").stdout.strip() == "1", inside("pgrep -fa port-test").stdout)
    for port in [*range(8081, 8093), 445]:
        socket.create_connection((address, port), 3).close()
    answer = machine.wait("job-listener-1", 20, 1)
    check("listener: all 13 ports reached, exit code 0", answer["exit"] == 0 and "13 of 13" in answer["log"], answer)
    check("listener: firewall rules are gone", inside("cat /state/ufw").stdout.strip() == "", inside("cat /state/ufw").stdout)
    machine.start("job-listener-2", "listener", client=siem); machine.wait("job-listener-2", 20, 1, until="listening for")
    machine.release("job-listener-2"); answer = machine.wait("job-listener-2", 20, 1)
    check("a stopped listener also removes its rules", answer["state"] == "finished" and answer["exit"] != 0 and inside("cat /state/ufw").stdout.strip() == "", answer)
    inside("echo \"ufw allow from 192.0.2.9 to any port 445 proto tcp comment 'VANTAGE campaign port test'\" >> /state/ufw; echo \"ufw allow 22/tcp comment 'mine'\" >> /state/ufw")
    left = machine.check("check-0002")["leftovers"]
    machine.start("clean-0001", "cleanup"); answer = machine.wait("clean-0001", 20, 1)
    check("cleanup finds and removes only campaign rules", len(left) == 1 and inside("cat /state/ufw").stdout.count("\n") == 1 and "mine" in inside("cat /state/ufw").stdout, (left, inside("cat /state/ufw").stdout))

    machine.start("scen-0001", "scenario", number="22", targets=siem); answer = machine.wait("scen-0001", 20, 1)
    check("installed scenario runs and prints its final line", answer["exit"] == 0 and '"run":"scen-0001"' in answer["log"] and '"cleanup":"done"' in answer["log"], answer)
    machine.start("scen-0002", "scenario-cleanup", number="22"); check("scenario cleanup", machine.wait("scen-0002", 20, 1)["exit"] == 0)
    for number, more in (("23", {}), ("22", {"targets": "198.51.100.1"})):
        try:
            machine.start("scen-0003", "scenario", number=number, **more); reason = ""
        except machine_manager.JobFailed as error:
            reason = str(error)
        check(f"refused: scenario {number} {'with a foreign target' if more else 'that is not installed'}", "not installed" in reason or "lab network" in reason, reason)
    import hashlib
    check("check names the installed scenario with its hash", machine.check("check-0010")["scenarios"] == {"S22": hashlib.sha256((setup / "scenarios/S22.sh").read_bytes()).hexdigest()})
    (setup / "scenarios/S22.sh").unlink(); done = inside("cd /setup && bash setup-linux.sh --scenarios-only")
    check("--scenarios-only replaces the scripts", done.returncode == 0 and machine.check("check-0011")["scenarios"] == {}, done.stdout + done.stderr)
    # Scenario S22 for real: the script of this repository against an SSH server that offers passwords.
    inside("pkill -x sshd; sleep 1; /usr/sbin/sshd -o PasswordAuthentication=yes -E /state/sshd.log")
    copy = work / "project/ops/campaign/scenarios"; copy.mkdir(parents=True)
    script = shutil.copy(ROOT / "ops/campaign/scenarios/S22.sh", copy)
    private = work / "project/secrets"; (private / "campaign").mkdir(parents=True)
    def lab(linux=address, network=siem.rsplit(".", 2)[0] + ".0.0/16", interface="docker0"):
        (private / "campaign.yaml").write_text(json.dumps({"siem": {"network": network, "interface": interface}, "machines": {"linux": {"address": linux}}}))
    lab(); shutil.copy(work / "known", private / "campaign/known_hosts")
    s22 = lambda *more: sh("bash", script, "--run-id", "real-0001", *more, env={**__import__("os").environ, "S22_PAUSE": "1"}, stdin=subprocess.DEVNULL, timeout=90)
    before = set(pathlib.Path(tempfile.gettempdir()).glob("tmp.*"))
    done = s22("--targets", address); log = inside("cat /state/sshd.log").stdout
    check("S22: two real refused passwords, final line", done.returncode == 0 and '"actions":2' in done.stdout and '"run":"real-0001"' in done.stdout, done.stdout + done.stderr)
    check("S22: the server logged 'Failed password' for a test account, twice", len(__import__("re").findall(r"Failed password for invalid user VANTAGE-Test-\d\d from " + siem.replace(".", r"\."), log)) == 2, log)
    check("S22: the helper is removed", set(pathlib.Path(tempfile.gettempdir()).glob("tmp.*")) <= before)
    check("S22: the server still accepts the campaign afterwards", machine.check("check-0012")["role"] == "linux")
    done = s22("--cleanup"); check("S22: cleanup alone sends nothing", done.returncode == 0 and '"actions":0' in done.stdout and inside("cat /state/sshd.log").stdout.count("Failed password") == 2, done.stdout)
    failed = lambda: inside("cat /state/sshd.log").stdout.count("Failed password")
    silent = lambda done, reason: done.returncode == 1 and reason in done.stdout + done.stderr and "nothing was sent" in done.stdout + done.stderr and "SCENARIO-RESULT" not in done.stdout and failed() == 2
    for wrong in ("127.0.0.1", siem, "198.51.100.1", "192.0.2.14"):
        done = s22("--targets", wrong); check(f"S22 refuses every other host: {wrong.replace(siem, 'gateway')}", silent(done, "not the Ubuntu endpoint"), done.stdout + done.stderr)
    for wrong in ([f"--targets", f"{address},{siem}"], ["--targets", "example.invalid"], ["--targets", ""], []):
        done = s22(*wrong); check(f"S22 needs exactly one address: {len(wrong)}, {wrong[-1:] != [''] and 'text' or 'empty'}", silent(done, "exactly one"), done.stdout + done.stderr)
    for more, reason in (({"network": "192.0.2.0/24"}, "not inside the lab network"), ({"interface": "eth9"}, "not reached through the lab adapter"), ({"linux": "8.8.8.8", "network": "8.8.8.0/24"}, "not inside the lab network")):
        lab(**more); done = s22("--targets", more.get("linux", address)); check(f"S22 refuses a wrong configuration: {reason}, {list(more)[0]}", silent(done, reason), done.stdout + done.stderr)
    (private / "campaign.yaml").unlink(); done = s22("--targets", address); check("S22 without the private configuration sends nothing", silent(done, "cannot be used"), done.stdout + done.stderr); lab()
    known = (private / "campaign/known_hosts").read_text()
    (private / "campaign/known_hosts").write_text(f"{address} " + " ".join((work / "other.pub").read_text().split()[:2]) + "\n")
    done = s22("--targets", address); check("S22 sends no password to a machine with another identity", done.returncode == 1 and failed() == 2 and "Host key verification failed" in done.stdout, done.stdout + done.stderr)
    (private / "campaign/known_hosts").write_text(known)
    inside("pkill -x sshd; sleep 1; /usr/sbin/sshd")
    done = s22("--targets", address); check("S22 fails if the server offers no password login", done.returncode == 1 and "no password check" in done.stdout, done.stdout + done.stderr)
    inside("sed -i 's/^ID=.*/ID=kali/' /etc/os-release")
    facts = machine.check("check-0003")
    check("the same setup recognises Kali", facts["role"] == "kali" and facts["nmap"] and facts["networks"] == 1, facts)
    prefix = siem.rsplit(".", 1)[0]
    machine.start("scan-0001", "scan", target=f"{prefix}.201")
    answer = machine.wait("scan-0001", 30, 1); calls = inside("cat /state/nmap").stdout
    check("scan request starts the approved script with one target and a limited rate", answer["exit"] == 0 and "PASS: all scans sent" in answer["log"] and calls and all(l.endswith(f" {prefix}.201") and "--max-rate 50" in l for l in calls.splitlines()), (answer, calls))
    for text in (f"start scan-0009 scan target={prefix}.202", f"start scan-0009 scan-short target={prefix}.202", f"start scan-0009 scan target={prefix}.201,{prefix}.202", f"start scan-0009 scan targets={prefix}.201", f"start scan-0009 scenario number=22 targets={prefix}.202"):
        reply = machine.ask(text); check(f"Kali refuses: {text.split(' ', 2)[2].replace(prefix, 'x')}", reply.get("state") == "refused", reply)
    direct = inside(f"bash /opt/vantage-campaign/tests/ids-scan-test.sh {prefix}.202; bash /opt/vantage-campaign/tests/ids-scan-test.sh {prefix}.201 {prefix}.202"); after = inside("cat /state/nmap").stdout
    check("the scan script itself refuses another or a second target", direct.returncode and "only one scan target" in direct.stdout and after == calls, direct.stdout)
    machine.start("scan-0002", "scan-short", target=f"{prefix}.201")
    check("short scan", machine.wait("scan-0002", 20, 1)["exit"] == 0)
    try:
        machine.start("scan-0003", "listener", client=siem); reason = ""
    except machine_manager.JobFailed as error:
        reason = str(error)
    check("Kali accepts no endpoint actions", "not allowed" in reason, reason)
    done = inside("cd /setup && bash setup-linux.sh --remove")
    gone = inside("id labcampaign; ls -d /opt/vantage-campaign /etc/sudoers.d/vantage-campaign /etc/ssh/sshd_config.d/10-vantage-campaign.conf; cat /state/ufw; ls -d /var/lib/labcampaign")
    check("removal leaves no account, file or rule", done.returncode == 0 and "PASS" in done.stdout and gone.stdout.strip().splitlines() == ["ufw allow 22/tcp comment 'mine'"], done.stdout + done.stderr + gone.stdout)
finally:
    sh("docker", "rm", "-f", name)
    shutil.rmtree(work, ignore_errors=True)
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
