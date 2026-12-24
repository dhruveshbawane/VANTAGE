"""Builds the one setup folder for all machines: scripts, tests, the public key and Microsoft's OpenSSH installer. Private: it holds the SIEM's address."""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import urllib.request

import scenarios

VERSION = "10.4" + ".0.0"
MSI = f"https://github.com/PowerShell/Win32-OpenSSH/releases/download/{VERSION}p1-Preview/OpenSSH-Win64-v{VERSION}.msi"
MSI_SHA256 = "788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9"     # as published with the release
WINDOWS = ("Start-VantageDomainTest.ps1", "Start-VantageEndpointTest.ps1", "Test-VantagePortRule.ps1", "Start-VantageHostTest.ps1", "Install-VantageIISLab.ps1")
START = """VANTAGE campaign: one-time setup. PRIVATE: contains a lab address. Do this once per machine.
Afterwards the SIEM starts all tests by itself. The setup opens port 22 for the SIEM only and accepts only a fixed list of harmless tests.

DC-A, first: a Windows Server evaluation version whose period has ended switches itself off one hour after every start.
  In that case DC-A must have been started less than 35 minutes before the domain test.

DC-A and Windows 11:  copy this folder to the local disk (for example C:\\campaign-setup), then right-click setup-windows.cmd, "Run as administrator". It must end with PASS.
  On Windows 11 this also allows the campaign to restart the machine once or twice for the IIS test. Without that permission:
  powershell -ExecutionPolicy Bypass -File .\\setup-windows.ps1
Ubuntu endpoint:      sudo bash setup-linux.sh
Kali, when it is ready (one adapter, isolated lab network only):  sudo bash setup-linux.sh     then the command that it shows, on the SIEM
Windows 10:           double-click setup-win10.cmd, allow the administrator question and type the exact name of this machine. With another name it stops and changes nothing. It must end with PASS. Undo: setup-win10.cmd undo
  It switches on auditing and PowerShell logging, loads the Sysmon rules of Windows 11 and sets up the test access.

Windows 11, once:     in an elevated PowerShell  powershell -ExecutionPolicy Bypass -File .\\Add-VantageWebFolderTelemetry.ps1
  It lets Sysmon also record new files in the web folder; two rules need that. -Undo loads the old configuration again.

After a changed scenario script: "campaign.py prepare --share" on the SIEM, then in this new folder only
  Windows: setup-windows.cmd -ScenariosOnly (elevated)      Linux: sudo bash setup-linux.sh --scenarios-only

Take a snapshot of DC-A and Windows 11 before the campaign. Then, on the SIEM, in your own terminal:
  python3 ops/campaign/campaign.py run

Remove everything later:  setup-windows.cmd -Remove (elevated)      sudo bash setup-linux.sh --remove
"""

def build(root, config):
    private = root / "secrets/campaign"
    private.mkdir(mode=0o700, exist_ok=True)
    key = private / "id_ed25519"
    if not key.exists():                                               # an existing key is never replaced: the machines trust it
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vantage-campaign", "-f", str(key)], check=True)
    public = " ".join(key.with_suffix(".pub").read_text().split()[:2])
    msi = private / "OpenSSH.msi"
    if not msi.exists():
        urllib.request.urlretrieve(MSI, msi)
    if hashlib.sha256(msi.read_bytes()).hexdigest() != MSI_SHA256:
        raise SystemExit("OpenSSH.msi does not have the published checksum; delete secrets/campaign/OpenSSH.msi and try again")
    folder = private / "setup"
    if folder.exists():
        shutil.rmtree(folder)                                          # built by this program only
    source, tests = root / "ops/campaign/endpoint", root / "ops/validation/detection"
    for name in ("windows", "linux", "tests"):
        (folder / name).mkdir(parents=True)
    for name in ("setup-windows.ps1", "setup-windows.cmd", "setup-linux.sh", "Add-VantageWebFolderTelemetry.ps1", "setup-win10.ps1", "setup-win10.cmd"):
        shutil.copy(source / name, folder)
    for name in ("dispatch.ps1", "worker.ps1"):
        shutil.copy(source / name, folder / "windows")
    for path in (root / "deployment/windows/Configure-VantageWindowsTelemetry.ps1", root / "operator-package/windows/VANTAGE-Sysmon-Workstation.xml"):
        shutil.copy(path, folder / "windows")                           # used by setup-win10.ps1
    shutil.copy(source / "job.py", folder / "linux")
    for name in WINDOWS + ("port-test-listener.py", "ids-scan-test.sh"):
        shutil.copy(tests / name, folder / "tests")
    (folder / "scenarios").mkdir()
    for number in scenarios.present():
        path = scenarios.script(number)
        wrong = scenarios.problems(number, path)
        if wrong:
            print(f"NOT packed, {path.name}: {'; '.join(wrong)}")
        elif scenarios.SCENARIOS[number]["machine"] != "siem":           # those run here and need no transport
            shutil.copy(path, folder / "scenarios")
            print(f"packed for {scenarios.SCENARIOS[number]['machine']}: {path.name}")
    shutil.copy(msi, folder)
    (folder / "campaign-setup.conf").write_text(f'SIEM="{config["siem"]["address"]}"\nKEY="{public}"\nSCAN_TARGET="{config["machines"]["linux"]["address"]}"\nMSI_SHA256="{MSI_SHA256}"\n')
    (folder / "START-HERE.txt").write_text(START.replace("\n", "\r\n"), newline="")
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    (folder / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(folder)}\n" for p in files))
    print(f"setup folder: {folder} ({len(files) + 1} files)")
    image = private / "vantage-campaign-setup.iso"
    command = ["-as", "mkisofs", "-quiet", "-J", "-R", "-V", "VANTAGE_SETUP"]
    if shutil.which("xorriso"):
        done = subprocess.run(["xorriso", *command, "-o", str(image), str(folder)], capture_output=True)
    else:                                                              # a temporary container, so that nothing is installed on the SIEM
        script = "apt-get update -qq >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xorriso >/dev/null 2>&1; xorriso " + " ".join(command) + " -o /tmp/i /in >&2 && cat /tmp/i"
        with open(image, "wb") as out:
            done = subprocess.run(["docker", "run", "--rm", "-v", f"{folder}:/in:ro", "ubuntu:26.04", "sh", "-c", script], stdout=out, stderr=subprocess.PIPE, timeout=300)
    if done.returncode or image.stat().st_size < 10**6:
        image.unlink(missing_ok=True)
        print("the CD image could not be built; use the folder")
    else:
        image.chmod(0o600)
        print(f"CD image for the virtual CD drive: {image}")
    return 0

def share(root, config):
    """Copies the setup folder and the CD image to the VMware shared folder, then compares every file. Touches only these two names there."""
    target = config.get("share")
    if not target:
        print("no share in secrets/campaign.yaml; copy the folder yourself")
        return 2
    private, point = root / "secrets/campaign", pathlib.Path(tempfile.mkdtemp())
    if subprocess.run(["vmhgfs-fuse", f".host:/{target['name']}", str(point)], capture_output=True).returncode:
        point.rmdir()
        print("the VMware share cannot be opened; is it switched on for this virtual machine?")
        return 2
    try:
        folder, source = point / target["folder"] / "campaign-setup", private / "setup"
        names = {p.relative_to(source) for p in source.rglob("*") if p.is_file()}
        for old in [p for p in folder.rglob("*") if p.is_file() and p.relative_to(folder) not in names] if folder.exists() else []:
            if old.parent == folder / "scenarios" and re.fullmatch(r"S\d\d\.(ps1|sh|py)", old.name):
                old.unlink()                                           # a scenario that was taken out of the campaign
        for name in sorted(names):
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, folder / name)
        same = all((folder / n).read_bytes() == (source / n).read_bytes() for n in names)
        image = "vantage-campaign-setup.iso"
        if (private / image).exists():
            shutil.copyfile(private / image, folder.parent / image)
            same = same and hashlib.sha256((folder.parent / image).read_bytes()).digest() == hashlib.sha256((private / image).read_bytes()).digest()
        print(f"share {target['folder']}: {len(names)} files " + ("copied and compared" if same else "copied, but they DIFFER"))
        return 0 if same else 1
    except PermissionError as problem:
        print(f"the share refuses to replace {pathlib.Path(problem.filename).name}; the folder there may be old. Copy {source} to the machine in another way")
        return 1
    finally:
        subprocess.run(["fusermount3", "-u", str(point)], capture_output=True)
        if not point.is_mount():
            point.rmdir()
