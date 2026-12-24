#!/usr/bin/env python3
"""Save pictures of Kibana pages as private originals. Read-only for Kibana; an existing original is never replaced.

usage: capture-evidence.py JOBS.json OUTPUT_DIRECTORY
JOBS.json: a list of {"name", "url", "wait", "width", "height"}. For every job, the picture and its visible text with positions are saved.
It uses the browser of the Kibana image. The password goes through a pipe to the temporary container; it is never stored or shown.
"""
import base64, hashlib, json, pathlib, shutil, subprocess, sys, tempfile

HERE = pathlib.Path(__file__).resolve().parent

def run(*command, **more):
    return subprocess.run(command, check=True, capture_output=True, **more).stdout

def container(work, mode, *arguments, network="none", stdin=b"", timeout=600):
    image = run("docker", "inspect", "-f", "{{.Config.Image}}", "vantage-kibana-1").decode().strip()
    shutil.copy(HERE / "capture-evidence.js", work)
    return subprocess.run(["docker", "run", "--rm", "-i", "--memory", "1400m", "--cpus", "2", "--network", network, "-v", f"{work}:/work", "--entrypoint",
                           "/usr/share/kibana/node/default/bin/node", image, "/work/capture-evidence.js", mode, *arguments], input=stdin, timeout=timeout).returncode

def main():
    jobs, out = json.loads(pathlib.Path(sys.argv[1]).read_text()), pathlib.Path(sys.argv[2])
    taken = [j["name"] for j in jobs if (out / f"{j['name']}.png").exists()]
    if taken:
        sys.exit(f"these originals exist already and are not replaced: {taken}")
    network = run("docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}", "vantage-kibana-1").decode().strip()
    address = run("docker", "port", "vantage-kibana-1", "5601/tcp").decode().split("\n")[0].replace("0.0.0.0", "127.0.0.1")
    certificate = run("openssl", "s_client", "-connect", address, input=b"")
    key = run("openssl", "pkey", "-pubin", "-outform", "der", input=run("openssl", "x509", "-pubkey", "-noout", input=certificate))
    password = run("docker", "exec", "vantage-elasticsearch-1", "printenv", "ELASTIC_PASSWORD")
    with tempfile.TemporaryDirectory() as name:
        work = pathlib.Path(name)
        work.chmod(0o777)
        (work / "jobs.json").write_text(json.dumps(jobs))
        status = container(work, "capture", base64.b64encode(hashlib.sha256(key).digest()).decode(), network=network, stdin=password)
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        for job in jobs:
            for kind in ("png", "json"):
                if (work / f"{job['name']}.{kind}").exists():
                    shutil.copyfile(work / f"{job['name']}.{kind}", out / f"{job['name']}.{kind}")
    return status

if __name__ == "__main__":
    sys.exit(main())
