#!/usr/bin/env python3
"""Replace the password of the Elasticsearch administrator "elastic". The password is never shown and never on a command line.

usage: rotate-elastic-password.py --check    look only, change nothing
       rotate-elastic-password.py --apply    new random password; Elasticsearch restarts once, for about one to two minutes

Only the Elasticsearch container uses this password, for its health check and for the scripts that run inside it. Kibana, Logstash and
Fleet Server log in with their own account, API key and token. During the restart, agents and Logstash keep their events and send them later.
The new password is in .env (mode 600). The .env before it is kept next to it as .env.before-TIME; delete it when everything works.
"""
import datetime
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
ENV, NAME = ROOT / ".env", "vantage-elasticsearch-1"
CURL = 'IFS= read -r p; curl -sS -o /dev/null -w "%{http_code}" --max-time 20 --cacert config/certs/ca.crt -K <(printf "user=elastic:%s" "$p") '


def run(command, text="", seconds=60):
    done = subprocess.run(command, input=text, capture_output=True, text=True, timeout=seconds)
    return done.returncode, done.stdout.strip()


def login(password):
    """HTTP status of a login. The password goes through standard input."""
    return run(["docker", "exec", "-i", NAME, "bash", "-c", CURL + "https://localhost:9200/_security/_authenticate"], password + "\n")[1]


def change(old, new):
    script = CURL + '-X POST -H "Content-Type: application/json" --data-binary @- https://localhost:9200/_security/user/elastic/_password'
    return run(["docker", "exec", "-i", NAME, "bash", "-c", script], old + "\n" + json.dumps({"password": new}))[1]


def stored():
    found = re.findall(r"(?m)^ELASTIC_PASSWORD=(.*)$", ENV.read_text())
    if len(found) != 1:
        raise SystemExit("STOP: .env has no single ELASTIC_PASSWORD line")
    return found[0].strip().strip("'\"")


def health(name):
    return run(["docker", "inspect", name, "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}"])[1]


def compose():
    """The same files and settings with which the container was started."""
    labels = json.loads(run(["docker", "inspect", NAME, "--format", "{{json .Config.Labels}}"])[1])
    command = ["docker", "compose", "--project-name", labels["com.docker.compose.project"]]
    for path in labels["com.docker.compose.project.environment_file"].split(","):
        command += ["--env-file", path]
    for path in labels["com.docker.compose.project.config_files"].split(","):
        command += ["-f", path]
    return command


def main():
    if sys.argv[1:] not in (["--check"], ["--apply"]):
        raise SystemExit(__doc__)
    old = stored()
    rows = [("the password in .env is the running one", login(old) == "200"), ("a wrong password is refused", login("wrong-" + secrets.token_hex(4)) == "401"),
            (".env can be read only by its owner", ENV.stat().st_mode & 0o077 == 0), ("the compose files are valid", run(compose() + ["config", "--quiet"])[0] == 0),
            ("no campaign is running", run(["pgrep", "-f", r"python3.*campaign\.py (run|resume|test|record)"])[0] == 1)]
    rows += [(f"{n} is healthy", health(n) in ("healthy", "running")) for n in (NAME, "vantage-kibana-1", "vantage-logstash", "vantage-fleet-server")]
    for text, ok in rows:
        print("  ok     " if ok else "  PROBLEM", text)
    if not all(ok for _, ok in rows):
        raise SystemExit("nothing was changed")
    if sys.argv[1] == "--check":
        return
    new, moment = secrets.token_urlsafe(24), datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    text = ENV.read_text()
    for path, content in ((ENV.with_name(f".env.before-{moment}"), text), (ENV.with_name(".env.new"), re.sub(r"(?m)^ELASTIC_PASSWORD=.*$", lambda _: "ELASTIC_PASSWORD=" + new, text))):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:      # both on disk before anything changes
            file.write(content)
    if change(old, new) != "200" or login(new) != "200":
        raise SystemExit("STOP: Elasticsearch did not accept the change. .env is unchanged; compare .env.new before you delete it")
    os.replace(ENV.with_name(".env.new"), ENV)
    print("  password changed; Elasticsearch restarts once to read it")
    run(compose() + ["up", "-d", "--no-deps", "elasticsearch"], seconds=240)
    names = (NAME, "vantage-kibana-1", "vantage-logstash", "vantage-fleet-server")
    end = time.monotonic() + 420
    while time.monotonic() < end and not (login(new) == "200" and all(health(n) in ("healthy", "running") for n in names)):
        time.sleep(10)
    rows = [("the new password works", login(new) == "200"), ("the old password is refused", login(old) == "401")] + [(f"{n} is healthy", health(n) in ("healthy", "running")) for n in names]
    for text, ok in rows:
        print("  ok     " if ok else "  PROBLEM", text)
    print("The new password is in .env. Read it there when you log in to Kibana; do not paste it into a chat.")
    raise SystemExit(0 if all(ok for _, ok in rows) else 1)


if __name__ == "__main__":
    main()
