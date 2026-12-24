"""Talks to the lab machines. The only way in is SSH with a key that starts the machine's own list of harmless tests."""
import json
import subprocess
import time

class Unavailable(Exception):
    """The machine cannot be used now; the text says what is missing."""

class JobFailed(Exception):
    pass

SILENT = "switched off, not in the lab network, or the one-time setup is missing"
HUNG = "port 22 accepts connections, but its SSH server does not answer: Windows or Linux hangs there. Restart this machine; the setup does not have to be repeated"

class Machine:
    def __init__(self, name, settings, key, known_hosts):
        self.name, self.address, self.alias = name, settings.get("address") or "", settings.get("alias")
        self.policy, self.target_only = settings.get("policy"), settings.get("target_only", False)
        self.key, self.known_hosts = key, known_hosts

    def ask(self, text):
        """One request, one JSON answer. The account and the command on the other side are fixed."""
        if not self.address:
            raise Unavailable("not configured")
        command = ["ssh", "-i", str(self.key), "-F", "none", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=10",
                   "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "LogLevel=ERROR", f"labcampaign@{self.address}", text]
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise Unavailable("no answer within 60 seconds")
        error = done.stderr.lower()
        for sign, meaning in (("permission denied", "the one-time setup has not been run on this machine"), ("host key verification failed", "its SSH identity has changed; see README, Troubleshooting"),
                              ("connection refused", "no SSH server; run the one-time setup"), ("banner exchange", HUNG), ("timed out", SILENT),
                              ("no route to host", "switched off or not in the lab network")):
            if done.returncode == 255 and sign in error:
                raise Unavailable(meaning)
        line = next((l for l in reversed(done.stdout.splitlines()) if l.startswith("{")), None)
        if line is None:
            raise Unavailable(f"unexpected answer (exit code {done.returncode})")
        return json.loads(line)

    def start(self, job, action, **values):
        """Asking again with the same job ID returns the existing job; nothing runs twice."""
        answer = self.ask(" ".join(["start", job, action] + [f"{k}={v}" for k, v in values.items()]))
        if answer.get("state") in ("refused", "unknown"):
            raise JobFailed(f"{self.name} refused {action}: {answer.get('error', 'the job did not start')}")
        return answer

    def status(self, job):
        return self.ask(f"status {job}")

    def release(self, job):
        return self.ask(f"release {job}")

    def wait(self, job, seconds, poll=5, until=None):
        """Wait for the end of a job, or for a text in its output. Short connection losses are tolerated."""
        end, answer, problem = time.monotonic() + seconds, None, "no answer"
        while True:
            try:
                answer = self.status(job)
                if answer["state"] != "running" or (until and until in answer.get("log", "")):
                    return answer
                problem = "still running"
            except Unavailable as error:
                problem = str(error)
            if time.monotonic() > end:
                raise JobFailed(f"{self.name}: {problem} after {seconds} seconds")
            time.sleep(poll)

    def check(self, job):
        """State of the machine, measured by its own worker."""
        self.start(job, "check")
        return result(self.wait(job, 90, 1))

def result(answer):
    line = next((l for l in reversed(answer.get("log", "").splitlines()) if l.startswith("RESULT ")), None)
    if answer.get("exit") != 0 or line is None:
        raise JobFailed(f"the check failed: {answer.get('log', '')[-300:].strip()}")
    return json.loads(line[7:])
