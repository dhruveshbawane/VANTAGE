# Security policy

VANTAGE is a personal lab project, not a security product. It has no guaranteed support or response time and should not protect a production network.

## Report a problem

Please report these privately, not in a public issue:

- a credential, a real name or address, or other private data in this repository,
- a weakness in a script or configuration that puts users of this repository at risk.

Use **Security > Report a vulnerability** on the GitHub page of this repository. If that button is missing, open an issue that only asks for a private contact, without details.

Name the file and line, and the possible effect. Do not include working exploits or other people's data.

Missed detections, false positives and errors in documents are not security problems. A normal issue is fine.

## Safe use

- Use an isolated network and only machines that you own.
- Read a script before you run it. Some need administrator rights or create test accounts, services or a temporary web server.
- Replace all example values, and keep `.env`, `secrets/`, certificates and raw logs out of Git.
- Before you publish your own copy, run `python3 scripts/check-public-repo.py --offline` and look at every picture. The check finds patterns, not every private name.
