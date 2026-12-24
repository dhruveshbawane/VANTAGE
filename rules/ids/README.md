# Network IDS rules

- `vantage-local.rules`: signatures for Suricata 8. The installer adds public Emerging Threats signatures on the lab host; they are not part of this repository.
- `*.json`: rules for Elastic Security 9.6.0 that turn Suricata events into alerts. The files say `enabled: false`; `scripts/deploy-exploitation-rules.py --only ids --apply` creates and enables them.

Design, limits and tests: [network IDS](../../docs/network-ids.md).
