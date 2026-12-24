# Exercise 5: a small port check in the lab

**Goal:** check that network connections are recorded, and test the rule [Multiple Destination Port Connections](../detection-validation-matrix.md#multiple-destination-port-connections).

**Where:** only from ENDPOINT-02 (Windows 11) to ENDPOINT-03 (Ubuntu), with their lab addresses. Do not scan any other machine or any address outside the lab.

The rule needs at least 8 connections to at least 6 different ports of one machine within 6 minutes. It ignores 16 common domain ports, so choose other ports.

1. Check that connection events arrive with `event.category:network`, `event.type:connection`, `source.ip` and `destination.port`.
2. From ENDPOINT-02, make eight TCP connections to six approved ports of ENDPOINT-03. Use `Test-NetConnection -InformationLevel Quiet`, one port at a time. Do not use Nmap or a port range here.
3. Stop after eight connections. Search the events for the source, the target and the time of your test.
4. Check whether the rule raised an alert. Normal traffic can also trigger it, so confirm that the alert contains your connections. If the connections were not recorded, write this down as a telemetry gap.
5. Save the commands, ports, source, target, event IDs, queries and the result of the rule.

This exercise changes no settings, so there is nothing to clean up. A script for the same test is described in [endpoint tests](../validation/endpoint-tests.md#1-port-rule).
