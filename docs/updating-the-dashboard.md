# Updating the dashboard

The dashboard is built in two steps. Do not edit the results by hand: the next build overwrites them.

1. `scripts/build-public-dashboard.py` reads the evidence files of this repository and writes `dashboard/app/src/dataset/evidence.json` and `dashboard/screenshots/`.
2. `npm run build` in [`dashboard/app/`](../dashboard/app/) builds the page into `dashboard/`.

## Where the numbers come from

| Shown on the page | File that decides it |
|---|---|
| Status of all 36 rules | [`rule-validation-matrix.md`](rule-validation-matrix.md), itself built from the rule files, `rules/core-validation-status.json` and the test results |
| Number of alerts per rule, total and high severity | `rules/telemetry-snapshot.json` |
| Traced alerts of the nine core rules | Newest `validation/runs/<time>/detection-validation.json`, one for all rule versions and one for the current versions |
| Single alerts, their times, time to alert, and traced alerts of the other rules | `validation/runs/campaign-*/campaign.json` and `alerts.csv` |
| Adversary Simulation: runs, times, sources, targets and outcomes | `steps.csv`, `scenarios.csv` and `alerts.csv` of each `validation/runs/campaign-*/`, and `ops/campaign/scenarios.yaml`. The build stops if they contradict each other. Two scenarios without a target in their alerts, S25 and S06, and scans that raised no alert use the test description, and the page says so |
| Adversary Simulation: machines, facts about Kali, reasons for incomplete results | The tables in [`adversary-simulation.md`](adversary-simulation.md). The build stops if a rule without an alert has no reason there, or if a machine's tests differ from the reports |
| Status of an alert (open, acknowledged, closed) | The text of its picture in [`evidence-text.json`](evidence-text.json). The test reports do not record it, so alerts without a picture show "Not recorded" |
| User of an alert | The account in its published source event, also from `evidence-text.json` |
| Pictures and evidence register | [`evidence-register.json`](evidence-register.json) and `screenshots/` |
| Sanitised alert records | [`alert-records.json`](alert-records.json), made from the private originals by `scripts/extract-alert-records.py`; `--check` compares it with the public reports |
| Explanation of each PARTIAL rule | `OPEN` in `scripts/build-public-dashboard.py` |

## After collecting new evidence

1. Copy only the finished report folder of the new test into `docs/validation/runs/`. Raw logs, original screenshots and mappings stay outside this repository.
2. For new core rule figures, run these two commands on the SIEM. They only read stored alerts. Copy the two new folders as well.

   ```bash
   python3 scripts/validate-detections.py --write
   python3 scripts/validate-detections.py --current --since <time of the last rule change> --write
   ```

3. For new pictures, add the anonymised files to `docs/screenshots/` and describe them in `docs/evidence-register.json`. Look at every picture before you add it.
4. Rebuild in this order:

   ```bash
   python3 scripts/build-rule-matrix.py
   python3 scripts/build-test-mapping.py
   python3 scripts/build-evidence-register.py
   python3 scripts/build-public-dashboard.py
   ```

5. If a PARTIAL rule changed its result, the last command stops. Remove or change its explanation in `OPEN`. A result is never set there; it follows from the test reports.
6. Build and check the page. This needs Node.js 22.12 or newer:

   ```bash
   cd dashboard/app
   npm ci
   npm run check
   ```

   The tests contain the expected figures, such as 36 PASS and the number of alerts. Change them only after comparing the new figures with their source files.
7. Run `python3 tests/run-all.py` and open the page. Replace `dashboard/preview.png` if the overview changed.

## On Windows

Use Python 3.12 or newer. Set UTF-8 first, then use `python` instead of `python3`:

```powershell
$env:PYTHONUTF8 = 1
python scripts/build-public-dashboard.py
```

The dashboard was built and tested on Windows 11 with Python 3.14 and Node.js 26.
