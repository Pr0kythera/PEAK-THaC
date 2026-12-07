# Example: PHP2Shell hunts (synthetic)

A complete Hunt-as-Code v0.3 repository with two hunts. **No real hunt was
performed.** The organisation, hosts, tickets, case and work item numbers are
fictitious, and every IP address comes from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). The threat is real: PHP2Shell
(CVE-2026-109618 and CVE-2026-109619), patched on 21 October 2026.

The queries are written in KQL against endpoint and gateway table names, and the
detection proposal also carries a Sigma version. These are implementation
values only; the schema itself names no product. The queries are plausible but
untested.

A v0.2 version of the first hunt is kept, frozen, under
`tests/fixtures/v0.2/php2shell` to show that older records keep validating.

## Hunt 1: a test hunt that confirms a compromise

A PEAK hypothesis hunt (`question: test`, `technique: rule`) covers 23
internet-facing PHP hosts in two fictitious applications: Customer Portal
(`cloud-a`) and Partner API (`cloud-b`). It sets a detection goal of 0.8. The
run:

- finds one compromised host (web-a-07): a burst of large POSTs, then a shell
  spawned by the PHP worker, a dropped file, and a beacon to a public IP. It is
  `confirmed_malicious` because incident response confirmed it by disk
  forensics; the confirmation names a producer registered in
  `config/producers.yaml` and a separate human attestor;
- runs **positive controls** for three queries. One matched only 4 of 5 planted
  events, because a `php-cgi` parent was not in the query;
- records **detection probability** per segment: 0.66 for endpoint telemetry
  (19 of 23 hosts, 4 of 5 controls) and 0.65 for web access logs (15 of 23
  hosts, 6 of 6). The goal of 0.8 is not met, and the conclusion says so;
- states its conclusion as **limited** assurance, likelihood
  **almost certain**, confidence **high**, with a statement that names the
  four uncovered hosts;
- **rules out** eleven PHP-to-bash executions as a deployment hook (benign,
  matching alternative `alt-1`), and a scanner burst against a patched host
  (`attempted_not_vulnerable`, with the control and how it was checked);
- logs one **deviation**: the query fixer renamed a column in q-02;
- records a scanning campaign as a finding group, and catches a
  prompt-injection attempt in a user agent without lowering its class;
- stops with `stopped_by: futility`: more iterations could not raise coverage,
  because the shortfall is missing telemetry.

## Hunt 2: a characterise hunt that builds a baseline

A PEAK baseline hunt (`question: characterise`, `technique: statistical`)
stacks the public destinations of the same web servers. Its run:

- **builds a baseline** from two non-adjacent windows (August, and 8 to 30
  September), excluding a maintenance period, with three cleanliness checks
  passed and a human review; the statistics sit in an isolated evidence record;
- **judges the first week of October** against it. That window does not overlap
  the build or tuning windows, so thresholds were not tuned on the data being
  judged;
- finds one new destination, rules it out as benign (a vendor package mirror
  used by an approved change), and concludes `null_supported` with limited
  assurance and detection probability 0.83 (19 of 23 hosts, 3 of 3 planted
  destinations flagged).

## Files and what each shows

| Path | Kind | What to look at |
| --- | --- | --- |
| `config/systems.yaml` | config | Aliases for external systems; status map for the work tracking system |
| `config/scoring.yaml` | config | Notability weights, the escalation and embedding threshold, risk matrix |
| `config/policy.yaml` | config | Evidence caps, context corroboration, assurance, confirmation and reporting bands |
| `config/producers.yaml` | config | Who can confirm findings; the pipeline itself is query-only and cannot |
| `hunts/hunt-01M8K96NR073XRWWKKD7PR53DW/` | hunt, hunt_run, report | Hunt 1: question, detection goal, alternatives, stop rule; the run's controls, assessment, outcome, deviations, ruled-out entries and confirmation |
| `hunts/hunt-01M3Y0WW80CZJYWWSNM0B65RPE/` | hunt, hunt_run, report | Hunt 2: a characterise hunt and the run that built its baseline |
| `baselines/` | baseline | Build windows, exclusions, cleanliness checks, validity, deviation rule and false-alarm budget |
| `evidence/` | evidence | Untrusted cells stored as `{value, trust}`; the injection text annotated with markers; baseline statistics with `purpose: baseline_summary` |
| `context/` | context_entry | Promoted entries, and one `reduces_hunting` candidate awaiting a human |
| `gaps/` | gap | Visibility and detection gaps, coverage cells, fingerprints |
| `detections/` | detection | A proposed `new` rule; an accepted `modify` with `disposition: promote`; a `coverage_confirmed` |
| `risks/` | risk | One raised to the risk register; one proposed |
| `datasets/` | dataset | Field-level `trust` flags, routing by data age, health and coverage |

## Suggested reading order

1. Hunt 1's `hunt.yaml`, the plan.
2. Its run record: `execution.positive_controls`, `assessment`, `outcome`,
   `ruled_out` and the confirmation on the first finding.
3. `config/producers.yaml`, the trust anchor behind that confirmation.
4. The two generated reports, to see what recipients receive.
5. Hunt 2's run and its baseline.

## Checking it

```sh
python3 ../../tools/validate.py .
python3 ../../tools/metrics.py .
python3 ../../tools/export_athf.py . run-01M8NGKTR0VTR5V2XBWQJZBQAT -o /tmp
```
