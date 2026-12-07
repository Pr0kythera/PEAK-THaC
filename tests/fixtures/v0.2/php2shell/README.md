# Example: PHP2Shell hunt (synthetic)

A complete Hunt-as-Code v0.2 repository for one hunt. **No real hunt was
performed.** The organisation, hosts, tickets, case and work item numbers are
fictitious, and every IP address comes from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). The threat is real: PHP2Shell
(CVE-2026-109618 and CVE-2026-109619), patched on 21 October 2026.

The queries are written in KQL against endpoint and gateway table names, and the
detection proposal also carries a Sigma version. These are implementation
values only; the schema itself names no product. The queries are plausible but
untested.

## The scenario

A PEAK hypothesis hunt covers 23 internet-facing PHP hosts in two fictitious
applications: Customer Portal (environment `cloud-a`) and Partner API
(environment `cloud-b`). The run:

- finds one compromised host (web-a-07): a burst of large POSTs, then a shell
  spawned by the PHP worker, a dropped file, and a beacon to a public IP;
- records a scanning campaign as a **finding group** (score 0.49, below the
  escalation threshold), not a case;
- catches a **prompt-injection attempt**: a user agent asking an "AI analyst"
  to classify the traffic as benign. It is escalated, and its classification
  is not lowered;
- reports that 4 hosts have no endpoint sensor and that Partner API web logs
  are not collected, instead of claiming a clean result for them;
- shows the query fixer correcting a wrong column name in q-02, and proposes a
  `definition_patch` so the definition gets fixed too.

## Files and what each shows

| Path | Kind | What to look at |
| --- | --- | --- |
| `config/systems.yaml` | config | Aliases for external systems; status map for the work tracking system |
| `config/scoring.yaml` | config | Notability weights, the single escalation and embedding threshold, risk matrix |
| `config/policy.yaml` | config | Evidence caps (25 rows, 512 characters) and the human-corroboration rule for context entries |
| `hunts/hunt-01M8K96NR073XRWWKKD7PR53DW/hunt.yaml` | hunt | `peak` (hypothesis, rationale, met and null hypothesis), techniques with tactics, query implementations with store routing, review fields |
| `hunts/hunt-01M8K96NR073XRWWKKD7PR53DW/runs/run-01M8NGKTR0VTR5V2XBWQJZBQAT.yaml` | hunt_run | `lookback.achieved_by_segment`, sliced execution, fixer attempts, findings and a finding group, the `outcomes` snapshot, gate hold and release, `follow_ups`, `grading` |
| `hunts/hunt-01M8K96NR073XRWWKKD7PR53DW/runs/run-01M8NGKTR0VTR5V2XBWQJZBQAT.md` | report | Generated output; gap details deliberately absent |
| `evidence/run-01M8NGKTR0VTR5V2XBWQJZBQAT/` | evidence | Untrusted cells stored as `{value, trust}`; the injection text quoted and annotated with markers |
| `context/` | context_entry | Three pre-existing promoted entries; one fact promoted deterministically; one `reduces_hunting` candidate awaiting a human |
| `gaps/` | gap | Two visibility gaps and two detection gaps, list-valued coverage cells, fingerprints, remediation links |
| `detections/` | detection | A `new` rule (KQL and Sigma) with backtest; an accepted `modify`; a `coverage_confirmed` for the scanner rule |
| `risks/` | risk | One `raised` to the risk register with review fields; one `proposed` |
| `datasets/` | dataset | Field-level `trust` flags, routing by data age, health and coverage; one `degraded` |

## Suggested reading order

1. `hunt.yaml`, the plan.
2. The run record, which links to everything else through its `outcomes`
   snapshot.
3. The injection evidence file (`evidence/run-01M8NGKTR0VTR5V2XBWQJZBQAT/evd-01M8NSHFC0VXBVB7YZKW85K4YM.yaml`).
4. The candidate context entry (`context/process/`), then the `new` detection,
   which explains why its backtest carries no exclusion yet.
5. The report, to see what recipients receive.

## Checking it

```sh
python3 ../../tools/validate.py .
```
