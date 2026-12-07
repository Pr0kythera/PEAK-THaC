<!-- GENERATED from run-01M8NGKTR0VTR5V2XBWQJZBQAT.yaml by the report template. Do not edit by hand. -->
<!-- SYNTHETIC EXAMPLE - Hunt-as-Code schema v0.3. No real hunt was performed. -->

**TLP:AMBER** - distribution limited to dl-hunt-team, dl-detection-engineering, dl-web-platform

# Hunt report: PHP2Shell exploitation of internet-facing PHP web servers

| | |
| --- | --- |
| Hunt | hunt-01M8K96NR073XRWWKKD7PR53DW (v1.1.0), PEAK hypothesis |
| Run | run-01M8NGKTR0VTR5V2XBWQJZBQAT, completed 2026-11-30 09:41 UTC |
| Result | **Confirmed** - 1 compromise, confirmed by incident response forensics |
| Assurance | Limited; likelihood almost certain; confidence high |
| Detection probability | Weakest segment 0.65 against a goal of 0.8 (inputs: 19 of 23 hosts and 4 of 5 controls for endpoint; 15 of 23 hosts and 6 of 6 for web access) |
| Lookback | 2026-09-21 to 2026-11-30; full for Customer Portal, partial for Partner API |
| ATT&CK | T1190, T1059.004, T1105 |

## Summary

One Customer Portal host (web-a-07) shows a likely PHP2Shell exploitation on 2026-11-14: a burst of large POSTs ending in HTTP 500, then the PHP worker downloaded and ran a file from a public IP, which kept connecting to a second public IP up to the run. Separately, six scanner IPs probed the portal without follow-on activity, and one source sent text aimed at an AI analyst. Eleven PHP-to-bash executions on web-a-03 and web-a-11 matched approved change tickets.

## Conclusion

Based on the procedures performed, web-a-07 was compromised through PHP2Shell on 2026-11-14. No other compromise was found on the 19 hosts with endpoint telemetry. Four Partner API hosts were not covered. Detection probability was 0.66 for endpoint telemetry and 0.65 for web access logs, against a goal of 0.8, so the goal was not met.

## Findings

| Finding | Class | Decision | Verdict |
| --- | --- | --- | --- |
| Exploitation and implant on web-a-07 | confirmed_malicious | Escalated | True positive |
| Injection text aimed at an AI analyst in a user agent | injection_attempt | Escalated | True positive |
| PHP2Shell scanning from 6 source IPs (group) | suspicious | Recorded, not escalated | n/a |

Ruled out: 11 PHP-to-bash executions on two hosts (deployment hook, approved changes) and one scanner burst against a patched host.

Raw evidence is held in the restricted evidence store and is not reproduced here.

## Outcomes

- **Gaps:** 4 raised (2 visibility, 1 detection missing, 1 detection weakness). Details are held in the restricted repository and are not included in this report.
- **Detections:** 1 new rule proposed, 1 rule change accepted, 1 existing rule confirmed as covering the scanning activity.
- **Risks:** 1 raised to the risk register (high), 1 proposed for review.
- **Environment knowledge:** 1 fact recorded (web-a-07 PHP version), 1 awaiting human approval (deployment hook behaviour).

## Follow-ups

- Hunt the estate for the beacon pattern seen to 203.0.113.52.
- Re-run against the Partner API once its visibility gaps are resolved.
- Patch the hunt definition to v1.1.1 (q-02 column name).

---
Full record: `hunts/hunt-01M8K96NR073XRWWKKD7PR53DW/runs/run-01M8NGKTR0VTR5V2XBWQJZBQAT.yaml`. Graded 4/4/3/5/4.
