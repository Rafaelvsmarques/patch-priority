# Security and privacy

Mock advisories only. Do not use this tool as the basis for real vulnerability, patch, compliance, or availability claims. Never publish actual asset inventory or confidential findings.

| Risk | Mitigation | Remaining boundary |
| --- | --- | --- |
| Misleading vulnerability claims | Mandatory synthetic marker, MOCK IDs, explicit notice | User-provided data may still be incorrectly labeled |
| False match | Exact ecosystem/name and numeric version range | No real ecosystem comparison or aliases |
| Malformed data | Strict schemas, key uniqueness, 2 MiB/1,000-record limits | Inputs require local trusted files and bounded host resources |
| Accidental overwrite | Exclusive CSV creation | Output may remain partial on file-system failure |
| Spreadsheet injection | Validated data-derived fields; fixed program strings | Use export_csv only with assess output |
| Overconfident prioritization | Every score explained; no match is not safety | Unvalidated weights; no threat intelligence or real impact assessment |

No external calls, account credentials, exploit steps, or package changes. The examples contain invented package identities and advisories. The score is a fictional additive policy, not CVSS. Real remediation requires human review and approved change control.
