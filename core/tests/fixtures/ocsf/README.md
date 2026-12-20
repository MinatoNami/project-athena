# Vendored OCSF 1.10.0 subset

`ocsf-1.10.0-findings-subset.json` is a hand-written, minimal extract of the OCSF schema at release 1.10.0. It holds only the classes and objects Athena exports from `core/athena/export/ocsf.py`, and only the attributes Athena emits or the schema requires. `core/tests/test_ocsf_schema_subset.py` checks every exported finding against it: required attributes, attribute names (an attribute not in the subset fails), types, enums, and the `at_least_one` and `just_one` constraints.

## Source

Read on 21 December 2026 from the `ocsf/ocsf-schema` repository at release 1.10 (`version.json` reads `1.10.0`; tag `v1.10.0`, release commit 2d20903, 20 November 2026):

- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/base_event.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/vulnerability_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/compliance_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/detection_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/incident_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/data_security_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/events/findings/application_security_posture_finding.json
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/objects/ (`metadata`, `product`, `_entity`, `_resource`, `resource_details`, `finding_info`, `vulnerability`, `cve`, `cvss`, `epss`, `cwe`, `affected_package`, `package`, `compliance`, `data_security`, `evidences`)
- https://raw.githubusercontent.com/ocsf/ocsf-schema/v1.10.0/dictionary.json for attribute types and the `severity_id` enum

## What the check found and changed

- `data_security` has no `category`; Athena now sends `detection_pattern` (the rule) and `detection_system_id` (11, Developer Security, for repository scans; 1, Endpoint, otherwise), which satisfies the object's `at_least_one` constraint. `pattern_match` is the matched text and is never sent.
- `vulnerability` takes exactly one of `advisory`, `cve` and `cwe`, so CWEs moved into `cve.related_cwes`.
- `cvss.version` is required; it is taken from the vector, and a score without a vector goes to `unmapped.cvss_score` instead.
- Application Security Posture Finding needs one of `application`, `compliance`, `remediation` or `vulnerabilities`; Athena sends `compliance`.
- Detection Finding now sets `is_alert`.
- Incident Finding extends `base_event`, not `finding`: it carries `finding_info_list` instead of `finding_info`, and its own `status_id` enum (1 New, 2 In Progress, 3 On Hold, 4 Resolved, 5 Closed).

## Known gaps

- Incident Finding also requires one of `assignee` or `assignee_group`. Athena has no incident producer yet (`incident` is a reserved kind), so the export does not meet that constraint and the test records it.
- Types for some attributes come from a summary of `dictionary.json` rather than a verbatim read; `epss.score` is `string_t` in the dictionary although its description reads as a probability.
- Class uids are `2000 + uid`; the dictionary confirms this for Detection Finding (2004).
- Attributes inherited from profiles (`cloud`, `host`, `datetime`, and others) are not in the subset; Athena does not emit them.
