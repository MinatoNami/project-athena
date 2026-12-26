# Vendored ATT&CK data

## `techniques.toml`

Technique identifiers, names and tactics from MITRE ATT&CK Enterprise, version 20.1,
read from <https://attack.mitre.org/> on 21 December 2026. Only the techniques the
mapping below names are included; the full catalogue arrives with plan item 5.3, which
replaces this source through the `AttackCatalogue` interface in
`athena/intel/attack.py`.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.

ATT&CK® is a registered trademark of The MITRE Corporation. The terms of use
(<https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>) state:

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license
> to use ATT&CK® for research, development, and commercial purposes. Any copy you make
> for such purposes is authorized provided that you reproduce MITRE's copyright
> designation and this license in any such copy.

## `cwe_techniques.toml`

Athena's own hand-curated table from CWE weakness class to the ATT&CK techniques most
plausibly used to exploit it. It is not a MITRE CAPEC or ATT&CK mapping and MITRE has
not reviewed it. It is small on purpose: a CWE that is not listed has no mapping, and
the `lookup_attack_technique` tool says so rather than guessing.

## Updating

Change `attack_version` and `retrieved` in `techniques.toml` whenever a technique is
added or re-checked, confirm each name and tactic against the live technique page, and
keep the copyright line current with MITRE's terms of use. The tests in
`tests/test_attack_catalogue.py` refuse a mapping row that names a technique the
catalogue does not hold.
