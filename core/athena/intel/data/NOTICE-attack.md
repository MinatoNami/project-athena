# ATT&CK data

## `attack-enterprise-v20.json`

A curated subset of MITRE ATT&CK Enterprise version 20: technique identifiers, names,
tactics and deprecation or revocation state. `athena/intel/attack.py` pins the file by
version, source URL and SHA-256 and refuses to load it if any of them differ. It holds
every technique Athena's detection, indicator, closeout and investigation work names,
including each technique the CWE table below maps to.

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

Add or re-check a technique in `attack-enterprise-v20.json` against the live technique
page, then update the SHA-256 in `PIN` in `athena/intel/attack.py`, and keep the
copyright line current with MITRE's terms of use. The tests in
`tests/test_attack_catalogue.py` refuse a mapping row that names a technique the
catalogue does not hold.
