# Vendored D3FEND identifiers

`d3fend.toml` holds a small subset of technique identifiers and labels from MITRE D3FEND
release 1.6.0, read from <https://d3fend.mitre.org/api/technique/all.json> on
21 December 2026. Only the countermeasures Athena's playbooks can name are included. A
playbook step that names an identifier outside this list is refused, so adding a
countermeasure means adding it here first, checked against the same source.

D3FEND is published by The MITRE Corporation. The D3FEND ontology repository
(<https://github.com/d3fend/d3fend-ontology>) is released under the MIT licence.

D3FEND™ is a trademark of The MITRE Corporation.

## Updating

Fetch the technique list for the new release, confirm each identifier and label below
still exists unchanged, bump `version` and `retrieved`, and run
`tests/test_playbooks.py`, which checks every shipped playbook against this list.

The countermeasure names here must match the pinned D3FEND mapping in
`athena/intel/data/d3fend-1.6.0-attack-mapping.json` for every identifier both lists
hold, and both must name the same release; `tests/test_playbooks.py` checks this. This
list stays separate because it also holds countermeasures the curated ATT&CK mapping
does not include (D3-AI, D3-CE, D3-CR, D3-EI, D3-FEV, D3-NTF, D3-PE).
