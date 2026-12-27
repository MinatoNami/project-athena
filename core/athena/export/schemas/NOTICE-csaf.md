# Notice: CSAF JSON schemas

The two JSON schemas in this directory are vendored unchanged from OASIS Open's Common Security Advisory Framework (CSAF) Technical Committee. Athena's CSAF VEX export is checked against them, at export time and in `core/tests/test_csaf_vex.py`.

| File | Source | Pin | SHA-256 |
|---|---|---|---|
| `csaf-2.0.json` | https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json (CSAF 2.0 OASIS Standard, `$id` https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json) | OASIS Standard, 18 November 2022 | `29c114b35b0a30831f1674f2ab8b3ed9b2890cfeaa63b924ac6ed9d70ef44262` |
| `csaf-2.1.json` | https://github.com/oasis-tcs/csaf, `csaf_2.1/json_schema/csaf.json` (`$id` https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json) | commit `0e66daf53ec1260de5a626345ab55fd433c661ff`, 21 October 2026 | `72fcadc3e1a4dc48a7c6dcca8840e38fa3bceb7e3aba00c7ac2254f6e24659e7` |

- **Retrieved:** 21 December 2026.
- **Copyright and licence:** Copyright OASIS Open. The schemas are work products of the OASIS CSAF Technical Committee, governed by the OASIS Intellectual Property Rights Policy under the committee's Non-Assertion Mode, as stated in the repository's `LICENSE.md` at the pinned commit. They are redistributed here unmodified, with this attribution.
- **CSAF 2.1 status:** the 2.1 schema comes from the committee's working repository, not from a published OASIS Standard. Athena emits CSAF 2.1 only when a request opts in, and the default stays 2.0.
- **Referenced schemas not vendored:** both schemas `$ref` the FIRST CVSS schemas, and 2.1 also references the CVSS 4.0, SSVC and CSAF extension schemas. Athena's export emits no scores, metrics or extensions, so the validator never reaches those references; it fails loudly if a document ever does.

To update a schema, download it, record the new pin and SHA-256 here, and run `core/tests/test_csaf_vex.py`.
