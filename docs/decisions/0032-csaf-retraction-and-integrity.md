# 0032 — Retract vanished CSAF documents and verify their integrity with gpg

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 2.2 · migration `0052_csaf_documents`

---

## Context

CSAF 2.0 has no revocation category, so a provider retracts a document by stopping listing it. Athena read each listed document once, then kept its ranges forever. CSAF 2.0 section 7 also lets a provider publish `.sha256`, `.sha512` and `.asc` files beside each document, and pin its OpenPGP keys in `provider-metadata.json` under `public_openpgp_keys` (`url`, plus an optional `fingerprint`). Athena checked none of them.

Athena must not add a third-party OpenPGP library without a reason, and it must never treat what it could not check as checked.

## Decision

- **Ledger.** `csaf_document` records each document a provider lists (provider, URL, source record, integrity, last read, retracted).
- **Retraction.** A document is retracted only when a listing finishes without error and is not empty. Retraction flows through the existing source withdrawal, so findings become `unmatched` as they do for revoked CSAF 2.1 documents. Each retraction writes an audit entry. A failed listing never retracts. A record still listed at another URL, or by another provider, is kept. Documents read before the ledger existed are matched by the CSAF file-name rule (section 5.1). A document that returns is read again.
- **Hashes.** A published hash that does not match, or is not a hash, rejects the document.
- **Signatures.** `gpg` runs as a fixed-argument subprocess with no shell, a 30-second timeout, a temporary home directory, no options file, no agent autostart and no key retrieval. A signature counts only when gpg reports `GOODSIG` and `VALIDSIG` for a key whose fingerprint the provider metadata pins. Keys without a fingerprint are ignored. `BADSIG` and `REVKEYSIG` reject the document.
- **Unverified is not verified.** A missing gpg, key, pin or signature is recorded as `unverified`, or `hashed` when a hash matched, and never as `signed`.
- **Policy.** `ATHENA_CSAF_SIGNATURE_REQUIRED` lists providers, or `*`, whose documents must be `signed`. Any other result rejects the document.
- **Rejected documents.** A rejected document is not ingested. It is audited when its reason changes, and retried on later polls.
- **Image.** The core image installs Debian's `gpg` package.

## Consequences

- Pinning trusts the provider's own metadata. An attacker who controls the provider's site can change the pin as well as the document. The check proves that a mirror or cache did not alter the document, not that the provider stayed uncompromised.
- Until gpg is installed, every signed document stays `unverified`, and a provider that requires signatures yields nothing. Its source records the error.
- Each document needs up to three extra requests, for `.sha256`, `.sha512` and `.asc`. ROLIE `hash` and `signature` links are used instead when a feed gives them.

## Addendum: EUS, AUS, E4S and TUS hosts

Red Hat publishes mainline fixes against a major release (`enterprise_linux:9`) and the extended streams against a minor release (`rhel_eus:9.2`), with channel `eus`, `aus`, `e4s` or `tus`. A host reports its minor release (`VERSION_ID` 9.2) but not which stream it is subscribed to, so it is matched against both.

- **Both streams apply.** For an rpm host on minor release X.Y, the ranges for major release X and the ranges for exactly X.Y both apply. If either says affected, the host is affected. A range for a different minor release never applies.
- **The minor stream is preferred.** When both say affected, the finding points at the X.Y range and its fix. The fix-availability evidence says the fix needs the stream's subscription, and that the alternative is upgrading to the latest minor release, which brings the mainline fix.
- **The installed package shows the stream.** The mainline range is overruled only when the installed package is at or past the X.Y fix and carries the same minor dist tag (for example `el9_2`). A package with that tag can only have come from the extended stream. The mainline range then becomes a recorded conflict, not a match.
- **When the stream is unclear, the mainline range decides.** A package without a minor dist tag, or with a different one, cannot clear the host through the stream range. Examples are a mainline build installed on an older minor release, or a stream fix that carries no dist tag.
- Rocky Linux and AlmaLinux publish no extended streams, so for them only the major-release ranges apply, as before.
