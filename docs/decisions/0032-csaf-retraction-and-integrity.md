# 0032 — Retract vanished CSAF documents and verify their integrity with gpg

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) item 2.2 · migration `0052_csaf_documents`

---

## Context

CSAF 2.0 has no revocation category, so a provider retracts a document by stopping listing it. Athena read each listed document once, then kept its ranges forever. CSAF 2.0 section 7 also lets a provider publish `.sha256`, `.sha512` and `.asc` files beside each document, and pin its OpenPGP keys in `provider-metadata.json` under `public_openpgp_keys` (`url`, plus an optional `fingerprint`). Athena checked none of them.

Athena must not add a third-party OpenPGP library without a reason, and it must never treat what it could not check as checked.

## Decision

- **Ledger.** `csaf_document` records each document a provider lists (provider, URL, source record, integrity, last read, retracted).
- **What to read next.** The ledger decides, not the cursor. A listed document is read when it has never been tried at its listed revision (`read_revision`), so one that is listed late with an old timestamp, or whose row was unreadable for a while, is still read. Documents read before revisions were kept are taken as read up to the cursor, once. The cursor is kept to show how far a complete listing was followed.
- **Failures.** A document that fails its integrity check (`rejected`), or that is missing, not JSON or not a CSAF document Athena supports (`unreadable`), is recorded at the revision tried and retried on later polls, least recently tried first. Unread documents go first and retries get at most a quarter of a poll, so a document that always fails cannot hold up the rest. Any other fetch error ends the poll, and that document waits behind the unread ones next time.
- **Complete listings.** A listing is complete only when every distribution, feed and row was understood. An unreadable row or feed, an empty `changes.csv`, a ROLIE feed whose pages could not all be read, or a distribution without a usable URL or a known TLP label makes it incomplete.
- **ROLIE pages.** `next` links are followed and the pages combined, up to 100 pages a feed. Each link must be HTTPS on the feed's own origin (scheme, host and port). A next page that fails, is malformed, is on another origin, was already read, or is over the limit ends the walk: the documents found so far are still read, and the listing is incomplete. Listings are always fetched in full, never with `If-None-Match` or `If-Modified-Since`, because an unchanged first page says nothing about later ones.
- **Redirects.** `changes.csv` and every ROLIE page may redirect only within the origin the provider metadata names. Each hop is checked before it is requested. A listing that leaves its origin or HTTPS is not read, the worker logs `intel.csaf_listing_refused`, and the listing is incomplete; the provider's other listings are still read. `security.txt` and `provider-metadata.json` may redirect to another host, as providers do in practice, but only over HTTPS. Documents, hashes and signatures may redirect only within the origin of their listed URL, and a document that breaks this is `rejected`, as is one whose hash or signature does: a refused redirect does not show that the file is absent. Provider keys may be on another origin, but only over HTTPS; when a key is refused, a signature no other key verifies rejects its document. A redirect loop, or a redirect to nowhere, is refused too.
- **Retraction.** A document is retracted only when a listing finishes without error, is complete and is not empty. Retraction flows through the existing source withdrawal, so findings become `unmatched` as they do for revoked CSAF 2.1 documents. Each retraction writes an audit entry. A failed listing never retracts. A record still listed at another URL, or by another provider, is kept. Documents read before the ledger existed are matched by the CSAF file-name rule (section 5.1). A document that returns is read again.
- **Missing, unavailable and unusable integrity files.** Only a 404 or 410 shows that a hash or signature is not published. Any other status, a timeout or a connection error leaves that unknown, so the document is not ingested: it is recorded as `unreadable` and retried like any other failure, and the poll goes on. That includes 401 and 403, which say Athena may not read the file, not that it is absent or that the document was altered. A hash or signature file that arrives but cannot be used, because it is empty or over 32 MiB, rejects the document. The same rules apply to provider keys, but only when a document is signed and no other pinned key settles its signature. A 404 or 410 on a key makes it unavailable, not absent, because the provider metadata publishes its URL and fingerprint. Each key is fetched once a poll, and the worker logs `intel.csaf_key_unread` for each one it could not read. Five documents in a row whose integrity files get no answer at all end the poll, since each can wait a minute; those documents then wait behind the unread ones.
- **Hashes.** A published hash that does not match, or is not a hash, rejects the document.
- **Signatures.** `gpg` runs as a fixed-argument subprocess with no shell, a 30-second timeout, a temporary home directory, no options file, no agent autostart and no key retrieval. A signature counts only when gpg reports `GOODSIG` and `VALIDSIG` for a key whose fingerprint the provider metadata pins. Keys without a fingerprint are ignored. `BADSIG` and `REVKEYSIG` reject the document.
- **Unverified is not verified.** A missing gpg, key, pin or signature is recorded as `unverified`, or `hashed` when a hash matched, and never as `signed`.
- **Policy.** `ATHENA_CSAF_SIGNATURE_REQUIRED` lists providers, or `*`, whose documents must be `signed`. Any other result rejects the document.
- **Rejected documents.** A rejected document is not ingested. It is audited when its reason changes.
- **Image.** The core image installs Debian's `gpg` package.

## Consequences

- Pinning trusts the provider's own metadata. An attacker who controls the provider's site can change the pin as well as the document. The check proves that a mirror or cache did not alter the document, not that the provider stayed uncompromised.
- Until gpg is installed, every signed document stays `unverified`, and a provider that requires signatures yields nothing. Its source records the error.
- A provider that answers 403 instead of 404 for hashes or signatures it does not publish yields nothing until it is fixed. Its source records the error.
- A provider whose metadata still pins a key it has removed gets no document that only that key signed, until the key returns or the pin is dropped. The document's integrity detail names the key.
- A feed longer than 100 pages stays incomplete, so its vanished documents are not retracted and its last pages are not read. The worker logs `intel.rolie_incomplete`.
- A provider that removes a row while its pages are being read can shift another row out of sight. That document is retracted, then read again on the next poll that lists it.
- Each document needs up to three extra requests, for `.sha256`, `.sha512` and `.asc`. ROLIE `hash` and `signature` links are used instead when a feed gives them.

## Addendum: EUS, AUS, E4S and TUS hosts

Red Hat publishes mainline fixes against a major release (`enterprise_linux:9`) and the extended streams against a minor release (`rhel_eus:9.2`), with channel `eus`, `aus`, `e4s` or `tus`. A host reports its minor release (`VERSION_ID` 9.2) but not which stream it is subscribed to, so it is matched against both.

- **Both streams apply.** For an rpm host on minor release X.Y, the ranges for major release X and the ranges for exactly X.Y both apply. If either says affected, the host is affected. A range for a different minor release never applies.
- **The minor stream is preferred.** When both say affected, the finding points at the X.Y range and its fix. The fix-availability evidence says the fix needs the stream's subscription, and that the alternative is upgrading to the latest minor release, which brings the mainline fix.
- **The installed package shows the stream.** The mainline range is overruled only when the installed package is at or past the X.Y fix and carries the same minor dist tag (for example `el9_2`). A package with that tag can only have come from the extended stream. The mainline range then becomes a recorded conflict, not a match.
- **When the stream is unclear, the mainline range decides.** A package without a minor dist tag, or with a different one, cannot clear the host through the stream range. Examples are a mainline build installed on an older minor release, or a stream fix that carries no dist tag.
- Rocky Linux and AlmaLinux publish no extended streams, so for them only the major-release ranges apply, as before.
