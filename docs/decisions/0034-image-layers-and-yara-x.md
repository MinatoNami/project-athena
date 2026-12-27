# 0034 — Image layer extraction and the YARA-X scanner

**Status:** Accepted · **Date:** 21 December 2026
**Related:** [Security Agent Implementation Plan](../SECURITY_AGENT_PLAN.md) items 2.4 (image layers) and 2.7 (YARA-X), invariants 8 and 9

---

## Context

Athena had never extracted a container image. Syft reads an image's package database through the docker socket proxy, but no file inside the image was checked, so a `.pth` start-up hook baked into an image (the `agent-framework` 1.26.1/1.26.2 shape) went unnoticed. Item 2.7 adds YARA-X over repository checkouts and those extracted trees. YARA-X 1.25 (26 November 2026) changed the compiled-rules format from `bincode` to `postcard`, so rules compiled by one engine cannot be trusted to load in another.

## Decisions

### Extraction runs in two sandboxed steps with a stdlib extractor

- **Tool:** `athena/scanners/layer_extract.py` is stdlib-only and imports nothing from Athena (a test enforces this). It runs as `python -I` in the official `python:3.12.16-alpine` image, pinned by digest (`layer_image`). We chose this over crane, skopeo or umoci for three reasons:
  - crane reads registries, not the docker daemon where Athena's images live;
  - skopeo with umoci means two more third-party images, and no official umoci image exists;
  - every safety rule below has to be ours, and testable without a container either way.
- **Export:** the image is exported with `GET /images/{name}/get` (`docker save`) through the existing docker socket proxy (`IMAGES: 1`, `POST: 0`, so nothing can be pulled). This sandbox's egress allowlist names only that proxy (purpose `layers.image`), and the archive is capped at `image_layer_max_archive_bytes`.
- **Extraction:** a second sandbox with no network applies the layers in manifest order.
  - **Whiteouts:** a layer's whiteouts, opaque ones included, are applied before its own files, so they hide only lower layers.
  - **Refused:** absolute paths, `..`, backslashes, and hard links that leave the root. A refusal makes the extraction incomplete.
  - **Skipped and counted:** symlinks and device, FIFO and other special files are never created. Without symlinks, nothing can be written through one, and the scanners cannot follow one out of the tree. Whatever such an entry replaces from a lower layer is still removed, and counted as `replaced`, because the image no longer holds it.
  - **Modes:** files are written 0644 and directories 0755, with `O_EXCL|O_NOFOLLOW`.
  - **Limits:** file count (`image_layer_max_files`), total bytes (`image_layer_max_bytes`) and entries per layer are bounded. Reaching a limit stops extraction as incomplete.
- **Partial never counts as clean:** when extraction is incomplete, both the start-up hook scan and the YARA-X scan of that tree are recorded as `partial` with the reason, so `record_code_scan` resolves nothing. When export or extraction fails outright, both are recorded as `failed`.

### A scan is bound to the asset's digest, never to its tag

*Added 26 December 2026.* An image asset is keyed by the digest `docker image ls --digests` reports, but its tag can be moved to another image at any time, even between the layer scan and Syft.

- **Finding the image:** a sandboxed `GET /images/{name}/json` through the same proxy looks up `repository@digest`, then the bare digest, then the tag. The bare digest is needed because the containerd store drops `repository@digest` when the tag moves.
- **Accepting it:** the asset's digest must be Docker's own ID for the image, or one of its repository digests. A repository digest is that of the manifest or index the image was pulled as. The classic store's ID is the config digest; the containerd store's ID is the manifest or index digest.
- **Scanning it:** the layer export and Syft are both given Docker's ID, which no tag move can change.
- **Checking the result:** the exported archive must name that ID. Syft reports the config digest, so its result must match either the ID or the uncompressed layer digests Docker reported, which are the same in both stores.
- **Otherwise inconclusive:** when only the tag is found and it names another image, or the identity cannot be confirmed, the runs are recorded as `failed` with `inconclusive` in the image run's stats. Nothing else is recorded and no finding is resolved. A tag pointing at one platform's manifest of an index the asset names is also inconclusive, because Docker does not link the two.

### Image findings go through `record_code_scan`

Images are assets, and `record_code_scan` resolves stale findings only on a `succeeded` run, scoped to (asset, kind, tool). Image start-up hooks therefore use the existing `startup-hook` kind, with paths relative to the image root, and YARA-X matches use the same producer path for repositories and images. `resolve_absent(kind="malicious_package")` was rejected here: it is scoped only by subject, so a YARA-X run would resolve another producer's `malicious_package` findings on the same asset.

### YARA-X matches are code findings of kind `malicious_package`

- **Kind:** the code-finding kind is `malicious_package` and the tool is `yara-x`. Using the generic finding kind's name means the parallel move of `code_finding` into the generic finding lifecycle can map it one to one.
- **Fields:** severity and title come from the rule's `severity` and `description` metadata; severity defaults to `high`.
- **Identity:** a finding's identity is (rule, path).
- **Status:** per-file `error:` lines and unreadable output lines make the run `partial`. Exit 124 is a `timeout`, which keeps the matches found so far and resolves nothing.

### Compiled rules are cached by engine and rules hash

- **Rules:** they ship as source in `athena/scanners/yara_rules/*.yar`, packaged with core.
- **Cache key:** `<engine version>-<sha256(image reference)[:16]>-<sha256(rules)[:16]>`, stored under `yarax-cache/` in the work volume.
- **Recompiling:** a new engine version, the same version from a new digest, or any rules change gives a new key. That compiles once, then prunes the other `.yarc` files.
- **Bad cache:** if a scan exits with an error, for example because the engine cannot load the cached rules, the cache file is discarded and the next scan recompiles.
- **Sandbox:** both compile and scan run with no network. The scan mounts the work volume read-only. Its flags are `--compiled-rules`, `--output-format=ndjson`, `--recursive`, `--print-meta`, `--print-namespace`, `--skip-larger`, `--timeout` and `--threads=1`.

### The YARA-X image default is a community build; operators should build their own

VirusTotal publishes no container image for YARA-X. The default `yarax_image` is `zgrep/yara-x:1.25.0@sha256:b4f1f2d4dfff06bcd7288aab6a06c2223cafea389a1575f370a532d027114304`. We read that digest from Docker Hub on 21 December 2026.

- **Limits of the default:** it is a single-maintainer, amd64-only image built `FROM scratch` that copies `/usr/local/bin/yr`, and its provenance is not verifiable.
- **Exposure:** it runs with no network, no capabilities, a read-only root and a read-only mount. A tampered engine could still under-report.
- **Recommendation:** operators should build `deploy/scanners/yarax/Dockerfile`, which runs `cargo install --locked yara-x-cli` at a pinned version, push the result to their own registry, and set `ATHENA_YARAX_IMAGE` to `<registry>/yara-x:1.25.0@sha256:<digest>`. Changing it recompiles the rules automatically.

## On-demand scans

Both scans run inside the `scan.repository` and `scan.image` jobs, which `SCAN_JOBS` already offers through `POST /assets/{id}/scan`. No new route or job kind was needed. `ATHENA_IMAGE_LAYER_SCANS_ENABLED=false` turns off the image layer scan. Repository YARA-X scans follow `ATHENA_CODE_SCANS_ENABLED`.

## Consequences

- An image scan exports and extracts the whole image filesystem to the work volume. It is bounded by the limits above, and the work is removed afterwards.
- Neither image (`python`, `yara-x`) is pulled in tests. The container boundary is faked as in the other sandbox tests.
- The shipped rules are a small starting set: `.pth` encoded payloads, encoded payloads passed to a shell, and CI workflows that dump secrets. They have not been compiled against a real `yr` in CI, because tests never run images.
