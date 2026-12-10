# serde-json-verification

External-only Kani evidence for `serde_json 1.0.154`. The gate is a
deterministic check of the Kani JSON, but this pre-hardening snapshot does not
claim bit-reproducibility: the Kani bundle SHA-256 is recorded but not verified
by the gate, and the Kani action resolves a floating Rust stable toolchain.

This repository contains Kani harnesses for two `Number` accessor contracts and
one C3 documentation-contract refutation. It is not an Axiom claim, certificate,
VKD contribution, or Axiom verification artifact. It does not redistribute
Kani, CBMC, Kissat, or serde_json binaries.

## Pinned subject and recorded toolchain

- Subject: `serde_json = "=1.0.154"`. The gate checks the exact dependency and
  the `Cargo.lock` version/checksum.
- Crate checksum: `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6`
  (the `Cargo.lock` value the gate compares to its expected constant; the gate
  does not re-hash the crate archive).
- Upstream tag `v1.0.154` resolves to commit
  `20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8` (recorded reference; the gate does
  not fetch or verify the tag).
- Recorded, not fully pinned: Kani `0.68.0` (action version input), CBMC
  `6.11.0` and Kissat `4.0.1` (recorded, not asserted by the gate), and the
  Rust toolchain resolved by the action (floating
  `dtolnay/rust-toolchain@stable`; this run resolved `rustc 1.100.1`).
- Kani bundle: expected SHA-256
  `32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3` recorded
  with `bundle_sha256_verified_by_gate=false`.

## Harnesses

| Harness | Features | Expected |
|---|---|---|
| `harnesses::u64_contract` | default | success |
| `harnesses::i64_contract` | default | success |
| `harnesses::c3_witness_2p64` | `arbitrary_precision` | success (bounded witness; 223 properties unreachable) |
| `harnesses::c3_documented_iff` | `arbitrary_precision` | expected failure: docs `is_f64` iff is refuted (1 failed property) |

C3 is reported upstream as open issue `serde-rs/json#1374` and open, unmerged
PR `serde-rs/json#1377` as of this snapshot; this repository records independent
evidence in the release snapshot below and does not file a duplicate.

## Evidence gate

`.github/workflows/verify.yml` runs one job, `verify`, on `ubuntu-24.04`. The
`verify` context is configured as a required status check on `main`.
Configuration alone is not proof: the stage-2 release BINDING must record an
observed deliberately failing control PR before acceptance. It installs Kani
through the SHA-pinned `model-checking/kani-github-action` and runs
`scripts/verify.py`. The gate parses Kani JSON and checks exact check
descriptions. On success it writes:

- `evidence/manifest.json`
- `evidence/SHA256SUMS`

On failure it writes `evidence/failure.json` and exits nonzero. A stale Kani
JSON file cannot pass because each invocation deletes its target JSON first. A
stale `evidence/manifest.json` or `evidence/SHA256SUMS` from an earlier local
run is not deleted on failure. The expected-failing harness is a negative
control, not `should_panic`.

On canonical main push success, the exact uploaded artifact receives a GitHub
artifact attestation (SLSA build provenance). Verify it with:

```sh
gh attestation verify ./serde-json-1.0.154-evidence.zip \
  -R Archright/serde-json-verification \
  --signer-workflow Archright/serde-json-verification/.github/workflows/verify.yml
```

The build attestation covers the evidence ZIP, not `BINDING.json`, Kani
execution correctness, the Kani bundle, or the Rust toolchain.

## Release snapshot

Newer generations are published as separate immutable releases; the stage-1
snapshot below remains unchanged.

CI run
[48495517721](https://github.com/Archright/serde-json-verification/actions/runs/48495517721)
(commit `3ef4f507bf884338e3180eeb3f424c100bbb6cce`) is published as a GitHub
immutable release:
<https://github.com/Archright/serde-json-verification/releases/tag/evidence-2026-12-10>.

- `serde-json-1.0.154-evidence.zip` — exact CI evidence ZIP, 69,677 bytes,
  SHA-256
  `42e9f1ef1eaf406cf31e6fe37d2787ba47cee9df9e1693c9b37a7d496e6248bf`.
- `BINDING.json` — immutable metadata asset, 8,012 bytes, SHA-256
  `e9c460c5a005b38fa990d08174dafcf0a33b757c4e437e00d217fb6e48f67805`. It
  records the toolchain/provenance limits and
  `bundle_sha256_verified_by_gate=false`.

Verify with GitHub CLI (verified with `gh` 2.88.0):

```sh
gh release verify evidence-2026-12-10 -R Archright/serde-json-verification
gh release download evidence-2026-12-10 -R Archright/serde-json-verification
gh release verify-asset evidence-2026-12-10 ./serde-json-1.0.154-evidence.zip -R Archright/serde-json-verification
gh release verify-asset evidence-2026-12-10 ./BINDING.json -R Archright/serde-json-verification
sha256sum serde-json-1.0.154-evidence.zip BINDING.json
```

After unzipping, `sha256sum -c SHA256SUMS` must report 9/9 OK, and the extracted
`manifest.json`/`SHA256SUMS` must match the `manifest_sha256`/
`sha256sums_sha256` values in `BINDING.json`. Recorded workflow, harness, and
`Cargo.lock` hashes use LF Git blobs; a CRLF Windows checkout hashes differently.

Limits: tag and asset bytes are immutable only while the release exists.
Deleting the release can allow tag deletion; repository or organization
administrators can delete the repository, release, or assets. There is no
external WORM/DOI copy and no deletion resistance (stage 2, not claimed). The
release attestation binds the tag, commit, and asset bytes, not build provenance
or Kani execution correctness. Release title and notes remain editable;
`BINDING.json` is the immutable metadata asset.

## Local run

Requires Python 3.11+ (for `tomllib`) and Kani 0.68.0 installed. The CI action
pins the Kani version; the underlying Rust toolchain is not pinned.

```sh
python3 scripts/verify.py
```

The script exits `0` only when the subject lock check passes and all four cases
match their expected statuses and target check descriptions.
