# serde-json-verification

External-only, deterministic Kani evidence for `serde_json 1.0.154`.

This repository verifies two `Number` accessor contracts and one C3
documentation-contract refutation. It is not an Axiom claim, certificate, or
Axiom verification artifact. It does not redistribute Kani or CBMC.

## Pinned subject

- `serde_json = "=1.0.154"`
- archive checksum: `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6`
- tag source commit: `20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8`
- Kani `0.68.0`, CBMC `6.11.0`

## Harnesses

| Harness | Features | Expected |
|---|---|---|
| `harnesses::u64_contract` | default | success |
| `harnesses::i64_contract` | default | success |
| `harnesses::c3_witness_2p64` | `arbitrary_precision` | success |
| `harnesses::c3_documented_iff` | `arbitrary_precision` | failure: docs `is_f64` iff is refuted |

C3 is already reported upstream at `serde-rs/json#1374` and PR `#1377`; this
repository only preserves independent evidence and does not file a duplicate.

## Evidence gate

`.github/workflows/verify.yml` runs one required job, `verify`, on
`ubuntu-24.04`. It installs Kani with the pinned action and runs
`scripts/verify.py`. The gate parses Kani JSON, checks exact check descriptions,
and writes:

- `evidence/manifest.json`
- `evidence/SHA256SUMS`

A stale JSON file cannot pass because each invocation deletes its target JSON
first. The expected-failing harness is a negative control, not `should_panic`.

## Local run

With the pinned Kani 0.68.0 toolchain available:

```sh
python3 scripts/verify.py
```

The script exits `0` only when all four cases match their expected statuses and
target check descriptions.