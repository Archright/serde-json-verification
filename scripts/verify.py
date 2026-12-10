#!/usr/bin/env python3
"""Single CI gate for the pinned serde_json/Kani evidence slice."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError as exc:
    raise SystemExit("Python 3.11+ with tomllib is required") from exc

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
KANI_DIR = EVIDENCE / "kani"

SUBJECT_NAME = "serde_json"
SUBJECT_VERSION = "1.0.154"
SUBJECT_CHECKSUM = "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6"
SUBJECT_COMMIT = "20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8"
KANI_VERSION = "0.68.0"
CBMC_VERSION = "6.11.0"
KANI_BUNDLE_SHA256 = "32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3"
KANI_ACTION_SHA = "69d357bade1eb7b32bc3fc3d5c3d173c5bfa5237"

CASES = [
    {
        "harness": "harnesses::u64_contract",
        "features": [],
        "expected": "Success",
        "checks": [
            "assertion failed: n.is_u64()",
            "assertion failed: n.as_u64() == Some(x)",
            "assertion failed: n.is_i64() == x <= i64::MAX as u64",
            "assertion failed: n.as_i64() == (x <= i64::MAX as u64).then_some(x as i64)",
        ],
    },
    {
        "harness": "harnesses::i64_contract",
        "features": [],
        "expected": "Success",
        "checks": [
            "assertion failed: n.is_i64()",
            "assertion failed: n.as_i64() == Some(x)",
            "assertion failed: n.is_u64() == x >= 0",
            "assertion failed: n.as_u64() == (x >= 0).then_some(x as u64)",
        ],
    },
    {
        "harness": "harnesses::c3_witness_2p64",
        "features": ["arbitrary_precision"],
        "expected": "Success",
        "checks": [
            "assertion failed: !n.is_i64()",
            "assertion failed: !n.is_u64()",
            "assertion failed: !n.is_f64()",
            "assertion failed: n.as_u128() == Some(1u128 << 64)",
        ],
    },
    {
        "harness": "harnesses::c3_documented_iff",
        "features": ["arbitrary_precision"],
        "expected": "Failure",
        "checks": [
            "assertion failed: n.is_f64() == !n.is_i64() && !n.is_u64()",
        ],
    },
]


class GateError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run(cmd: list[str], timeout: int = 900) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=timeout,
    )


def git_value(*args: str) -> str:
    try:
        result = run(["git", *args], timeout=30)
    except Exception:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def find_one(items: list[dict], harness: str) -> dict | None:
    for item in items:
        if item.get("harness_id") == harness:
            return item
    return None


def validate_case(case: dict, proc: subprocess.CompletedProcess[str], data: dict) -> dict:
    harness = case["harness"]
    expected = case["expected"]

    results = data.get("verification_results", {}).get("results", [])
    if len(results) != 1:
        raise GateError(f"{harness}: expected one result, got {len(results)}")

    result = results[0]
    if result.get("harness_id") != harness:
        raise GateError(f"{harness}: harness_id mismatch: {result.get('harness_id')}")

    observed = result.get("status")
    if observed != expected:
        raise GateError(f"{harness}: expected {expected}, got {observed}")

    checks = result.get("checks", [])
    check_map = {c.get("description"): c.get("status") for c in checks}

    props = find_one(data.get("property_details", []), harness)
    if props is None:
        raise GateError(f"{harness}: missing property_details")
    details = props.get("property_details", {})
    if details.get("undetermined", 0) != 0 or details.get("solver_error", 0) != 0:
        raise GateError(f"{harness}: undetermined or solver_error present")

    err = find_one(data.get("error_details", []), harness)
    if err is None:
        raise GateError(f"{harness}: missing error_details")

    if expected == "Success":
        if proc.returncode != 0:
            raise GateError(f"{harness}: expected rc=0, got {proc.returncode}")
        if details.get("failed", 0) != 0:
            raise GateError(f"{harness}: property failure count is nonzero")
        if err.get("has_errors"):
            raise GateError(f"{harness}: unexpected error_details")
        failed_checks = [c for c in checks if c.get("status") == "Failure"]
        if failed_checks:
            raise GateError(f"{harness}: unexpected failed checks")
        for description in case["checks"]:
            if check_map.get(description) != "Success":
                raise GateError(f"{harness}: missing successful target check: {description}")
    else:
        if proc.returncode not in (0, 1):
            raise GateError(f"{harness}: unexpected rc={proc.returncode}")
        if details.get("failed", 0) < 1:
            raise GateError(f"{harness}: expected at least one failed property")
        if not err.get("has_errors"):
            raise GateError(f"{harness}: expected error_details")
        error_type = err.get("error_type", "")
        if error_type and error_type != "assertion_failure":
            raise GateError(f"{harness}: unexpected error_type={error_type}")
        failed_checks = [c for c in checks if c.get("status") == "Failure"]
        failed_descriptions = [c.get("description") for c in failed_checks]
        if failed_descriptions != case["checks"]:
            raise GateError(
                f"{harness}: failed checks mismatch: {failed_descriptions}"
            )
        for description in case["checks"]:
            if check_map.get(description) != "Failure":
                raise GateError(f"{harness}: target check is not failing: {description}")

    attrs = (data.get("harness_metadata") or [{}])[0].get("attributes", {})
    if attrs.get("should_panic"):
        raise GateError(f"{harness}: should_panic harness is forbidden")

    summary = data.get("verification_results", {}).get("summary", {})
    if summary.get("status") != "completed" or summary.get("total_harnesses") != 1:
        raise GateError(f"{harness}: unexpected summary: {summary}")

    return {
        "harness": harness,
        "features": case["features"],
        "expected": expected,
        "observed": observed,
        "returncode": proc.returncode,
        "properties": details,
        "target_checks": [
            {"description": description, "status": check_map.get(description)}
            for description in case["checks"]
        ],
        "failed_check_count": len([c for c in checks if c.get("status") == "Failure"]),
    }


def subject_lock_check() -> dict:
    cargo_path = ROOT / "Cargo.toml"
    lock_path = ROOT / "Cargo.lock"
    if not cargo_path.exists() or not lock_path.exists():
        raise GateError("Cargo.toml or Cargo.lock is missing")

    cargo = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    dependency = cargo.get("dependencies", {}).get("serde_json")
    if dependency != f"={SUBJECT_VERSION}":
        raise GateError(f"serde_json dependency is not pinned exactly: {dependency!r}")

    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    packages = [p for p in lock.get("package", []) if p.get("name") == SUBJECT_NAME]
    if len(packages) != 1:
        raise GateError(f"expected one {SUBJECT_NAME} package in Cargo.lock")
    package = packages[0]
    if package.get("version") != SUBJECT_VERSION:
        raise GateError(f"serde_json version mismatch: {package.get('version')}")
    if package.get("checksum") != SUBJECT_CHECKSUM:
        raise GateError(f"serde_json checksum mismatch: {package.get('checksum')}")

    return {
        "name": SUBJECT_NAME,
        "version": SUBJECT_VERSION,
        "checksum": SUBJECT_CHECKSUM,
        "cargo_lock_checksum_verified": True,
        "source_commit_reference": SUBJECT_COMMIT,
        "cargo_lock_sha256": sha256_file(lock_path),
    }


def environment() -> dict:
    env = {}
    for key in (
        "ImageOS",
        "ImageVersion",
        "RUNNER_OS",
        "RUNNER_ARCH",
        "RUNNER_NAME",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_REPOSITORY",
        "GITHUB_REF",
        "GITHUB_SHA",
        "GITHUB_HEAD_REF",
        "GITHUB_ACTOR",
        "HEAD_SHA",
    ):
        if os.environ.get(key):
            env[key] = os.environ[key]

    os_release = Path("/etc/os-release")
    if os_release.exists():
        env["os_release"] = os_release.read_text(encoding="utf-8", errors="replace")
    else:
        env["os_release"] = ""

    try:
        env["uname"] = " ".join(platform.uname())
    except Exception:
        env["uname"] = ""
    env["python"] = sys.version
    env["platform"] = platform.platform()
    env["cpu_count"] = os.cpu_count()

    ldd = run(["ldd", "--version"], timeout=30)
    env["ldd"] = (ldd.stdout or ldd.stderr).strip()

    for command in (["rustc", "--version"], ["cargo", "--version"], ["cargo", "kani", "--version"]):
        try:
            result = run(command, timeout=60)
            env[" ".join(command)] = (result.stdout or result.stderr).strip()
        except Exception as exc:
            env[" ".join(command)] = f"ERROR: {exc}"

    cbmc = shutil.which("cbmc")
    if cbmc:
        result = run([cbmc, "--version"], timeout=30)
        env["cbmc"] = (result.stdout or result.stderr).strip()

    return env


def run_case(case: dict) -> dict:
    KANI_DIR.mkdir(parents=True, exist_ok=True)
    harness = case["harness"]
    safe_name = harness.replace("::", "__")
    json_path = KANI_DIR / f"{safe_name}.json"
    log_path = KANI_DIR / f"{safe_name}.log"
    if json_path.exists():
        json_path.unlink()

    cmd = [
        "cargo",
        "kani",
        "--lib",
        "--harness",
        harness,
        "--exact",
        "--output-format",
        "terse",
        "-Z",
        "unstable-options",
        "--export-json",
        str(json_path),
    ]
    if case["features"]:
        cmd.extend(["--features", ",".join(case["features"])])

    started = time.time()
    proc = run(cmd, timeout=900)
    elapsed = round(time.time() - started, 3)
    log_path.write_text((proc.stdout or "") + (proc.stderr or ""), encoding="utf-8")
    if not json_path.exists():
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        raise GateError(f"{harness}: no JSON export (rc={proc.returncode})\n{tail}")

    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise GateError(f"{harness}: invalid JSON: {exc}") from exc

    case_result = validate_case(case, proc, data)
    case_result.update(
        {
            "command": cmd,
            "elapsed_seconds": elapsed,
            "json": str(json_path.relative_to(ROOT)).replace("\\", "/"),
            "json_sha256": sha256_file(json_path),
            "log": str(log_path.relative_to(ROOT)).replace("\\", "/"),
            "log_sha256": sha256_file(log_path),
        }
    )
    return case_result


def semantic_projection(manifest: dict) -> dict:
    return {
        "subject": {
            "name": manifest["subject"]["name"],
            "version": manifest["subject"]["version"],
            "checksum": manifest["subject"]["checksum"],
        },
        "toolchain": {
            "kani": KANI_VERSION,
            "cbmc": CBMC_VERSION,
            "bundle_sha256": KANI_BUNDLE_SHA256,
        },
        "cases": [
            {
                "harness": case["harness"],
                "features": case["features"],
                "expected": case["expected"],
                "observed": case["observed"],
                "target_checks": case["target_checks"],
            }
            for case in manifest["cases"]
        ],
    }


def write_failure(error: str, env: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    failure = {
        "schema_version": "serde-json-kani-evidence/v1",
        "result": "FAIL",
        "error": error,
        "environment": env,
    }
    (EVIDENCE / "failure.json").write_text(
        json.dumps(failure, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    env = environment()
    try:
        subject = subject_lock_check()
        cases = [run_case(case) for case in CASES]

        manifest = {
            "schema_version": "serde-json-kani-evidence/v1",
            "result": "PASS",
            "scope": {
                "name": "serde_json_number_contracts_and_c3",
                "external_only": True,
                "axiom_claim": False,
                "redistribution": False,
            },
            "subject": subject,
            "workflow": {
                "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
                "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
                "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "local"),
                "ref": os.environ.get("GITHUB_REF", ""),
                "sha": os.environ.get("GITHUB_SHA", git_value("rev-parse", "HEAD")),
                "head_sha": os.environ.get("HEAD_SHA", git_value("rev-parse", "HEAD")),
                "kani_action_sha": KANI_ACTION_SHA,
                "workflow_sha256": sha256_file(ROOT / ".github" / "workflows" / "verify.yml"),
                "harness_source_sha256": sha256_file(ROOT / "src" / "lib.rs"),
            },
            "toolchain": {
                "kani": KANI_VERSION,
                "cbmc": CBMC_VERSION,
                "kissat": "4.0.1",
                "bundle_sha256_expected": KANI_BUNDLE_SHA256,
                "bundle_sha256_verified_by_gate": False,
            },
            "environment": env,
            "cases": cases,
            "limitations": [
                "External-only evidence; not an Axiom claim or certificate.",
                "Arbitrary-precision symbolic bounded harnesses are excluded from CI.",
                "Kani bundle checksum is recorded but not re-verified by the Kani action.",
                "Artifact retention is bounded by GitHub Actions retention.",
            ],
        }
        manifest["semantic_projection"] = semantic_projection(manifest)
        manifest["semantic_sha256"] = sha256_text(
            json.dumps(manifest["semantic_projection"], sort_keys=True, separators=(",", ":"))
        )
        (EVIDENCE / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        files = [EVIDENCE / "manifest.json"] + [
            ROOT / case["json"] for case in cases
        ] + [ROOT / case["log"] for case in cases]
        lines = [f"{sha256_file(path)}  {path.relative_to(EVIDENCE).as_posix()}" for path in files]
        (EVIDENCE / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")

        print("PASS")
        for case in cases:
            print(f"  {case['harness']}: {case['observed']} ({case['returncode']})")
        print(f"  manifest: {EVIDENCE / 'manifest.json'}")
        print(f"  semantic_sha256: {manifest['semantic_sha256']}")
        return 0
    except Exception as exc:
        write_failure(str(exc), env)
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())