#!/usr/bin/env python3
"""Planted-fault negative controls for jj-bolt.

Verifies an unmutated baseline passes `cargo nextest run --locked` first (M11),
then copies the repository to a private temporary directory, plants one security
regression at a time, and requires `cargo nextest run --locked` to fail with
at least one failing test for every planted fault.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FAULTS = [
    (
        "skip_fetch_verification",
        "src/shim.rs",
        "        for u in &verify_targets {\n            verify_fetched_ref(&mut repo, &ctx, u, &missing_policy, &mut warnings, &mut session)?;\n        }",
        "        let _ = (&mut repo, &ctx, &verify_targets, &missing_policy, &mut warnings, &mut session);",
    ),
    (
        "skip_fetch_rollback",
        "src/shim.rs",
        "        if !mutated_refs.is_empty() {\n            rollback_fetched_refs(real_git, &git_dir_abs, &mutated_refs);\n        }",
        "        let _ = (&git_dir_abs, &mutated_refs);",
    ),
    (
        "skip_push_stamping",
        "src/shim.rs",
        "            let stamped_oid = match add_blake3_headers_to_commit(&mut repo, &target_oid) {",
        "            let stamped_oid = match Ok::<_, git_bolt::chain::ChainError>(target_oid) {",
    ),
    (
        "skip_id_verification",
        "src/boundaries.rs",
        "    let rep = verify_commit_chain_oid(repo, &ctx, &commit_oid, None, true, true).map_err(|e| e.message)?;\n    let commit_b3 = rep.digest.ok_or_else(|| \"missing verified commit BLAKE3 digest\".to_string())?;",
        "    let mut c0 = DigestCache::memory_only();\n    let commit_b3 = compute_commit_digest_oid(repo, &ctx, &commit_oid, &mut c0).map_err(|e| e.message)?;",
    ),
    (
        "skip_pre_push_tip_verification",
        "src/shim.rs",
        "        verify_final_tip_before_push(&mut repo, &ctx, &mut push_verify_session, &final_tip, &spec.dst_ref)?;",
        "        let _ = (&mut push_verify_session, &final_tip);",
    ),
    (
        "skip_fetch_missing_error",
        "src/shim.rs",
        "        && let Some(warning) = enforce_missing_policy(*missing_policy, dst_ref)?",
        "        && let Some(warning) = Ok::<Option<String>, String>(None)?",
    ),
    (
        "skip_signed_ancestor_freeze",
        "src/shim.rs",
        "        if is_signed && frozen_by_signature.insert(oid) {",
        "        if false && is_signed && frozen_by_signature.insert(oid) {",
    ),
    (
        "skip_conflicting_forge_comment_check",
        "src/boundaries.rs",
        "            if prev != &parsed {\n                return Err(\"conflicting bolt:v1 comments found in document\".into());\n            }",
        "            let _ = (prev, &parsed);",
    ),
    (
        "ignore_check_v3_expectation",
        "src/cli.rs",
        "inspect_revision_links(&mut repo, &resolved, merged_expected.as_ref(), expected_v3.as_ref(), no_shallow, false)",
        "inspect_revision_links(&mut repo, &resolved, merged_expected.as_ref(), { let _ = &expected_v3; None }, no_shallow, false)",
    ),
    (
        "accept_conflicting_check_expect_v3",
        "src/cli.rs",
        "expected_v3 = agree(expected_v3, Some(dig), |a, b| format!(\"conflicting --expect digests: {} vs {}\", a.to_hex(), b.to_hex()))?;",
        "expected_v3 = Some(dig);",
    ),
    (
        "accept_conflicting_check_expect",
        "src/cli.rs",
        "expected = agree(expected, Some(dig), |a, b| format!(\"conflicting --expect digests: {} vs {}\", to_hex(a), to_hex(b)))?;",
        "expected = Some(dig);",
    ),
    (
        "id_v3_prints_historical_id",
        "src/cli.rs",
        "        println!(\"blake3-v3:{}\", load_verified_v3_id(rev)?.to_hex());",
        "        println!(\"blake3-v3:{}\", to_hex(&load_verified_provenance(rev)?.commit_b3));",
    ),
]


def check_baseline() -> bool:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(ROOT / "target" / "controls")
    proc = subprocess.run(
        ["cargo", "nextest", "run", "--locked"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        print(f"ERROR: unmutated baseline FAILED (exit {proc.returncode}); refusing to run negative controls!", file=sys.stderr)
        print(proc.stderr[-1200:], file=sys.stderr)
        return False
    print("BASELINE OK (unmutated suite passes).")
    return True


def run_control(name: str, rel_path: str, old: str, new: str) -> bool:
    with tempfile.TemporaryDirectory(prefix=f"jj-bolt-ctrl-{name}-") as tmp:
        stage = Path(tmp) / "repo"
        shutil.copytree(
            ROOT,
            stage,
            ignore=shutil.ignore_patterns(".git", "target"),
        )
        target = stage / rel_path
        src = target.read_text()
        if old not in src:
            print(f"ERROR: control {name}: pattern not found in {rel_path}", file=sys.stderr)
            return False
        target.write_text(src.replace(old, new, 1))
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(ROOT / "target" / "controls")
        proc = subprocess.run(
            ["cargo", "nextest", "run", "--locked", "--no-fail-fast"],
            cwd=stage,
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 100:
            print(f"CAUGHT (as required): {name}")
            return True
        print(f"SURVIVED (BAD!): {name} exited {proc.returncode}", file=sys.stderr)
        print(proc.stderr[-800:], file=sys.stderr)
        return False


def main() -> int:
    if not check_baseline():
        return 1
    ok = True
    for name, rel, old, new in FAULTS:
        if not run_control(name, rel, old, new):
            ok = False
    if not ok:
        return 1
    print(f"ALL {len(FAULTS)} PLANTED-FAULT CONTROLS CAUGHT.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
