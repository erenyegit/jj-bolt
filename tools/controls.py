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
        "skip_provenance_verification",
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
        "            if prev != &parsed {\n                return Err(\"conflicting bolt comments found in document\".into());\n            }",
        "            let _ = (prev, &parsed);",
    ),
    (
        "ignore_check_id_expectation",
        "src/cli.rs",
        "inspect_revision_links(&mut repo, &resolved, expected_h1.as_ref(), expected_h3.as_ref(), no_shallow, false)",
        "inspect_revision_links(&mut repo, &resolved, expected_h1.as_ref(), { let _ = &expected_h3; None }, no_shallow, false)",
    ),
    (
        "accept_conflicting_check_expect",
        "src/cli.rs",
        "agree(expected_h3, Some(dig), |a, b| format!(\"conflicting --expect digests: b3:{} vs b3:{}\", a.to_crockford(), b.to_crockford()))?;",
        "Some(dig);",
    ),
    (
        "accept_conflicting_check_expect_legacy_h1",
        "src/cli.rs",
        "agree(expected_h1, Some(dig), |a, b| format!(\"conflicting legacy --expect digests: blake3:{} vs blake3:{}\", to_hex(a), to_hex(b)))?;",
        "Some(dig);",
    ),
    (
        "id_prints_legacy_h1",
        "src/cli.rs",
        "    println!(\"{}\", load_verified_id(rev.as_deref().unwrap_or(\"@\"))?.to_crockford());",
        "    println!(\"{}\", git_bolt::base32::to_crockford_32(&load_verified_provenance(rev.as_deref().unwrap_or(\"@\"))?.commit_b3));",
    ),
    (
        "skip_pre_push_b3_pin_check",
        "src/shim.rs",
        "    if let Some(CommitDigestPin::H3(expected)) = pin {",
        "    if let Some(CommitDigestPin::H3(expected)) = pin.filter(|_| false) {",
    ),
    (
        "forge_comment_emits_legacy_h1",
        "src/cli.rs",
        "    let prov = load_verified_provenance_h3(rev.as_deref().unwrap_or(\"@\"))?;\n    if upsert {",
        "    let prov = load_verified_provenance(rev.as_deref().unwrap_or(\"@\"))?;\n    if upsert {",
    ),
    (
        "patch_headers_emit_legacy_h1",
        "src/cli.rs",
        "    let prov = load_verified_provenance_h3(rev)?;\n    print!(\"{}\", format_patch_headers(&prov));",
        "    let prov = load_verified_provenance(rev)?;\n    print!(\"{}\", format_patch_headers(&prov));",
    ),
    (
        "ignore_legacy_v1_forge_comments",
        "src/boundaries.rs",
        "        for version in [BoundaryVersion::V1, BoundaryVersion::V2] {\n            if let Some(body) = inner.strip_prefix(version.forge_tag())",
        "        for version in [BoundaryVersion::V2] {\n            if let Some(body) = inner.strip_prefix(version.forge_tag())",
    ),
    (
        "accept_bare_crockford_digest",
        "src/boundaries.rs",
        "                let c = s.strip_prefix(\"b3:\").ok_or_else(|| format!(\"bolt:v2 digest {s:?} must be b3:<52-crockford>\"))?;",
        "                let c = s.strip_prefix(\"b3:\").unwrap_or(s);",
    ),
    (
        "accept_mixed_patch_digest_forms",
        "src/boundaries.rs",
        "        if commit.0 != version || tree.0 != version || self.parent_b3s.iter().any(|p| p.0 != version) {",
        "        if false && (commit.0 != version || tree.0 != version || self.parent_b3s.iter().any(|p| p.0 != version)) {",
    ),
    (
        "skip_provenance_b3_pin_check",
        "src/cli.rs",
        "        Some(CommitDigestPin::H3(expected)) => {\n            let actual = verify_commit_v3_oid(",
        "        Some(CommitDigestPin::H3(expected)) if false => {\n            let actual = verify_commit_v3_oid(",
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
