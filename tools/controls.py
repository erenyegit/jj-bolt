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
        "            verify_fetched_ref(&mut verifier, fetched, missing_policy, &mut warnings)?;",
        "            let _ = (&mut verifier, fetched, missing_policy, &mut warnings, verify_fetched_ref);",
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
        "            let stamped_oid = match stamp_commit(&mut repo, &target_oid) {",
        "            let stamped_oid = match Ok::<_, git_bolt::chain::ChainError>(target_oid) {",
    ),
    (
        "skip_provenance_verification",
        "src/boundaries.rs",
        "    verifier.commit(&commit_oid).map_err(|e| e.message)?;\n",
        "",
    ),
    (
        "skip_pre_push_verification",
        "src/shim.rs",
        "        pushed.verify(&mut verifier).map_err(blame)?;",
        "        let _ = (pushed, &mut verifier);",
    ),
    (
        "skip_fetch_missing_error",
        "src/shim.rs",
        "        && let Some(warning) = enforce_missing_policy(missing_policy, &fetched.refname, verified.stamp)?",
        "        && let Some(warning) = { let _ = (missing_policy, verified); Ok::<Option<String>, String>(None)? }",
    ),
    (
        "skip_signed_ancestor_freeze",
        "src/shim.rs",
        "        if has_signature(&raw) && frozen_by_signature.insert(oid) {",
        "        if false && has_signature(&raw) && frozen_by_signature.insert(oid) {",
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
        "                expected.push(digest.map_err(|e| format!(\"--expect: {e}\"))?);",
        "                digest.map_err(|e| format!(\"--expect: {e}\"))?;",
    ),
    (
        "check_compares_only_the_last_expectation",
        "src/cli.rs",
        "check_revision(&mut repo, &start, &expected, allow_shallow)",
        "check_revision(&mut repo, &start, &expected[expected.len().saturating_sub(1)..], allow_shallow)",
    ),
    (
        "id_prints_legacy_h1",
        "src/cli.rs",
        "Digest::new(load_verified_id(rev.as_deref().unwrap_or(\"@\"))?).text()",
        "Digest::new(load_provenance(rev.as_deref().unwrap_or(\"@\"), BoundaryVersion::V1, false)?.commit_b3).text()",
    ),
    (
        "skip_stated_digest_check",
        "src/refs.rs",
        "        self.stated.iter().filter(",
        "        self.stated[..0].iter().filter(",
    ),
    (
        "skip_tag_rename_check",
        "src/refs.rs",
        "            if depth == 0 && tag_name(refname)",
        "            if false && depth == 0 && tag_name(refname)",
    ),
    (
        "accept_copied_stamp_as_stamp",
        "src/refs.rs",
        "    let why = match stamp {",
        "    if stamp == Stamp::Copied {\n        return Ok(None);\n    }\n    let why = match stamp {",
    ),
    (
        "forge_comment_emits_legacy_h1",
        "src/cli.rs",
        "    let prov = load_provenance(rev.as_deref().unwrap_or(\"@\"), BoundaryVersion::V2, false)?;",
        "    let prov = load_provenance(rev.as_deref().unwrap_or(\"@\"), BoundaryVersion::V1, false)?;",
    ),
    (
        "patch_headers_emit_legacy_h1",
        "src/cli.rs",
        "    let prov = load_provenance(rev, BoundaryVersion::V2, false)?;",
        "    let prov = load_provenance(rev, BoundaryVersion::V1, false)?;",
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
        "s.strip_prefix(\"b3:\").ok_or_else(|| format!(\"bolt:v2 digest {s:?} must be b3:<52-crockford>\"))?;",
        "s.strip_prefix(\"b3:\").unwrap_or(s);",
    ),
    (
        "accept_git_bolt_5_digest_in_bolt_v2",
        "src/boundaries.rs",
        "                    Digest { format: Format::B31, bytes } => Ok(bytes),",
        "                    Digest { format: Format::B31 | Format::V3, bytes } => Ok(bytes),",
    ),
    (
        "accept_mixed_patch_digest_forms",
        "src/boundaries.rs",
        "        if commit.0 != version || tree.0 != version || self.parent_b3s.iter().any(|p| p.0 != version) {",
        "        if false && (commit.0 != version || tree.0 != version || self.parent_b3s.iter().any(|p| p.0 != version)) {",
    ),
    (
        "skip_provenance_pin_check",
        "src/boundaries.rs",
        "    if let Some(pinned) = pinned {",
        "    if let Some(pinned) = pinned.filter(|_| false) {",
    ),
    (
        "restamp_older_stamps",
        "src/shim.rs",
        "                None if has_older_stamp(&raw) => continue,",
        "                None if has_older_stamp(&raw) && false => continue,",
    ),
    (
        "skip_directory_check",
        "src/refs.rs",
        "            return verifier.digest(&self.oid, Scope::Tree, Format::B31).map(|_| None)",
        "            return Ok::<_, ChainError>(None)",
    ),
    (
        "ignore_tag_objects_of_a_revision",
        "src/cli.rs",
        "            return Peeled::new(repo, &refname, &oid).map(Some);",
        "            return Ok(None);",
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
