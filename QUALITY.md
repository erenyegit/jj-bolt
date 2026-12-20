# Quality

> Status: pre-1.0 experimental.

Following the [Servil Software Factory Manual](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md), every protection layer below is stated beside what remains outside it.

## Dependencies and architecture

`jj-bolt` contains zero duplicated cryptographic or canonicalization logic: it links directly to [`git-bolt`](https://github.com/servil-software-factory/git-bolt) and its `blake3-servil-core` dependency (exact versions locked in `Cargo.toml` and `Cargo.lock`). It adds no other direct third-party crates (no `serde`, no regex crate, no async runtime).

- `unsafe_code = "forbid"`, `unused_must_use = "deny"`, `unreachable_patterns = "deny"`.
- `clippy::correctness = "deny"` (with `clippy::all = "allow"` so style/complexity/perf opinions do not cause false-positive CI churn).
- Atomic, file-locked local state persistence (`<git-dir>/jj-bolt-state` guarded by exclusive advisory lock `<git-dir>/jj-bolt-state.lock` + temp-file rename, with per-remote commit maps and GC-pruned entries).

## Verification layers & boundaries

| Check | What it verifies | What remains outside it |
|---|---|---|
| `cd lean && lake build && lake env lean --run TestVectors.lean` | Pinned Lean 4 (`lean/lean-toolchain`) proofs of cross-boundary Markdown `<!-- bolt:v1 ... -->` comment parsing (`JjBolt/ForgeComment.lean`) and UTF-8 RFC 5322 `X-Bolt-*` email patch header parsing (`JjBolt/PatchHeaders.lean`), kept synced to shipped Rust via L3 differential conformance vectors (`tests/lean_conformance.rs`, regenerated and diffed in Linux CI). | Non-ASCII Unicode whitespace in Markdown comments, non-UTF-8 raw byte headers or bodies in `parse_patch_headers_bytes`, Git/Jujutsu subprocess I/O, and file locking. |
| `cargo nextest run --locked` | Unit tests for byte-oriented porcelain parsing, per-remote state persistence (including NBSP refnames & concurrent file locking), lease translation, cross-boundary formats, and 25 Lean L3 differential conformance cases; end-to-end integration tests against real `jj` (colocated & non-colocated repos, `git-bolt` interop, back-to-back stacked & merge pushes, deletion-only pushes, shallow-clone pushes over plain history, multi-remote per-remote reparenting isolation, signed-commit ancestor preservation, tampered fetch/clone & existing-ref update rollback, C1 non-UTF-8 ref rollback, H1 `safe.bareRepository=explicit` fail-closed, `bolt.missing = error` with `refs/jj/keep/*`, `+b3-` and legacy `+blake3-` refname pins & `--expect`, the `id` shared across a push and its `--expect` forms, `JJ_WORKSPACE_ROOT`, real server-rejected push lease safety, cross-boundary smuggling commands, and native SHA-256 clone/fetch/push/tamper/CLI flows). | Does not test SSH/HTTPS remote auth prompts or network filesystems that ignore POSIX advisory file locks. |
| `tools/controls.py` | Verifies an unmutated baseline passes first, then plants 14 fault controls disabling fetch verification, fetch rollback, push stamping, provenance verification, pre-push tip verification, `bolt.missing=error` enforcement, signed-ancestor freezing, conflicting forge-comment rejection, the `check --expect` ID comparison, agreement of repeated `--expect` values (ID and legacy H1), the stamp-invariant `id` digest, and the `+b3-` pin checks before push and in `release-meta` one at a time, proving `cargo nextest run --locked` catches every single fault. | Covers fourteen critical invariants, not every branch. |
| `tools/smoke_user_env.py` | Runs 7 end-user CLI workflows in a clean isolated `$HOME` (enable, clone/push/fetch, coverage, tamper rollback, cross-boundary commands, native SHA-256 round-trip + tamper rejection, `policy --missing error` + `disable` cleanup). | Exercises local file remotes, not SSH/HTTPS transport auth. |
| CI (`.github/workflows/ci.yml`) | Runs `rustfmt`, `clippy --all-targets -D warnings`, `rustdoc -D warnings`, `cargo nextest run --locked`, and clean-`$HOME` `smoke_user_env.py` on `ubuntu-24.04` (`x86_64`), `macos-15` (`arm64`), and `windows-latest` against SHA-256-verified `jj` and `cargo-nextest` (versions pinned in `.github/workflows/ci.yml`), plus `controls.py`, Lean 4 `lake build` + `TestVectors.lean` diff (via hash-pinned `elan`), hash-pinned `cargo-causal` on PRs, and standalone `cargo-deny` + `cargo-vet` dependency policy checks on Linux. | Pre-1.0 candidate; uses runner-default Git versions rather than pinning specific Apple/Debian Git builds. |
