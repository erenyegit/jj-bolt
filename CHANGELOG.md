# Changelog

All notable changes to `jj-bolt` are documented in this file.

## Unreleased

- Built on `git-bolt = "=5.1.0"`. Pushed commits now carry `git-bolt`'s `bolt-links blake3-v3` header instead of `bolt-tree` / `bolt-parent`.
- `jj-bolt id` prints the same ID as `git bolt id` in git-bolt 5: the stamp-invariant `git-bolt-blake3-v3` (H3) digest as 52 lowercase Crockford Base32 characters. A local unpushed commit and its stamped copy on the remote have the same ID (#30). `--v3` is removed, as in git-bolt 5.
- `jj-bolt check --expect` takes the same forms as `git bolt check --expect`: `<52-crockford>` or `b3:<52-crockford>`, and read-only legacy H1 `<64-hex>` or `blake3:<64-hex>`. `blake3-v3:<64-hex>` is no longer accepted.
- `tag-name` prints `<tag>+b3-<52-crockford>`, git-bolt 5's digest-bound tag format, so a tag name made before the push also matches the pushed copy. `+b3-` refname pins are enforced on fetch, push and `fsck`, and by every command that takes a revision (`id`, `check`, `tag-name`, `release-meta`, `forge-comment`, `patch-headers` and the `verify-` commands); legacy `+blake3-<64-hex>` pins are still enforced. `jj-bolt log` shows the first 12 characters of the ID.
- `forge-comment` and `patch-headers` emit git-bolt 5's H3 values in its `b3:<52-crockford>` form: `<!-- bolt:v2 commit=b3:<52> tree=b3:<52> parents=b3:<52>,...|none -->` and `X-Bolt-Version: 2` with `X-Bolt-Commit` / `X-Bolt-Tree` / `X-Bolt-Parent: b3:<52>`. A comment or patch headers made from a local unpushed commit now pass a full check against the stamped copy on the remote (#33). On a v2 value, `--tree-only` compares the H3 tree digest that `git bolt id --tree` prints.
- `verify-forge-comment` and `verify-patch-headers` still accept the legacy `bolt:v1` and `X-Bolt-Version: 1` formats (H1, 64-hex) read-only. A document with both a `bolt:v1` and a `bolt:v2` comment fails as conflicting, and patch headers must use one digest form throughout. `forge-comment --upsert` replaces comments of either version.
- `release-meta` adds git-bolt 5's H3 commit ID and tree digest as `b3:<52-crockford>` after its existing keys: `dev.servil.b3.git-commit` / `dev.servil.b3.git-tree` OCI annotations, `bolt_commit_b3` / `bolt_tree_b3` in the in-toto JSON, and `git-commit-b3` / `git-tree-b3` in Cargo and Python metadata. The existing `blake3` keys keep their legacy H1 values (#33).
- Library: `boundaries::VerifiedProvenance` and `boundaries::ExpectedProvenance` have a new `version: BoundaryVersion` field, so code that builds them with struct literals must set it. `verify_provenance_h3` and `verify_tree_provenance_h3` are new; `verify_provenance` and `verify_tree_provenance` still return H1 values. `format_release_meta` takes the H3 commit ID and tree digest as two new arguments. `check_forge_comment` and `check_patch_headers` return an error when the measured provenance and the parsed value use different versions, so a `bolt:v2` value has to be checked against `verify_provenance_h3` or `verify_tree_provenance_h3`.

## 0.1.0 — 2026-12-13 (Initial Pre-1.0 Release)

### Features
- Transparent `git.executable-path` shim (`jj-bolt-git`) and CLI (`jj-bolt`) enforcing `git-bolt` 256-bit BLAKE3 commitments on Jujutsu (`jj`) repositories (SHA-1 and native SHA-256, colocated and non-colocated, zero Git version requirements).
- Byte-oriented `git fetch --porcelain` verification with atomic rollback of all created, updated, or pruned refs on any tamper, parse, non-UTF-8, or partial-fetch error.
- Topological push stamping preserving `change-id`, freezing `gpgsig`-signed commits and their unpushed ancestors, per-remote state scoping, exclusive file locking (`BoltStateLock`), and `--force-with-lease` translation across back-to-back pushes and deletions.
- Built on published `git-bolt = "=1.3.0"` (`blake3-servil-core 0.20.0`) with zero third-party dependencies, zero `unsafe` (`#![forbid(unsafe_code)]`), and zero `cargo-vet` exemptions.
- Full Tier 1 Windows x86-64 support (verified natively on Windows 11 with `jj 0.47.1`, 26/26 unit + end-to-end integration tests passing) and reproducible container-built Linux static + Windows `x86_64-pc-windows-gnu.exe` release binaries.

### Security Hardening (Pre-Release Two-Family Audit)
- Resolve `jj-bolt-git` / `jj-bolt-git.exe` to an absolute canonical executable path in `jj-bolt enable` so neither Windows CWD-first `CreateProcess` search nor `PATH` hijacking can divert it.
- Fail closed on unverified `git fetch` without `--porcelain` and unstamped `git push` without explicit OID refspec or `--force-with-lease` (unless `JJ_BOLT_SKIP_HOOK=1`).
- Refuse pre-planted symlinks for `.git/jj-bolt-state` and `.git/jj-bolt-state.lock`.
- Fix `extract_pin_from_jj_rev_arg` so bookmarks containing `@` before `+blake3-<64-hex>` never suppress pin enforcement.
- Replace Unix-only `OsStrExt`/`OsStringExt` with cross-platform zero-`unsafe` argument/path handling supporting NTFS unpaired UTF-16 surrogates.
