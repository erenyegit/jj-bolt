# Changelog

All notable changes to `jj-bolt` are documented in this file.

## Unreleased

- Built on `git-bolt = "=6.1.0"` and its frozen `b31` format. Pushed commits now carry `git-bolt`'s `bolt-links b31` header instead of `bolt-tree` / `bolt-parent`.
- `jj-bolt id` prints the same ID as `git bolt id` in git-bolt 6: the stamp-invariant `b31` digest as 52 lowercase Crockford Base32 characters, the last one `1` or `h`. A local unpushed commit and its stamped copy on the remote have the same ID (#30). `--v3` is removed.
- Headers of git-bolt 1 to 5 (`bolt-tree` / `bolt-parent`, `bolt-links blake3-v3`) are no longer checked and no longer count as a stamp, as in git-bolt 6: such a commit shows as `[plain]`, and `bolt.missing=error` refuses a fetched tip that has only such a header. `jj git push` leaves commits that have one as they are, since they may be published somewhere already, and replaces it only when a parent of the commit changes.
- A stamp that was made for another commit, such as one a rewrite copied, is no longer an error. It does not count as a stamp, and `jj git push` replaces it.
- `jj-bolt check --expect` takes the same forms as `git bolt check --expect`: `<52-crockford>` or `b3:<52-crockford>`, also in the older format of git-bolt 5, and legacy H1 `<64-hex>` or `blake3:<64-hex>`. `blake3-v3:<64-hex>` is not accepted. Every `--expect` is compared with the commit. The output is that of `git bolt check`.
- `tag-name` prints `<tag>+b3-<52-crockford>`, git-bolt's digest-bound tag format, so a tag name made before the push also matches the pushed copy. `+b3-` refname pins are enforced on fetch, push and `fsck`, and by every command that takes a revision (`id`, `check`, `tag-name`, `release-meta`, `forge-comment`, `patch-headers` and the `verify-` commands); `+b3-` pins of git-bolt 5 and legacy `+blake3-<64-hex>` pins are still enforced. `jj-bolt log` shows the first 12 characters of the ID.
- Fetch, push, `fsck` and the commands that take a revision, when that is the name of a tag, follow `git-bolt`'s rules for tag objects (`SPEC.md §5`): `Bolt-Commit:` and `Bolt-Tree:` lines have to state the right digest, and a tag with a stated digest has to keep the name in its tag object. Push now checks everything it publishes, so a correctly pinned annotated tag can be pushed.
- Shallow clones: a commit whose stamp covers history that is not there shows as `[part ]` in `jj-bolt log`, and is pushed as it is instead of with a warning.
- `forge-comment` and `patch-headers` emit `b31` digests: `<!-- bolt:v2 commit=b3:<52> tree=b3:<52> parents=b3:<52>,...|none -->` and `X-Bolt-Version: 2` with `X-Bolt-Commit` / `X-Bolt-Tree` / `X-Bolt-Parent: b3:<52>`. A comment or patch headers made from a local unpushed commit now pass a full check against the stamped copy on the remote (#33). `bolt:v2` and `X-Bolt-Version: 2` accept only `b31` digests, not those of git-bolt 5. On a v2 value, `--tree-only` compares the tree digest that `git bolt id --tree` prints.
- `verify-forge-comment` and `verify-patch-headers` still accept the legacy `bolt:v1` and `X-Bolt-Version: 1` formats (H1, 64-hex) read-only. A document with both a `bolt:v1` and a `bolt:v2` comment fails as conflicting, and patch headers must use one digest form throughout. `forge-comment --upsert` replaces comments of either version.
- `release-meta` adds the `b31` commit ID and tree digest as `b3:<52-crockford>` after its existing keys: `dev.servil.b3.git-commit` / `dev.servil.b3.git-tree` OCI annotations, `bolt_commit_b3` / `bolt_tree_b3` in the in-toto JSON, and `git-commit-b3` / `git-tree-b3` in Cargo and Python metadata. The existing `blake3` keys keep their legacy H1 values (#33).
- Library: `boundaries::VerifiedProvenance` and `boundaries::ExpectedProvenance` have a new `version: BoundaryVersion` field, so code that builds them with struct literals must set it. `verify_provenance` and `verify_tree_provenance` take a `BoundaryVersion`, and `verify_provenance` also takes an optional pinned digest. `format_bound_tag` and `format_release_meta` take `b31` digests, and `shim::load_missing_policy` is replaced by `MissingPolicy::of`. `check_forge_comment` and `check_patch_headers` return an error when the measured provenance and the parsed value use different versions.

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
