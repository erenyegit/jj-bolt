# `jj-bolt` Lean 4 formal verification

Machine-checked Lean 4.36.0 proofs (`lean/lean-toolchain`) of `jj-bolt`'s
cross-boundary BLAKE3 provenance parsers (`src/boundaries.rs`), kept synced to
shipped Rust by L3 differential conformance vectors regenerated and diffed in
Linux CI (`lean/TestVectors.lean` ↔ `tests/lean_conformance.rs`).

## Forge Markdown comments (`JjBolt/ForgeComment.lean`)

Models `src/boundaries.rs::{format_forge_comment, parse_forge_comment}` for
`<!-- bolt:v2 ... -->` (`b3:<52-crockford>` digests) and the read-only legacy
`<!-- bolt:v1 ... -->` (64-hex digests).
Proved (`lake build`; standard axioms only, zero `sorry`):

- `parseForgeComment_rejects_empty` — empty documents fail closed.
- `scanBoltComments_rejects_unterminated` — at any scanner step where `<!--`
  has no matching `-->`, `scanBoltCommentsFuel` fails closed.
- `parseBodyTokens_rejects_unknown_field` /
  `parseBodyTokens_rejects_dup_commit` — unknown keys and duplicate `commit=`
  fields fail closed.
- `mergeParsedComments_rejects_conflict` — two distinct valid `bolt:v1` / `bolt:v2`
  comment bodies in the scanned sequence always fail closed (matching `tools/controls.py`),
  including a `bolt:v1` and a `bolt:v2` comment side by side.
- `isValidB3Chars_rejects_other_tail` / `isValidB3Chars_rejects_hex` — a `b3:`
  digest must end in `1` or `h` (format number 1 in the trailing bits), so one of
  git-bolt 5 is rejected, and a 64-hex v1 digest is never a valid v2 digest.

## RFC 5322 email patch headers (`JjBolt/PatchHeaders.lean`)

Models `src/boundaries.rs::parse_patch_headers` over valid UTF-8 messages.
Proved (`lake build`; standard axioms only, zero `sorry`):

- `unfoldHeadersGo_ignores_body` / `parsePatchHeaders_body_spoof_immune` —
  header unfolding stops strictly at the first blank line, so arbitrary UTF-8
  email or diff body text (including forged `X-Bolt-*` lines) never alters the
  parsed provenance.
- `unfoldHeaders_rejects_leading_continuation` — a folded continuation line
  (`SP` or `HTAB`) before any header fails closed.
- `parseLogicalHeaders_rejects_bad_version` /
  `applyVersion_rejects_conflict` /
  `finishFields_rejects_missing_version` /
  `parseLogicalHeaders_rejects_dup_commit` — missing, unsupported (not `1` or
  `2`) or conflicting `X-Bolt-Version` headers and duplicate `X-Bolt-Commit`
  headers fail closed.
- `finishFields_rejects_mixed_commit` — an `X-Bolt-Commit` value whose form
  (`b3:` or legacy `blake3 <64-hex>`) does not match `X-Bolt-Version` (`2` or
  `1`) fails closed.

## L3 Rust↔Lean differential conformance (`TestVectors.lean`)

`lean/TestVectors.lean` emits `lean/test-vectors.txt`: 50 differential
conformance cases (27 `FORGE_CASE` vectors verified against
`jj_bolt::boundaries::parse_forge_comment` including ASCII vertical-tab `\x0b`
whitespace, and 23 `PATCH_CASE` vectors verified against
`jj_bolt::boundaries::parse_patch_headers`). Linux CI regenerates
`test-vectors.txt` and diffs it so the proved models cannot drift from Rust.

## Honest boundary

These models cover the pure UTF-8 cross-boundary provenance parsers in
`src/boundaries.rs` (complete ASCII whitespace including `\x0b` in
`ForgeComment.lean`; exact RFC 5322 `SP`/`HTAB` unfolding on UTF-8 messages in
`PatchHeaders.lean`). Non-ASCII Unicode whitespace in Markdown comments,
non-UTF-8 raw byte headers or bodies in `parse_patch_headers_bytes`, Git/Jujutsu
subprocess I/O, `<git-dir>/jj-bolt-state` file locking, and `git-bolt`
canonical object hashing (proved separately in `git-bolt/lean/`) remain outside
these models.

## Build (pinned toolchain in `lean/lean-toolchain`)

```sh
cd lean && lake build && lake env lean --run TestVectors.lean > /tmp/test-vectors.txt && diff -u test-vectors.txt /tmp/test-vectors.txt
```
