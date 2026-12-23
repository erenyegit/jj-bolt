# Smuggling BLAKE3 Across Tool Boundaries

`bolt-links` (written by `git-bolt` 3.x and later) and the older `bolt-tree`, `bolt-parent`, and `bolt-gitlink` commit headers protect Git objects directly across `jj-bolt` and `git-bolt`. However, commits routinely cross boundaries where raw Git commit headers are stripped or invisible: GitHub/GitLab **Squash & Merge** PRs, RFC 5322 email patches, `jj` TUIs, container registries, SBOM/SLSA attestations, and package managers.

`jj-bolt` provides first-class, fail-closed commands for every one of these boundaries — each verified through `git-bolt`'s `Verifier` so an unverified or tampered commit is never stamped (the optional `[bolt]` `jj log` template badge in §1 is a lightweight visual cue on ref names/trailers, not a cryptographic check).

---

## 1. Jujutsu log, `jjui`, `lazyjj`, and TUIs (`template-aliases` + `jj bolt log`)

### Recommended 3-line `jj` `template-aliases` config

Install automatically with `jj-bolt enable --with-template`, or add to `~/.config/jj/config.toml`:

```toml
[template-aliases]
'bolt_badge(c)' = 'if(c.tags().any(|t| t.name().contains("+b3-") || t.name().contains("+blake3-")) || c.bookmarks().any(|b| b.name().contains("+b3-") || b.name().contains("+blake3-")) || c.remote_bookmarks().any(|b| b.name().contains("+b3-") || b.name().contains("+blake3-")) || c.trailers().any(|t| t.key().starts_with("Bolt-")), label("bookmark", "[bolt] "))'

[templates]
log = 'bolt_badge(self) ++ builtin_log_compact(self)'
```

This works natively in `jj log`, `jjui`, `lazyjj`, and any TUI that renders `jj` log templates, highlighting `+b3-`-pinned (and legacy `+blake3-`-pinned) bookmarks/tags and `Bolt-*` trailers with zero warnings. Note that the template badge is a visual name/trailer cue only (it does not verify the digest itself — use `jj bolt log` or `jj bolt check` to verify).

### Honest limit & `jj bolt log`

`jj`'s template language (`v0.47.1`) exposes `.tags()`, `.bookmarks()`, `.remote_bookmarks()`, and `.trailers()`, **not** raw extra Git commit headers (`bolt-links`). To inspect and cryptographically verify the invisible `bolt-links` headers across your graph, run:

```sh
jj bolt log [-r <revset>]
```

Output shows `[bolt ]` (verified carrying), `[part ]` (carrying, but this shallow clone lacks the history the stamp covers), `[plain]` (no `b31` stamp of its own), `[INCOM]` (an object is missing), or `[FAIL ]` (tampered) alongside each commit's `change_id`, Git OID prefix (SHA-1 or SHA-256), and verified short BLAKE3 commit ID (`b3:...`). `[INCOM]` and `[FAIL ]` make it exit non-zero.

---

## 2. Web forges & Squash-Merge PRs (`<!-- bolt:v2 ... -->`)

GitHub's **"Squash and merge"** button creates a brand-new commit on the server and **strips custom `bolt-*` headers** from the PR's commits. However, the squashed commit's **tree** is identical to the PR tip's tree.

Emit or **idempotently upsert** an invisible Markdown HTML comment into your PR description (refreshing cleanly after force-pushes while preserving any unrelated HTML comments):

```sh
# Print the comment once:
jj bolt forge-comment @-
# <!-- bolt:v2 commit=b3:<52-crockford> tree=b3:<52-crockford> parents=b3:<52-crockford>,...|none -->

# Or idempotently update an existing GitHub PR description in one line (safe to re-run after force-push!):
gh pr edit --body "$(gh pr view --json body --jq .body | jj bolt forge-comment @- --upsert)"
```

The values are git-bolt 6's `b31` digests, which end in `1` or `h` (the commit value is what `jj bolt id` prints), so a comment made before `jj git push` still matches the stamped copy on the remote. The tree value is what `git bolt id --tree` prints. A `bolt:v2` value in the format of git-bolt 5, which ends in `0` or `g`, is refused.

Verify the PR tip (full commit + tree + parents) or the resulting GitHub Squash & Merge commit (`--tree-only`):

```sh
gh pr view 123 --json body --jq .body | jj bolt verify-forge-comment main --tree-only
```

`verify-forge-comment` also accepts the read-only legacy `<!-- bolt:v1 commit=<64-hex> tree=<64-hex> parents=<64-hex,...|none> -->` (H1) comments that earlier releases wrote. The H1 commit digest covers the `bolt-links` header `jj git push` adds, so a `bolt:v1` comment made from an unpushed commit only passes `--tree-only` against the pushed copy. `--upsert` replaces either version.

Automate verification in CI across both PR pushes and Squash & Merge using the ready-to-copy GitHub Actions workflow in **[`examples/bolt-forge-verify.yml`](examples/bolt-forge-verify.yml)**.

### Honest downsides of invisible web-forge comments (and mitigations)
1. **Editable by anyone with PR edit rights** (or a compromised forge): relying on an unsigned HTML comment inside a PR body means relying on the forge account and audit log unless it is mirrored externally or bound by a signed commit or digest-bound release tag (`<tag>+b3-<52-crockford>`).
2. **Stale after force-pushes:** if you push a new commit to the PR without updating the HTML comment, `verify-forge-comment` will (correctly!) fail closed until refreshed. *Mitigation:* use `jj bolt forge-comment --upsert` in your push alias so refreshing is a single idempotent command.
3. **Hidden from human reviewers:** invisible Markdown comments don't clutter the PR, which also means humans don't notice if the comment was omitted or stripped unless CI checks for it. *Mitigation:* enforce it in CI with [`examples/bolt-forge-verify.yml`](examples/bolt-forge-verify.yml).
4. **Visible in raw Markdown / notification emails / edit history:** anyone editing the PR description sees the raw `<!-- bolt:v2 ... -->` line.
5. **Conflicting duplicates rejected:** `parse_forge_comment` scans the whole document and fails closed if two conflicting `<!-- bolt:v2 ... -->` / `<!-- bolt:v1 ... -->` blocks appear (a `bolt:v1` and a `bolt:v2` block together count as conflicting), preventing a second comment from fooling verification.

---

## 3. Email patches & mailing lists (`RFC 5322 X-Bolt-*`)

`git format-patch` strips custom Git commit headers. Emit standard RFC 5322 `X-Bolt-*` headers (silently ignored by `git am` and mail clients, preserved by mailing-list archives such as `lore.kernel.org`):

```sh
jj bolt patch-headers @-
# X-Bolt-Version: 2
# X-Bolt-Commit: b3:<52-crockford>
# X-Bolt-Tree: b3:<52-crockford>
# X-Bolt-Parent: b3:<52-crockford>
```

Verify an emailed patch against the exact commit or against a rebased/applied `git am` commit (`--tree-only`):

```sh
jj bolt verify-patch-headers main < 0001-fix.patch
jj bolt verify-patch-headers main --tree-only < 0001-fix.patch
```

Each header line stays within 78 columns per RFC 5322 (folded headers are also accepted). The values are the same `b31` digests as in forge comments, so headers made before `jj git push` match the stamped copy. Legacy `X-Bolt-Version: 1` headers (`blake3 <64-hex>`, H1) are still accepted read-only; one message must use one digest form throughout. The parser operates on raw bytes up to the first blank header-body separator line so binary or non-UTF-8 patch bodies never break verification and body text cannot spoof `X-Bolt-*` headers.

---

## 4. Releases, packages, attestations, & containers

### Digest-bound release tags (`<tag>+b3-<52-crockford>`)

Valid Git tag refname — and valid SemVer build metadata whenever `<tag>` is a SemVer version/pre-release without existing `+` metadata — enforced automatically on `jj git fetch`, `check`, and `fsck` (and on plain `git fetch` when `git-bolt` is also enabled), regardless of `bolt.missing`. The digest is the ID `jj bolt id` and `git bolt id` print, so a name made before the push also matches the pushed copy. Names with an older digest (`+b3-` of git-bolt 5, `+blake3-<64-hex>`) are still verified. If the tag object states a digest too, in a `Bolt-Commit:` or `Bolt-Tree:` line, that one has to be right as well, and a tag with a stated digest has to keep the name in its tag object ([`git-bolt` `SPEC.md §5`](https://github.com/servil-software-factory/git-bolt/blob/main/SPEC.md#5-digests-in-names-and-tags)):

```sh
TAG=$(jj bolt tag-name v1.0.0 main)
git tag -a "$TAG" -m "Release v1.0.0"
```

### OCI containers, in-toto/SLSA, Cargo, & Python (`jj bolt release-meta`)

Emit verified, ready-to-use metadata snippets for all four downstream artifact formats:

```sh
jj bolt release-meta main --format all        # prints all four below
jj bolt release-meta main --format oci        # docker/podman --annotation dev.servil.blake3.* and dev.servil.b3.*
jj bolt release-meta main --format intoto     # in-toto / SLSA DigestSet JSON ("blake3": "...") plus bolt_*_b3
jj bolt release-meta main --format cargo      # Cargo.toml [package.metadata.bolt] (preserved in .crate!)
jj bolt release-meta main --format pyproject  # pyproject.toml [tool.bolt] (PEP 518 reserved!)
```

- **Two digest families:** every format carries git-bolt 6's `b31` commit ID (what `jj bolt id` prints) and tree digest (what `git bolt id --tree` prints) as `b3:<52-crockford>`, after the legacy H1 `blake3` keys: `dev.servil.b3.git-commit` / `dev.servil.b3.git-tree` annotations, `"bolt_commit_b3"` / `"bolt_tree_b3"` next to the in-toto `DigestSet`, and `git-commit-b3` / `git-tree-b3` in Cargo and Python metadata. The `b31` values are the same before and after `jj git push`; the H1 commit digest covers the `bolt-links` header the push adds, so the `blake3` commit keys differ between a local commit and its pushed copy.
- **OCI / Docker / Podman:** `dev.servil.blake3.git-commit` and `dev.servil.blake3.git-tree` annotations are preserved verbatim by Docker Hub, GHCR, ECR, `docker`, `podman`, `containerd`, and Kubernetes, and silently ignored by stock clients.
- **in-toto / SLSA / Sigstore DSSE:** `DigestSet` officially permits arbitrary algorithm keys (`"blake3"` alongside `"sha1"`/`"sha256"`) and unmodified verifiers ignore extra keys. `jj-bolt` emits the Git OID key matching the repository's object format (`sha1` or `sha256`) alongside `"blake3"`, where `"blake3"` is the legacy `git-bolt-blake3-v1` commit digest (H1), not a raw file hash.
- **Native SHA-256 metadata:** for SHA-256 repositories, Cargo/Python metadata uses `git-commit-sha256 = "<64-hex>"` and in-toto uses `"sha256": "<64-hex>"`; SHA-1 repositories keep the original `git-commit-sha1` / `"sha1"` names for compatibility.
- **Cargo (`[package.metadata.bolt]`):** explicitly reserved by Cargo, preserved verbatim inside published `.crate` tarballs on crates.io, zero warnings.
- **Python (`[tool.bolt]`):** explicitly reserved by PEP 518 in `pyproject.toml`, zero `pip`/`uv` warnings.
