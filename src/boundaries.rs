//! Cross-boundary BLAKE3 provenance helpers for smuggling verified `git-bolt`
//! digests across web forges (GitHub/GitLab/Forgejo PRs and squash-merges),
//! RFC 5322 email patches (`git format-patch` / `git am`), digest-bound tags,
//! OCI container annotations, in-toto/SLSA `DigestSet`s, Cargo
//! `[package.metadata.bolt]`, and Python `pyproject.toml` `[tool.bolt]`.

use git_bolt::chain::{ChainErrorKind, Verifier};
use git_bolt::digest::{B3Digest, Digest, Format, Scope};
use git_bolt::git::{GitOid, GitRepo, parse_commit};
use git_bolt::hex::{decode_lower_hex, to_hex};

/// Digest family a cross-boundary format carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryVersion {
    /// Read-only legacy `bolt:v1` / `X-Bolt-Version: 1`: historical H1 commit and
    /// parent digests and the H1 tree digest, as 64 lowercase hex characters.
    V1,
    /// `bolt:v2` / `X-Bolt-Version: 2`: git-bolt 6's frozen `b31` commit, parent and
    /// tree digests, as `b3:<52-crockford>` (the encoding of its `Bolt-Commit:` /
    /// `Bolt-Tree:` lines). A stamp is no part of them, so a local commit and the copy
    /// `jj-bolt-git` stamps on push give the same values.
    V2,
}

impl BoundaryVersion {
    /// `bolt:v1` or `bolt:v2`.
    pub const fn forge_tag(self) -> &'static str {
        match self {
            Self::V1 => "bolt:v1",
            Self::V2 => "bolt:v2",
        }
    }

    const fn format(self) -> Format {
        match self {
            Self::V1 => Format::H1,
            Self::V2 => Format::B31,
        }
    }

    /// Display a digest in this version's encoding (`<64-hex>` or `b3:<52-crockford>`).
    pub fn display(self, digest: &[u8; 32]) -> String {
        match self {
            Self::V1 => to_hex(digest),
            Self::V2 => Digest::new(*digest).to_string(),
        }
    }

    /// Strictly decode a digest in this version's encoding.
    fn parse_digest(self, s: &str) -> Result<[u8; 32], String> {
        match self {
            Self::V1 => decode_lower_hex::<32>(s),
            Self::V2 => {
                let text = s.strip_prefix("b3:").ok_or_else(|| format!("bolt:v2 digest {s:?} must be b3:<52-crockford>"))?;
                match Digest::from_b3(text)? {
                    Digest { format: Format::B31, bytes } => Ok(bytes),
                    _ => Err(format!("bolt:v2 digest {s:?} is in the format of git-bolt 5; it must be a b31 digest, which ends in 1 or h")),
                }
            }
        }
    }
}

/// Verified BLAKE3 provenance tuple for a single commit (computed fail-closed
/// through git-bolt's chain verifiers, never relying on unverified headers).
/// `version` says which digest family the three digest fields hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProvenance {
    pub commit_oid: GitOid,
    pub version: BoundaryVersion,
    pub commit_b3: B3Digest,
    pub tree_b3: B3Digest,
    pub parent_b3s: Vec<B3Digest>,
}

/// Follow a revision to its commit, with the parents of that.
fn commit_and_parents(repo: &mut GitRepo, rev: &str) -> Result<(GitOid, Vec<GitOid>), String> {
    let commit_oid = repo.rev_parse(&format!("{rev}^{{commit}}"))?;
    let (_, raw) = repo.read_object(&commit_oid)?;
    let (_, parents) = parse_commit(&raw, repo.object_format)?;
    Ok((commit_oid, parents))
}

/// Measure only a commit's tree digest. This needs no parent commits (it works on
/// `--depth 1` clones and squash merges), and so it does not look at a `b31` stamp,
/// like `git bolt id --tree`. A V1 tree digest still fails closed on a wrong
/// `bolt-tree` header.
pub fn verify_tree_provenance(repo: &mut GitRepo, rev: &str, version: BoundaryVersion) -> Result<VerifiedProvenance, String> {
    let (commit_oid, _) = commit_and_parents(repo, rev)?;
    let tree_b3 = Verifier::new(repo, true).digest(&commit_oid, Scope::Tree, version.format()).map_err(|e| e.message)?;
    Ok(VerifiedProvenance { commit_oid, version, commit_b3: [0u8; 32], tree_b3, parent_b3s: Vec::new() })
}

/// Measure a commit's full BLAKE3 provenance (commit, tree, and parents) after
/// verifying the commit with its whole history. Fails closed on a wrong stamp, at a
/// shallow boundary, and if the commit does not have the `pinned` digest.
pub fn verify_provenance(repo: &mut GitRepo, rev: &str, version: BoundaryVersion, pinned: Option<Digest>) -> Result<VerifiedProvenance, String> {
    let (commit_oid, parents) = commit_and_parents(repo, rev)?;
    let mut verifier = Verifier::new(repo, true);
    verifier.commit(&commit_oid).map_err(|e| e.message)?;
    if let Some(pinned) = pinned {
        verifier.check(&commit_oid, Scope::Commit, pinned).map_err(|e| match e.kind {
            ChainErrorKind::Mismatch => format!("BLAKE3 refname pin mismatch: {}", e.message),
            _ => e.message,
        })?;
    }
    let mut digest = |oid: &GitOid, scope| verifier.digest(oid, scope, version.format()).map_err(|e| e.message);
    let commit_b3 = digest(&commit_oid, Scope::Commit)?;
    let tree_b3 = digest(&commit_oid, Scope::Tree)?;
    let parent_b3s = parents.iter().map(|parent| digest(parent, Scope::Commit)).collect::<Result<_, _>>()?;
    Ok(VerifiedProvenance { commit_oid, version, commit_b3, tree_b3, parent_b3s })
}

/// Format an invisible Markdown HTML comment for GitHub/GitLab/Forgejo PR descriptions
/// (`<!-- bolt:v2 ... -->` for V2 provenance, `<!-- bolt:v1 ... -->` for legacy H1).
/// Survives rendered Markdown invisibly AND lets downstream verifiers check even a
/// server-side GitHub Squash & Merge commit's tree via `--tree-only`.
pub fn format_forge_comment(p: &VerifiedProvenance) -> String {
    let v = p.version;
    let parents = if p.parent_b3s.is_empty() { "none".to_owned() } else { p.parent_b3s.iter().map(|d| v.display(d)).collect::<Vec<_>>().join(",") };
    format!("<!-- {} commit={} tree={} parents={} -->", v.forge_tag(), v.display(&p.commit_b3), v.display(&p.tree_b3), parents)
}

/// Scan every HTML comment in `markdown`, failing closed on any unterminated comment
/// and returning `(start, end_exclusive, version, bolt_body)` for each recognized
/// `bolt:v1` or `bolt:v2` comment.
fn scan_bolt_comments<'a>(markdown: &'a str, err_ctx: &str) -> Result<Vec<(usize, usize, BoundaryVersion, &'a str)>, String> {
    let mut found = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = markdown[offset..].find("<!--") {
        let start = offset + rel;
        let after_start = start + 4;
        let Some(end_rel) = markdown[after_start..].find("-->") else {
            return Err(format!("unterminated HTML comment while {err_ctx}"));
        };
        let inner = markdown[after_start..after_start + end_rel].trim();
        let end = after_start + end_rel + 3;
        for version in [BoundaryVersion::V1, BoundaryVersion::V2] {
            if let Some(body) = inner.strip_prefix(version.forge_tag())
                && (body.is_empty() || body.starts_with(char::is_whitespace))
            {
                found.push((start, end, version, body));
            }
        }
        offset = end;
    }
    Ok(found)
}

/// Idempotently insert or replace the `<!-- bolt:v2 ... -->` (or legacy `bolt:v1`)
/// comment in an existing Markdown PR body while leaving unrelated HTML comments
/// untouched. Every existing `bolt:v1` / `bolt:v2` comment is replaced by the one
/// new comment. Fails closed if the Markdown contains an unterminated HTML comment.
pub fn upsert_forge_comment(markdown: &str, p: &VerifiedProvenance) -> Result<String, String> {
    let comments = scan_bolt_comments(markdown, "upserting bolt metadata")?;
    let replacement = format_forge_comment(p);
    let mut out = String::with_capacity(markdown.len() + replacement.len() + 2);
    let mut cursor = 0usize;
    for (idx, &(start, end, _, _)) in comments.iter().enumerate() {
        out.push_str(&markdown[cursor..start]);
        if idx == 0 {
            out.push_str(&replacement);
        }
        cursor = end;
    }
    out.push_str(&markdown[cursor..]);

    if comments.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&replacement);
        out.push('\n');
    }
    Ok(out)
}

/// Parsed cross-boundary BLAKE3 provenance fields shared by Markdown `<!-- bolt:v* ... -->`
/// comments and RFC 5322 `X-Bolt-*` email headers. `version` says which digest
/// family the digests are in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedProvenance {
    pub version: BoundaryVersion,
    pub commit_b3: B3Digest,
    pub tree_b3: B3Digest,
    pub parent_b3s: Vec<B3Digest>,
}

/// Parsed fields of a `<!-- bolt:v* ... -->` hidden PR comment.
pub type ForgeComment = ExpectedProvenance;

/// Parsed RFC 5322 `X-Bolt-*` headers from an email / `git format-patch` header block.
pub type PatchHeaders = ExpectedProvenance;

fn check_expected(
    actual: &VerifiedProvenance,
    expected: &ExpectedProvenance,
    tree_label: &str,
    commit_label: &str,
    parents_label: &str,
    tree_only: bool,
) -> Result<(), String> {
    let v = expected.version;
    if actual.version != v {
        return Err(format!("internal error: measured {:?} provenance for a {:?} expectation", actual.version, v));
    }
    if actual.tree_b3 != expected.tree_b3 {
        return Err(format!("{tree_label} mismatch: expected {}, got {}", v.display(&expected.tree_b3), v.display(&actual.tree_b3)));
    }
    if !tree_only {
        if actual.commit_b3 != expected.commit_b3 {
            return Err(format!("{commit_label} mismatch: expected {}, got {}", v.display(&expected.commit_b3), v.display(&actual.commit_b3)));
        }
        if actual.parent_b3s != expected.parent_b3s {
            return Err(format!("{parents_label} mismatch"));
        }
    }
    Ok(())
}

#[derive(Default)]
struct ForgeCommentFields {
    commit_b3: Option<B3Digest>,
    tree_b3: Option<B3Digest>,
    parent_b3s: Option<Vec<B3Digest>>,
}

impl ForgeCommentFields {
    fn finish(self, version: BoundaryVersion) -> Result<ForgeComment, String> {
        let tag = version.forge_tag();
        Ok(ExpectedProvenance {
            version,
            commit_b3: self.commit_b3.ok_or_else(|| format!("missing commit= field in {tag} comment"))?,
            tree_b3: self.tree_b3.ok_or_else(|| format!("missing tree= field in {tag} comment"))?,
            parent_b3s: self.parent_b3s.ok_or_else(|| format!("missing parents= field in {tag} comment"))?,
        })
    }
}

/// Extract and strictly validate the `<!-- bolt:v2 ... -->` (or legacy `bolt:v1`)
/// comment from Markdown text. Fails closed if absent, malformed, or if multiple
/// differing comments exist (including a `bolt:v1` and a `bolt:v2` comment).
pub fn parse_forge_comment(markdown: &str) -> Result<ForgeComment, String> {
    let mut found: Option<ForgeComment> = None;
    for (_, _, version, body) in scan_bolt_comments(markdown, "scanning for bolt metadata")? {
        let tag = version.forge_tag();
        let mut fields = ForgeCommentFields::default();
        for tok in body.split_whitespace() {
            let (k, v) = tok.split_once('=').ok_or_else(|| format!("malformed {tag} token {tok:?}"))?;
            match k {
                "commit" => set_once(&mut fields.commit_b3, version.parse_digest(v)?, &format!("duplicate commit= field in {tag} comment"))?,
                "tree" => set_once(&mut fields.tree_b3, version.parse_digest(v)?, &format!("duplicate tree= field in {tag} comment"))?,
                "parents" => {
                    let ps = if v == "none" { Vec::new() } else { v.split(',').map(|d| version.parse_digest(d)).collect::<Result<Vec<_>, _>>()? };
                    set_once(&mut fields.parent_b3s, ps, &format!("duplicate parents= field in {tag} comment"))?;
                }
                other => return Err(format!("unknown {tag} field {other:?}")),
            }
        }
        let parsed = fields.finish(version)?;
        if let Some(prev) = &found {
            if prev != &parsed {
                return Err("conflicting bolt comments found in document".into());
            }
        } else {
            found = Some(parsed);
        }
    }
    found.ok_or_else(|| "no `<!-- bolt:v2 ... -->` or `<!-- bolt:v1 ... -->` comment found".into())
}

fn set_once<T>(slot: &mut Option<T>, val: T, dup_err: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(dup_err.into());
    }
    *slot = Some(val);
    Ok(())
}

/// Verify a commit's provenance against a parsed `ForgeComment`.
/// When `tree_only` is true (e.g., verifying a GitHub Squash & Merge commit whose
/// commit/parents were synthesized by the forge), only `tree_b3` is required to match.
pub fn check_forge_comment(actual: &VerifiedProvenance, expected: &ForgeComment, tree_only: bool) -> Result<(), String> {
    let tag = expected.version.forge_tag();
    check_expected(actual, expected, &format!("{tag} tree"), &format!("{tag} commit"), &format!("{tag} parent digest list"), tree_only)
}

/// Append one legacy `X-Bolt-*: blake3 <64-hex>` header using an RFC 5322 folded
/// continuation line for the digest, keeping every emitted physical line below 78 columns.
fn push_folded_digest_header(out: &mut String, name: &str, digest: &B3Digest) {
    out.push_str(name);
    out.push_str(": blake3\n ");
    out.push_str(&to_hex(digest));
    out.push('\n');
}

/// Format RFC 5322 email headers (`X-Bolt-*`) for `git format-patch` / mailing-list patches.
/// Silently ignored by `git am` and mailers; preserved in mailing-list archives.
/// V2 provenance gives `X-Bolt-Version: 2` with `b3:<52-crockford>` values (at most
/// 70 columns, no folding); legacy H1 provenance gives `X-Bolt-Version: 1`.
pub fn format_patch_headers(p: &VerifiedProvenance) -> String {
    match p.version {
        BoundaryVersion::V1 => {
            let mut out = String::from("X-Bolt-Version: 1\n");
            push_folded_digest_header(&mut out, "X-Bolt-Commit", &p.commit_b3);
            push_folded_digest_header(&mut out, "X-Bolt-Tree", &p.tree_b3);
            for pd in &p.parent_b3s {
                push_folded_digest_header(&mut out, "X-Bolt-Parent", pd);
            }
            out
        }
        BoundaryVersion::V2 => {
            let v = BoundaryVersion::V2;
            let mut out = format!("X-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n", v.display(&p.commit_b3), v.display(&p.tree_b3));
            for pd in &p.parent_b3s {
                out.push_str(&format!("X-Bolt-Parent: {}\n", v.display(pd)));
            }
            out
        }
    }
}

fn trim_header_ws(mut s: &[u8]) -> &[u8] {
    while matches!(s.first(), Some(b' ' | b'\t')) {
        s = &s[1..];
    }
    while matches!(s.last(), Some(b' ' | b'\t')) {
        s = &s[..s.len() - 1];
    }
    s
}

/// Decode one `X-Bolt-Commit` / `X-Bolt-Tree` / `X-Bolt-Parent` value: legacy
/// `blake3 <64-hex>` (version 1) or `b3:<52-crockford>` (version 2).
fn parse_patch_digest(name: &str, v: &str) -> Result<(BoundaryVersion, B3Digest), String> {
    if let Some(hex) = v.strip_prefix("blake3 ") {
        return Ok((BoundaryVersion::V1, decode_lower_hex::<32>(hex)?));
    }
    if v.starts_with("b3:") {
        return Ok((BoundaryVersion::V2, BoundaryVersion::V2.parse_digest(v)?));
    }
    Err(format!("{name} must be `blake3 <64-hex>` or `b3:<52-crockford>`"))
}

#[derive(Default)]
struct PatchHeaderFields {
    version: Option<BoundaryVersion>,
    commit_b3: Option<(BoundaryVersion, B3Digest)>,
    tree_b3: Option<(BoundaryVersion, B3Digest)>,
    parent_b3s: Vec<(BoundaryVersion, B3Digest)>,
}

impl PatchHeaderFields {
    fn finish(self) -> Result<PatchHeaders, String> {
        let version = self.version.ok_or("missing X-Bolt-Version header")?;
        let commit = self.commit_b3.ok_or("missing X-Bolt-Commit header")?;
        let tree = self.tree_b3.ok_or("missing X-Bolt-Tree header")?;
        if commit.0 != version || tree.0 != version || self.parent_b3s.iter().any(|p| p.0 != version) {
            let n = if version == BoundaryVersion::V1 { "1 (blake3 <64-hex>)" } else { "2 (b3:<52-crockford>)" };
            return Err(format!("X-Bolt-* digests must all use the X-Bolt-Version {n} form"));
        }
        Ok(ExpectedProvenance { version, commit_b3: commit.1, tree_b3: tree.1, parent_b3s: self.parent_b3s.into_iter().map(|p| p.1).collect() })
    }
}

/// Parse RFC 5322 `X-Bolt-*` headers strictly from the email header section,
/// stopping at the first blank line so body text cannot spoof headers.
///
/// This operates on raw bytes: the message body may be an arbitrary binary
/// patch. Header folding (a line beginning with SP or HTAB) is unfolded before
/// parsing, as required for mail transport interoperability.
pub fn parse_patch_headers_bytes(mbox: &[u8]) -> Result<PatchHeaders, String> {
    let mut fields = PatchHeaderFields::default();

    let mut logical_lines: Vec<Vec<u8>> = Vec::new();
    for raw_line in mbox.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            // End of RFC 5322 header section.
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let prev = logical_lines.last_mut().ok_or("RFC 5322 continuation line before any header")?;
            prev.push(b' ');
            prev.extend_from_slice(trim_header_ws(line));
        } else {
            logical_lines.push(line.to_vec());
        }
    }

    for line in logical_lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        let is_bolt = name.len() >= b"X-Bolt-".len() && name[..b"X-Bolt-".len()].eq_ignore_ascii_case(b"X-Bolt-");
        if !is_bolt {
            continue;
        }
        let value = trim_header_ws(&line[colon + 1..]);
        let v = std::str::from_utf8(value).map_err(|_| "X-Bolt header value is not valid UTF-8")?;
        if name.eq_ignore_ascii_case(b"X-Bolt-Version") {
            let version = match v {
                "1" => BoundaryVersion::V1,
                "2" => BoundaryVersion::V2,
                _ => return Err(format!("unsupported X-Bolt-Version {v:?} (expected 1 or 2)")),
            };
            if fields.version.is_some_and(|prev| prev != version) {
                return Err("conflicting X-Bolt-Version headers".into());
            }
            fields.version = Some(version);
        } else if name.eq_ignore_ascii_case(b"X-Bolt-Commit") {
            set_once(&mut fields.commit_b3, parse_patch_digest("X-Bolt-Commit", v)?, "duplicate X-Bolt-Commit header")?;
        } else if name.eq_ignore_ascii_case(b"X-Bolt-Tree") {
            set_once(&mut fields.tree_b3, parse_patch_digest("X-Bolt-Tree", v)?, "duplicate X-Bolt-Tree header")?;
        } else if name.eq_ignore_ascii_case(b"X-Bolt-Parent") {
            fields.parent_b3s.push(parse_patch_digest("X-Bolt-Parent", v)?);
        }
    }

    fields.finish()
}

/// Parse RFC 5322 `X-Bolt-*` headers from a UTF-8 message.
pub fn parse_patch_headers(mbox: &str) -> Result<PatchHeaders, String> {
    parse_patch_headers_bytes(mbox.as_bytes())
}

/// Verify a commit's provenance against parsed `X-Bolt-*` email headers.
pub fn check_patch_headers(actual: &VerifiedProvenance, expected: &PatchHeaders, tree_only: bool) -> Result<(), String> {
    check_expected(actual, expected, "X-Bolt-Tree", "X-Bolt-Commit", "X-Bolt-Parent list", tree_only)
}

fn is_valid_git_tag_refname(tag: &str) -> bool {
    if tag.is_empty() || tag == "@" || tag.contains("..") || tag.contains("@{") || tag.contains('\\') {
        return false;
    }
    if tag.starts_with('/') || tag.ends_with('/') || tag.contains("//") || tag.ends_with('.') {
        return false;
    }
    if tag.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[')) {
        return false;
    }
    tag.split('/').all(|component| !component.starts_with('.') && !component.ends_with(".lock"))
}

/// Build a digest-bound tag name `<tag>+b3-<52-crockford>` (git-bolt 6's format,
/// binding the ID `jj-bolt id` prints) that is a valid Git tag refname. If `tag`
/// is a SemVer version/pre-release without build metadata, the result is also
/// valid SemVer build metadata.
pub fn format_bound_tag(tag: &str, id: &B3Digest) -> Result<String, String> {
    if !is_valid_git_tag_refname(tag) {
        return Err(format!("invalid Git tag prefix {tag:?}"));
    }
    if tag.contains('+') {
        return Err(format!("tag prefix {tag:?} already contains '+' build metadata"));
    }
    Ok(format!("{tag}+b3-{}", Digest::new(*id).text()))
}

/// Format cross-boundary release provenance snippets for OCI containers, in-toto/SLSA,
/// Cargo `[package.metadata.bolt]`, and Python `pyproject.toml` `[tool.bolt]`.
///
/// `legacy` is the V1 provenance behind the existing `blake3` keys. `current` is the V2
/// provenance of the same commit, whose commit and tree digests are added after the
/// existing keys as `b3:<52-crockford>`.
pub fn format_release_meta(legacy: &VerifiedProvenance, current: &VerifiedProvenance, format: &str) -> Result<String, String> {
    if (legacy.version, current.version) != (BoundaryVersion::V1, BoundaryVersion::V2) || legacy.commit_oid != current.commit_oid {
        return Err("internal error: release metadata needs the V1 and the V2 provenance of one commit".into());
    }
    let algo = legacy.commit_oid.format().as_str();
    let git_oid = legacy.commit_oid.to_hex();
    let c_h1 = legacy.version.display(&legacy.commit_b3);
    let t_h1 = legacy.version.display(&legacy.tree_b3);
    let c_b31 = current.version.display(&current.commit_b3);
    let t_b31 = current.version.display(&current.tree_b3);

    let oci = format!(
        "# OCI / Docker / Podman image annotations (preserved by Docker Hub, GHCR, ECR, K8s)\n\
         --annotation dev.servil.blake3.git-commit={c_h1}\n\
         --annotation dev.servil.blake3.git-tree={t_h1}\n\
         --annotation org.opencontainers.image.revision={git_oid}\n\
         --annotation dev.servil.b3.git-commit={c_b31}\n\
         --annotation dev.servil.b3.git-tree={t_b31}\n"
    );
    let intoto = format!(
        "{{\n  \"digest\": {{\n    \"{algo}\": \"{git_oid}\",\n    \"blake3\": \"{c_h1}\"\n  }},\n  \"bolt_tree_blake3\": \"{t_h1}\",\n  \"bolt_commit_b3\": \"{c_b31}\",\n  \"bolt_tree_b3\": \"{t_b31}\"\n}}\n"
    );
    let cargo = format!(
        "# Cargo.toml (preserved verbatim inside published .crate tarballs; zero Cargo warnings)\n\
         [package.metadata.bolt]\n\
         git-commit-blake3 = \"{c_h1}\"\n\
         git-tree-blake3 = \"{t_h1}\"\n\
         git-commit-{algo} = \"{git_oid}\"\n\
         git-commit-b3 = \"{c_b31}\"\n\
         git-tree-b3 = \"{t_b31}\"\n"
    );
    let pyproject = format!(
        "# pyproject.toml (PEP 518 reserved [tool.*] table; zero pip/uv warnings)\n\
         [tool.bolt]\n\
         git-commit-blake3 = \"{c_h1}\"\n\
         git-tree-blake3 = \"{t_h1}\"\n\
         git-commit-{algo} = \"{git_oid}\"\n\
         git-commit-b3 = \"{c_b31}\"\n\
         git-tree-b3 = \"{t_b31}\"\n"
    );

    match format {
        "oci" => Ok(oci),
        "intoto" | "json" => Ok(intoto),
        "cargo" => Ok(cargo),
        "pyproject" => Ok(pyproject),
        "all" => Ok(format!("{oci}\n# in-toto / SLSA DigestSet\n{intoto}\n{cargo}\n{pyproject}")),
        other => Err(format!("unknown --format {other:?} (expected all, oci, intoto, cargo, pyproject, or json)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b31(digest: &B3Digest) -> String {
        git_bolt::base32::encode(digest, 1)
    }

    fn sample_prov_in(version: BoundaryVersion) -> VerifiedProvenance {
        VerifiedProvenance {
            commit_oid: GitOid::Sha1([0x11; 20]),
            version,
            commit_b3: [0x22; 32],
            tree_b3: [0x33; 32],
            parent_b3s: vec![[0x44; 32], [0x55; 32]],
        }
    }

    fn sample_prov() -> VerifiedProvenance {
        sample_prov_in(BoundaryVersion::V1)
    }

    #[test]
    fn forge_comment_round_trip_and_squash_tree_only() {
        for version in [BoundaryVersion::V1, BoundaryVersion::V2] {
            forge_comment_round_trip_in(version);
        }
    }

    fn forge_comment_round_trip_in(version: BoundaryVersion) {
        let p = sample_prov_in(version);
        let comment = format_forge_comment(&p);
        let md = format!("## Summary\nFixes bug.\n\n{comment}\n");
        let parsed = parse_forge_comment(&md).unwrap();
        check_forge_comment(&p, &parsed, false).unwrap();

        // Simulated GitHub Squash & Merge: different commit_b3/parents, identical tree_b3!
        let mut squashed = p.clone();
        squashed.commit_b3 = [0x99; 32];
        squashed.parent_b3s = vec![[0x88; 32]];
        assert!(check_forge_comment(&squashed, &parsed, false).is_err());
        check_forge_comment(&squashed, &parsed, true).unwrap();

        // Conflicting duplicate comments must fail closed.
        let dup = format!("{comment}\n{}", format_forge_comment(&squashed));
        assert!(parse_forge_comment(&dup).is_err());

        // Idempotent upsert: preserves unrelated comments, refreshes on force-push!
        let initial = "## PR\n<!-- human note -->\nBody.\n";
        let stamped1 = upsert_forge_comment(initial, &p).unwrap();
        assert!(stamped1.contains("<!-- human note -->"));
        assert_eq!(parse_forge_comment(&stamped1).unwrap().commit_b3, p.commit_b3);
        let stamped2 = upsert_forge_comment(&stamped1, &squashed).unwrap();
        assert!(stamped2.contains("<!-- human note -->"));
        assert_eq!(parse_forge_comment(&stamped2).unwrap().commit_b3, squashed.commit_b3);
        assert_eq!(stamped2.matches(&format!("<!-- {}", version.forge_tag())).count(), 1);
    }

    #[test]
    fn forge_comment_v2_encoding_and_mixed_versions() {
        let v2 = sample_prov_in(BoundaryVersion::V2);
        let c = format!("b3:{}", b31(&[0x22; 32]));
        let t = format!("b3:{}", b31(&[0x33; 32]));
        let p1 = format!("b3:{}", b31(&[0x44; 32]));
        let p2 = format!("b3:{}", b31(&[0x55; 32]));
        assert_eq!(format_forge_comment(&v2), format!("<!-- bolt:v2 commit={c} tree={t} parents={p1},{p2} -->"));
        let parsed = parse_forge_comment(&format_forge_comment(&v2)).unwrap();
        assert_eq!(parsed.version, BoundaryVersion::V2);

        // A v1 and a v2 comment in one document are two claims: fail closed.
        let v1 = sample_prov();
        let both = format!("{}\n{}\n", format_forge_comment(&v1), format_forge_comment(&v2));
        assert!(parse_forge_comment(&both).unwrap_err().contains("conflicting"));

        // Upsert replaces a legacy v1 comment with the v2 one and keeps other comments.
        let old = format!("PR\n<!-- keep -->\n{}\n", format_forge_comment(&v1));
        let up = upsert_forge_comment(&old, &v2).unwrap();
        assert!(up.contains("<!-- keep -->"));
        assert_eq!(up.matches("<!-- bolt:v1").count(), 0);
        assert_eq!(up.matches("<!-- bolt:v2").count(), 1);
        assert_eq!(parse_forge_comment(&up).unwrap(), parsed);

        // Each version takes only its own digest encoding.
        let hex = "22".repeat(32);
        assert!(parse_forge_comment(&format!("<!-- bolt:v2 commit={hex} tree={t} parents=none -->")).is_err());
        assert!(parse_forge_comment(&format!("<!-- bolt:v1 commit={c} tree={hex} parents=none -->")).is_err());
        // Strict Crockford: uppercase and a missing `b3:` prefix fail closed.
        assert!(parse_forge_comment(&format!("<!-- bolt:v2 commit={} tree={t} parents=none -->", c.to_uppercase())).is_err());
        assert!(parse_forge_comment(&format!("<!-- bolt:v2 commit={} tree={t} parents=none -->", &c[3..])).is_err());
        // So do the digests of git-bolt 5, which end in 0 or g, and any other last character.
        for tail in ["0", "g", "2", "8"] {
            let other = format!("{}{tail}", &c[..c.len() - 1]);
            for (commit, tree, parents) in [(&other, &t, "none"), (&c, &other, "none"), (&c, &t, other.as_str())] {
                let comment = format!("<!-- bolt:v2 commit={commit} tree={tree} parents={parents} -->");
                assert!(parse_forge_comment(&comment).is_err(), "{comment}");
            }
        }
        let v3 = format!("b3:{}", git_bolt::base32::encode(&[0x22; 32], 0));
        let err = parse_forge_comment(&format!("<!-- bolt:v2 commit={v3} tree={t} parents=none -->")).unwrap_err();
        assert!(err.contains("in the format of git-bolt 5"), "{err}");
        // `bolt:v20` is not `bolt:v2`.
        assert!(parse_forge_comment(&format!("<!-- bolt:v20 commit={c} tree={t} parents=none -->")).is_err());
    }

    #[test]
    fn patch_headers_round_trip_and_body_spoof_ignored() {
        for version in [BoundaryVersion::V1, BoundaryVersion::V2] {
            patch_headers_round_trip_in(version);
        }
    }

    fn patch_headers_round_trip_in(version: BoundaryVersion) {
        let p = sample_prov_in(version);
        let hdrs = format_patch_headers(&p);
        assert!(hdrs.lines().all(|l| l.len() <= 78), "emitted RFC 5322 headers should stay within 78 columns:\n{hdrs}");
        let mut mbox =
            format!("From: Alice <a@e>\nSubject: [PATCH] fix\n{hdrs}\nBody text below blank line:\nX-Bolt-Tree: blake3 {}\n", "ff".repeat(32)).into_bytes();
        // Raw non-UTF-8 patch payload after the blank separator must not break header verification.
        mbox.extend_from_slice(&[0xff, 0xfe, 0x00, b'\n']);
        let parsed = parse_patch_headers_bytes(&mbox).unwrap();
        check_patch_headers(&p, &parsed, false).unwrap();
        if version == BoundaryVersion::V2 {
            return;
        }

        // Single-line (unfolded) headers from older emitters remain accepted too.
        let flat = format!(
            "X-Bolt-Version: 1\nX-Bolt-Commit: blake3 {}\nX-Bolt-Tree: blake3 {}\nX-Bolt-Parent: blake3 {}\nX-Bolt-Parent: blake3 {}\n\n",
            to_hex(&p.commit_b3),
            to_hex(&p.tree_b3),
            to_hex(&p.parent_b3s[0]),
            to_hex(&p.parent_b3s[1]),
        );
        check_patch_headers(&p, &parse_patch_headers(&flat).unwrap(), false).unwrap();
    }

    #[test]
    fn patch_headers_v2_encoding_and_mixed_forms() {
        let v2 = sample_prov_in(BoundaryVersion::V2);
        let d = |b: u8| format!("b3:{}", b31(&[b; 32]));
        assert_eq!(
            format_patch_headers(&v2),
            format!("X-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\nX-Bolt-Parent: {}\nX-Bolt-Parent: {}\n", d(0x22), d(0x33), d(0x44), d(0x55))
        );
        // Folded v2 values unfold like v1 ones.
        let folded = format!("X-Bolt-Version: 2\nX-Bolt-Commit:\n {}\nX-Bolt-Tree: {}\n\n", d(0x22), d(0x33));
        let parsed = parse_patch_headers(&folded).unwrap();
        assert_eq!((parsed.version, parsed.commit_b3, parsed.tree_b3), (BoundaryVersion::V2, [0x22; 32], [0x33; 32]));

        let hex = |b: u8| format!("blake3 {}", to_hex(&[b; 32]));
        // The version header and every digest must agree on the form.
        for bad in [
            format!("X-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", hex(0x22), d(0x33)),
            format!("X-Bolt-Version: 1\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", d(0x22), d(0x33)),
            format!("X-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\nX-Bolt-Parent: {}\n\n", d(0x22), d(0x33), hex(0x44)),
            format!("X-Bolt-Version: 1\nX-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", d(0x22), d(0x33)),
            format!("X-Bolt-Version: 3\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", d(0x22), d(0x33)),
            format!("X-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", d(0x22).to_uppercase(), d(0x33)),
            // A digest of git-bolt 5.
            format!("X-Bolt-Version: 2\nX-Bolt-Commit: b3:{}\nX-Bolt-Tree: {}\n\n", git_bolt::base32::encode(&[0x22; 32], 0), d(0x33)),
        ] {
            assert!(parse_patch_headers(&bad).is_err(), "should reject:\n{bad}");
        }
        // A repeated identical version header is harmless.
        let twice = format!("X-Bolt-Version: 2\nX-Bolt-Version: 2\nX-Bolt-Commit: {}\nX-Bolt-Tree: {}\n\n", d(0x22), d(0x33));
        assert!(parse_patch_headers(&twice).is_ok());
    }

    #[test]
    fn release_meta_refuses_the_wrong_provenance() {
        let (v1, v2) = (sample_prov(), sample_prov_in(BoundaryVersion::V2));
        let other = VerifiedProvenance { commit_oid: GitOid::Sha1([0x12; 20]), ..v2.clone() };
        assert!(format_release_meta(&v1, &v2, "all").is_ok());
        for (legacy, current) in [(&v2, &v2), (&v1, &v1), (&v2, &v1), (&v1, &other)] {
            assert!(format_release_meta(legacy, current, "all").is_err());
        }
    }

    #[test]
    fn release_meta_adds_b3_keys_after_the_legacy_ones() {
        let p = sample_prov();
        let current = VerifiedProvenance { commit_b3: [0x44; 32], tree_b3: [0x55; 32], ..sample_prov_in(BoundaryVersion::V2) };
        let (c3, t3) = (format!("b3:{}", b31(&[0x44; 32])), format!("b3:{}", b31(&[0x55; 32])));
        let (c1, t1, oid) = ("22".repeat(32), "33".repeat(32), "11".repeat(20));
        assert_eq!(
            format_release_meta(&p, &current, "oci").unwrap(),
            format!(
                "# OCI / Docker / Podman image annotations (preserved by Docker Hub, GHCR, ECR, K8s)\n\
                 --annotation dev.servil.blake3.git-commit={c1}\n\
                 --annotation dev.servil.blake3.git-tree={t1}\n\
                 --annotation org.opencontainers.image.revision={oid}\n\
                 --annotation dev.servil.b3.git-commit={c3}\n\
                 --annotation dev.servil.b3.git-tree={t3}\n"
            )
        );
        assert_eq!(
            format_release_meta(&p, &current, "intoto").unwrap(),
            format!(
                "{{\n  \"digest\": {{\n    \"sha1\": \"{oid}\",\n    \"blake3\": \"{c1}\"\n  }},\n  \"bolt_tree_blake3\": \"{t1}\",\n  \"bolt_commit_b3\": \"{c3}\",\n  \"bolt_tree_b3\": \"{t3}\"\n}}\n"
            )
        );
        let toml_tail = format!(
            "git-commit-blake3 = \"{c1}\"\ngit-tree-blake3 = \"{t1}\"\ngit-commit-sha1 = \"{oid}\"\ngit-commit-b3 = \"{c3}\"\ngit-tree-b3 = \"{t3}\"\n"
        );
        assert!(format_release_meta(&p, &current, "cargo").unwrap().ends_with(&format!("[package.metadata.bolt]\n{toml_tail}")));
        assert!(format_release_meta(&p, &current, "pyproject").unwrap().ends_with(&format!("[tool.bolt]\n{toml_tail}")));
    }

    #[test]
    fn bound_tag_and_release_meta_formats() {
        let p = sample_prov();
        let current = sample_prov_in(BoundaryVersion::V2);
        let id = current.commit_b3;
        let tag = format_bound_tag("v1.2.3", &id).unwrap();
        assert_eq!(tag, format!("v1.2.3+b3-{}", b31(&id)));
        assert_eq!(Digest::in_name(&format!("refs/tags/{tag}")).unwrap(), Some(Digest::new(id)));
        assert!(format_bound_tag("v1+b3-aa", &id).is_err());
        assert!(format_bound_tag("v1.0.0+meta", &id).is_err());
        assert!(format_bound_tag("bad..name", &id).is_err());
        assert!(format_bound_tag("bad~1", &id).is_err());
        assert!(format_bound_tag("dir/.hidden", &id).is_err());
        assert!(format_bound_tag("foo.lock", &id).is_err());
        for fmt in ["all", "oci", "intoto", "cargo", "pyproject", "json"] {
            let s = format_release_meta(&p, &current, fmt).unwrap();
            assert!(s.contains(&"22".repeat(32)));
            assert!(s.contains(&"33".repeat(32)));
            assert!(s.contains(&format!("b3:{}", b31(&id))));
        }
        assert!(format_release_meta(&p, &current, "cargo").unwrap().contains("git-commit-sha1"));

        let commit_oid = GitOid::Sha256([0x66; 32]);
        let (p256, current256) = (VerifiedProvenance { commit_oid, ..p }, VerifiedProvenance { commit_oid, ..current });
        let cargo256 = format_release_meta(&p256, &current256, "cargo").unwrap();
        assert!(cargo256.contains("git-commit-sha256"));
        assert!(cargo256.contains(&"66".repeat(32)));
        let intoto256 = format_release_meta(&p256, &current256, "intoto").unwrap();
        assert!(intoto256.contains("\"sha256\": \""));
    }
}
