//! What a ref leads to, and every digest that is stated about it on the way there: in its name
//! (`+b3-`, legacy `+blake3-`) or in a tag object (`Bolt-Tree:`, `Bolt-Commit:`), by the rules of
//! `git-bolt`'s `SPEC.md §5`.
//!
//! `git-bolt` offers these rules only for one revision at a time. A fetch or an `fsck` has many refs
//! over one history, so they are followed here and share one [`Verifier`], which does all the hashing.

use git_bolt::canonical::split_header_body;
use git_bolt::chain::{ChainError, Stamp, Verified, Verifier};
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::{GitOid, GitRepo, ObjKind, parse_tag_target};
pub use git_bolt::refs::MissingPolicy;
use git_bolt::tag::read_tag_object;
use git_bolt::text::sanitize_for_tty;

/// The longest chain of tag objects that is followed (`SPEC.md §5.3`).
const MAX_TAGS: usize = 64;

/// A ref, followed to the object at its end.
pub(crate) struct Peeled {
    pub(crate) refname: String,
    kind: ObjKind,
    /// The commit at the end, or one made for the directory or file that is there.
    pub(crate) oid: GitOid,
    /// Where each digest is stated, and what it is about.
    stated: Vec<(&'static str, Scope, Digest)>,
    /// Whether the name of the ref states one.
    pub(crate) pinned: bool,
}

/// Follows any tag objects to what they are on, and shows each of them to `on_tag`.
fn follow_tags(repo: &mut GitRepo, oid: &GitOid, mut on_tag: impl FnMut(&[u8])) -> Result<(ObjKind, GitOid), String> {
    let mut oid = *oid;
    let (mut kind, _) = repo.object_info(&oid)?;
    for _ in 0..=MAX_TAGS {
        if kind != ObjKind::Tag {
            return Ok((kind, oid));
        }
        let (_, raw) = repo.read_object(&oid)?;
        let (target, stated_kind) = parse_tag_target(&raw, repo.object_format)?;
        on_tag(&raw);
        (kind, _) = repo.object_info(&target)?;
        if kind != stated_kind {
            return Err(format!("tag {} says that {} is a {}, but it is a {}", oid.to_hex(), target.to_hex(), stated_kind.as_str(), kind.as_str()));
        }
        oid = target;
    }
    Err(format!("it leads through more than {MAX_TAGS} tags"))
}

/// The name of the tag, if this is the ref of one: under `refs/tags/`, or where `jj` keeps the tags
/// of a remote.
fn tag_name(refname: &str) -> Option<&str> {
    let remote_tag = || refname.strip_prefix("refs/jj/remote-tags/")?.split_once('/').map(|(_remote, name)| name);
    refname.strip_prefix("refs/tags/").or_else(remote_tag)
}

/// Whether the message of a tag object states a digest, or tries to, no matter what is above it.
fn states_digest(raw: &[u8]) -> bool {
    let message = split_header_body(raw).1.unwrap_or_default();
    read_tag_object(&[b"tag any\n\n", message].concat()).map_or(true, |tag| tag.files.is_some() || tag.commit.is_some())
}

/// Follows a ref to its end. If that is a directory or a file, returns a commit that has it: `git-bolt`
/// hashes these only as a part of one. No ref leads to this commit, and it is the same each time.
fn follow(repo: &mut GitRepo, oid: &GitOid, on_tag: impl FnMut(&[u8])) -> Result<(ObjKind, GitOid), String> {
    let (kind, oid) = follow_tags(repo, oid, on_tag)?;
    let tree = match kind {
        ObjKind::Blob => repo.write_object(ObjKind::Tree, &[b"100644 file\0", oid.as_bytes()].concat())?,
        ObjKind::Tree => oid,
        ObjKind::Commit | ObjKind::Tag => return Ok((kind, oid)),
    };
    let commit = format!("tree {}\nauthor jj-bolt <> 0 +0000\ncommitter jj-bolt <> 0 +0000\n\n", tree.to_hex());
    Ok((kind, repo.write_object(ObjKind::Commit, commit.as_bytes())?))
}

impl Peeled {
    /// Follows a ref without looking at what is stated about it.
    pub(crate) fn without_statements(repo: &mut GitRepo, refname: &str, oid: &GitOid) -> Result<Self, String> {
        let (kind, oid) = follow(repo, oid, |_| ()).map_err(|why| blame(refname, &why))?;
        Ok(Self { refname: refname.to_owned(), kind, oid, stated: Vec::new(), pinned: false })
    }

    /// Follows a ref and collects what is stated about it. That has to be well formed and about a
    /// commit, and then the tag object that the ref leads to has to have the name of the ref, so
    /// that nobody can present one release as another.
    pub(crate) fn new(repo: &mut GitRepo, refname: &str, oid: &GitOid) -> Result<Self, String> {
        let blame = |why: String| blame(refname, &why);
        let in_name = Digest::in_name(refname).map_err(blame)?;
        let mut tags = Vec::new();
        let (kind, oid) = follow(repo, oid, |raw| tags.push((states_digest(raw), read_tag_object(raw)))).map_err(blame)?;

        let is_stated = in_name.is_some() || tags.iter().any(|(states_digest, _)| *states_digest);
        let mut stated: Vec<_> = in_name.map(|digest| ("the digest in its name", Scope::Commit, digest)).into_iter().collect();
        for (depth, (states_digest, tag)) in tags.into_iter().enumerate() {
            if !states_digest && !(depth == 0 && is_stated) {
                continue;
            }
            let tag = tag.map_err(blame)?;
            if depth == 0 && tag_name(refname).is_some_and(|name| name != tag.inner_name) {
                return Err(blame(format!("tag rename mismatch: the tag object names {:?}", sanitize_for_tty(&tag.inner_name))));
            }
            stated.extend(tag.files.map(|digest| ("its `Bolt-Tree:` line", Scope::Tree, digest)));
            stated.extend(tag.commit.map(|digest| ("its `Bolt-Commit:` line", Scope::Commit, digest)));
        }
        if is_stated && kind != ObjKind::Commit {
            return Err(blame(format!("it states the digest of a commit, but leads to a {}", kind.as_str())));
        }
        Ok(Self { refname: refname.to_owned(), kind, oid, stated, pinned: in_name.is_some() })
    }

    /// Compares everything that is stated with the commit, or only what is stated about its files.
    pub(crate) fn check(&self, verifier: &mut Verifier<'_>, up_to: Scope) -> Result<(), String> {
        self.stated.iter().filter(|(_, scope, _)| *scope <= up_to).try_for_each(|&(place, scope, digest)| {
            verifier.check(&self.oid, scope, digest).map_err(|e: ChainError| blame(&self.refname, &format!("{place}: {}", e.message)))
        })
    }

    /// Verifies the commit with its whole history and everything that is stated about it. `None` if
    /// the ref leads to a directory or a file: nothing is stated about these, but they have to be such
    /// that they can have a digest.
    pub(crate) fn verify(&self, verifier: &mut Verifier<'_>) -> Result<Option<Verified>, String> {
        if self.kind != ObjKind::Commit {
            return verifier.digest(&self.oid, Scope::Tree, Format::B31).map(|_| None).map_err(|e| blame(&self.refname, &e.message));
        }
        let verified = verifier.commit(&self.oid).map_err(|e| blame(&self.refname, &e.message))?;
        self.check(verifier, Scope::Commit)?;
        Ok(Some(verified))
    }
}

fn blame(refname: &str, why: &str) -> String {
    format!("ref {}: {why}", sanitize_for_tty(refname))
}

/// Applies `bolt.missing` to a ref whose commit has this stamp: the warning under `warn`, or an error
/// under `error`.
pub(crate) fn enforce_missing_policy(policy: MissingPolicy, refname: &str, stamp: Stamp) -> Result<Option<String>, String> {
    let why = match stamp {
        Stamp::Verified => return Ok(None),
        Stamp::Partial => "has a stamp that covers history which is missing here",
        Stamp::Copied => "has a stamp that was made for another commit",
        Stamp::None => "has no stamp",
    };
    let message = format!("the commit of ref {} {why}", sanitize_for_tty(refname));
    match policy {
        MissingPolicy::Ignore => Ok(None),
        MissingPolicy::Warn => Ok(Some(message)),
        MissingPolicy::Error => Err(format!("{message} (bolt.missing=error)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_names_are_found_where_git_and_jj_keep_tags() {
        assert_eq!(tag_name("refs/tags/v1.0"), Some("v1.0"));
        assert_eq!(tag_name("refs/tags/release/v1.0"), Some("release/v1.0"));
        assert_eq!(tag_name("refs/jj/remote-tags/origin/release/v1.0"), Some("release/v1.0"));
        assert_eq!(tag_name("refs/jj/remote-bookmarks/origin/v1.0"), None);
        assert_eq!(tag_name("refs/heads/v1.0"), None);
    }

    #[test]
    fn missing_policy_says_what_is_missing() {
        let enforce = |policy, stamp| enforce_missing_policy(policy, "refs/x\u{1b}", stamp);
        for policy in [MissingPolicy::Ignore, MissingPolicy::Warn, MissingPolicy::Error] {
            assert_eq!(enforce(policy, Stamp::Verified), Ok(None));
        }
        for stamp in [Stamp::None, Stamp::Copied, Stamp::Partial] {
            assert_eq!(enforce(MissingPolicy::Ignore, stamp), Ok(None));
            let warning = enforce(MissingPolicy::Warn, stamp).unwrap().unwrap();
            assert!(warning.starts_with("the commit of ref refs/x? has "), "{warning}");
            assert_eq!(enforce(MissingPolicy::Error, stamp), Err(format!("{warning} (bolt.missing=error)")));
        }
    }
}
