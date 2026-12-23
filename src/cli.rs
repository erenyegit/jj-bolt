//! `jj-bolt` CLI commands:
//! - Core: `enable`, `disable`, `fsck`, `check`, `id`, `log`, `coverage`, `policy`, `version`
//! - Cross-boundary smuggling: `forge-comment`, `verify-forge-comment`,
//!   `patch-headers`, `verify-patch-headers`, `tag-name`, `release-meta`.

use crate::VERSION;
use crate::boundaries::{
    BoundaryVersion, ExpectedProvenance, VerifiedProvenance, check_forge_comment, check_patch_headers, format_bound_tag, format_forge_comment,
    format_patch_headers, format_release_meta, parse_forge_comment, parse_patch_headers_bytes, upsert_forge_comment, verify_provenance, verify_tree_provenance,
};
use crate::refs::{MissingPolicy, Peeled, enforce_missing_policy};
use git_bolt::chain::{ChainErrorKind, Stamp, Verifier};
use git_bolt::digest::{self, B3Digest, Digest};
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hooks::{check_revision, describe};
use git_bolt::text::sanitize_for_tty;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Recommended 3-line `jj` `template-aliases` snippet highlighting `+b3-` (and
/// legacy `+blake3-`) pinned refs and `Bolt-*` trailers natively in `jj log`, `jjui`, and `lazyjj`.
pub const BOLT_BADGE_ALIAS: &str = r#"if(c.tags().any(|t| t.name().contains("+b3-") || t.name().contains("+blake3-")) || c.bookmarks().any(|b| b.name().contains("+b3-") || b.name().contains("+blake3-")) || c.remote_bookmarks().any(|b| b.name().contains("+b3-") || b.name().contains("+blake3-")) || c.trailers().any(|t| t.key().starts_with("Bolt-")), label("bookmark", "[bolt] "))"#;
pub const BOLT_LOG_TEMPLATE: &str = r#"bolt_badge(self) ++ builtin_log_compact(self)"#;

const USAGE: &str = "\
jj-bolt — transparent, zero-friction BLAKE3 integrity for Jujutsu (jj) (pre-1.0 experimental)

Core commands:
  jj-bolt enable [--user | --repo | --print | --config <path>] [--with-template]
                                                      configure jj to use jj-bolt-git (default: --user)
  jj-bolt disable [--user | --repo]                   remove jj-bolt config from jj (default: --user)
  jj-bolt fsck                                        verify BLAKE3 chains across all refs in jj's Git store
  jj-bolt check [<rev>] [--expect <52-crockford>] [--no-shallow]  verify a jj revset / Git rev
                                                      (--expect also takes b3:<52>, legacy <64-hex> / blake3:<64-hex>)
  jj-bolt id [<rev>]                                  print the verified BLAKE3 ID, same as `git bolt id` (default: @)
  jj-bolt log [-r <revset>]                           verify & show bolt-* status + BLAKE3 IDs beside jj log
  jj-bolt coverage [--verbose]                        report ref tips carrying BLAKE3 headers
  jj-bolt policy --missing ignore|warn|error [--local | --global]  set bolt.missing policy (default: --local)
  jj-bolt version

Cross-boundary smuggling commands:
  jj-bolt forge-comment [<rev>] [--upsert]            print (or upsert into stdin PR body) `<!-- bolt:v2 ... -->`
  jj-bolt verify-forge-comment [<rev>] [--tree-only] [--text <md>]  verify PR comment from stdin (or --text)
  jj-bolt patch-headers [<rev>]                       print RFC 5322 `X-Bolt-*` headers for email patches
  jj-bolt verify-patch-headers [<rev>] [--tree-only]  verify RFC 5322 `X-Bolt-*` patch headers from stdin
  jj-bolt tag-name <tag> [<rev>]                      print digest-bound `<tag>+b3-<52-crockford>`
  jj-bolt release-meta [<rev>] [--format all|oci|intoto|cargo|pyproject|json]  print container/attestation/package metadata
";

/// Main entry point for `jj-bolt`.
pub fn run_cli(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return Ok(0);
    }
    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("jj-bolt {VERSION} (pre-1.0 experimental; wire-compatible with git-bolt 6.x / b31)");
            Ok(0)
        }
        "enable" => cmd_enable(&args[1..]),
        "disable" => cmd_disable(&args[1..]),
        "fsck" => cmd_fsck(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "log" => cmd_log(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "forge-comment" => cmd_forge_comment(&args[1..]),
        "verify-forge-comment" => cmd_verify_forge_comment(&args[1..]),
        "patch-headers" => cmd_patch_headers(&args[1..]),
        "verify-patch-headers" => cmd_verify_patch_headers(&args[1..]),
        "tag-name" => cmd_tag_name(&args[1..]),
        "release-meta" => cmd_release_meta(&args[1..]),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

fn resolve_shim_path() -> String {
    let exe_name = if cfg!(windows) { "jj-bolt-git.exe" } else { "jj-bolt-git" };
    // Prefer the sibling binary next to `jj-bolt` itself, resolved to an absolute path,
    // so neither Windows CWD-first `CreateProcess` search nor PATH hijacking can divert it.
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            let abs = std::fs::canonicalize(&sibling).unwrap_or(sibling);
            return abs.to_string_lossy().into_owned();
        }
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                let abs = std::fs::canonicalize(&candidate).unwrap_or(candidate);
                return abs.to_string_lossy().into_owned();
            }
        }
    }
    exe_name.to_owned()
}

/// Configuration scope for `jj config` commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    User,
    Repo,
}

impl Scope {
    fn as_flag(self) -> &'static str {
        match self {
            Scope::User => "--user",
            Scope::Repo => "--repo",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::Repo => "repo",
        }
    }
}

/// Thin wrapper around invoking `jj` with `JJ_WORKSPACE_ROOT` propagation.
struct Jj;

impl Jj {
    /// Build a `jj` command honoring `JJ_WORKSPACE_ROOT` (exported by `jj -R <repo> bolt ...`, M9).
    fn command() -> Command {
        let mut cmd = Command::new("jj");
        if let Some(ws) = env::var_os("JJ_WORKSPACE_ROOT")
            && !ws.is_empty()
        {
            cmd.arg("-R").arg(ws);
        }
        cmd
    }

    fn run(args: &[&str]) -> Result<String, String> {
        let out = Self::command().args(args).output().map_err(|e| format!("failed to run jj: {e}"))?;
        if !out.status.success() {
            return Err(format!("jj {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
        }
        String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 output from jj".to_string())
    }

    /// Read the raw TOML value of `key` ONLY in `scope`, returning `None` if unset at that layer.
    fn config_get(scope: Scope, key: &str) -> Option<String> {
        let out = Self::command().args(["config", "list", scope.as_flag(), key]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8(out.stdout).ok()?;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=')
                && k.trim() == key
            {
                return Some(v.trim().to_owned());
            }
        }
        None
    }

    fn set_if_absent_managed(scope: Scope, key: &str, value: &str, sentinel: &str) -> Result<(), String> {
        if Self::config_get(scope, key).is_none() {
            Self::run(&["config", "set", scope.as_flag(), key, value])?;
            let _ = Self::run(&["config", "set", scope.as_flag(), sentinel, "true"]);
        }
        Ok(())
    }

    fn unset_if_managed(scope: Scope, key: &str, sentinel: &str) {
        if Self::config_get(scope, sentinel).is_some() {
            let _ = Self::run(&["config", "unset", scope.as_flag(), key]);
            let _ = Self::run(&["config", "unset", scope.as_flag(), sentinel]);
        }
    }

    fn git_root() -> Result<PathBuf, String> {
        let out = Self::command().args(["--ignore-working-copy", "git", "root"]).output();
        if let Ok(o) = out
            && o.status.success()
        {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
            if !s.is_empty() {
                return Ok(PathBuf::from(s));
            }
        }
        Err("not inside a Git-backed Jujutsu repository (`jj git root` failed)".into())
    }

    /// Resolve a `jj` revset (snapshotting the working copy so `@` reflects edits!)
    /// or fall back to a raw Git revision/refname.
    fn resolve_rev(rev: &str) -> Result<String, String> {
        let out = Self::command().args(["log", "-r", rev, "--no-graph", "-T", "commit_id ++ \"\\n\""]).output();
        if let Ok(o) = out
            && o.status.success()
        {
            let lines: Vec<&str> = std::str::from_utf8(&o.stdout).unwrap_or("").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            if lines.len() == 1 && matches!(lines[0].len(), 40 | 64) {
                return Ok(lines[0].to_owned());
            }
            if lines.len() > 1 {
                return Err(format!("revset {rev:?} resolved to {} commits; specify a single commit", lines.len()));
            }
        }
        Ok(rev.to_owned())
    }
}

fn unquote_toml_string(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        s.to_owned()
    }
}

fn set_optional_rev(slot: &mut Option<String>, arg: &str, usage: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(usage.to_owned());
    }
    *slot = Some(arg.to_owned());
    Ok(())
}

fn parse_optional_single_rev<'a>(args: &'a [String], usage: &str) -> Result<&'a str, String> {
    if args.len() > 1 {
        return Err(usage.to_owned());
    }
    Ok(args.first().map(String::as_str).unwrap_or("@"))
}

fn parse_disable_scope_and_preflight(args: &[String]) -> Result<Scope, String> {
    let mut scope = Scope::User;
    for a in args {
        match a.as_str() {
            "--user" | "--global" => scope = Scope::User,
            "--repo" | "--local" => scope = Scope::Repo,
            other => return Err(format!("unknown option for disable: {other} (expected --user or --repo)")),
        }
    }
    let _ = Jj::run(&["--version"])?;
    // L3: `--repo` outside a repository must fail clearly instead of reporting success.
    if scope == Scope::Repo {
        let _ = Jj::git_root()?;
    }
    Ok(scope)
}

#[derive(Debug, PartialEq, Eq)]
enum EnableTarget {
    Scope(Scope),
    Print,
    ConfigFile(PathBuf),
}

fn toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04X}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format the canonical `jj` TOML configuration snippet for `jj-bolt enable --print`
/// and `jj-bolt enable --config <PATH>` (safe for declarative / read-only Nix configs).
pub fn format_enable_toml(shim: &str, with_template: bool) -> String {
    let mut out = format!("[git]\nexecutable-path = {}\n\n[aliases]\nbolt = [\"util\", \"exec\", \"--\", \"jj-bolt\"]\n", toml_basic_string(shim));
    if with_template {
        out.push_str(&format!(
            "\n[template-aliases]\n'bolt_badge(c)' = {}\n\n[templates]\nlog = {}\n",
            toml_basic_string(BOLT_BADGE_ALIAS),
            toml_basic_string(BOLT_LOG_TEMPLATE),
        ));
    }
    out
}

fn parse_enable_args(args: &[String]) -> Result<(EnableTarget, bool), String> {
    let mut target: Option<EnableTarget> = None;
    let mut with_template = false;
    let mut i = 0usize;
    let set_target = |slot: &mut Option<EnableTarget>, val: EnableTarget| -> Result<(), String> {
        if slot.is_some() {
            return Err("enable: specify at most one of --user, --repo, --print, or --config <path>".into());
        }
        *slot = Some(val);
        Ok(())
    };
    while i < args.len() {
        match args[i].as_str() {
            "--user" | "--global" => set_target(&mut target, EnableTarget::Scope(Scope::User))?,
            "--repo" | "--local" => set_target(&mut target, EnableTarget::Scope(Scope::Repo))?,
            "--print" => set_target(&mut target, EnableTarget::Print)?,
            "--config" => {
                i += 1;
                let path = args.get(i).ok_or("enable: --config requires a file path")?;
                if path.is_empty() {
                    return Err("enable: --config requires a non-empty file path".into());
                }
                set_target(&mut target, EnableTarget::ConfigFile(PathBuf::from(path)))?;
            }
            "--with-template" => with_template = true,
            other => {
                return Err(format!("unknown option for enable: {other} (expected --user, --repo, --print, --config <path>, or --with-template)"));
            }
        }
        i += 1;
    }
    Ok((target.unwrap_or(EnableTarget::Scope(Scope::User)), with_template))
}

fn write_enable_config_file(path: &Path, content: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to write through symlink {}", path.display()));
        }
        if meta.is_dir() {
            return Err(format!("--config path {} is a directory, expected a TOML file", path.display()));
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("failed to create parent dir {}: {e}", parent.display()))?;
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("jj-bolt.toml");
    let pid = std::process::id();
    let mut tmp_path = None;
    for attempt in 0u32..32 {
        let candidate = parent.join(format!(".{base}.jj-bolt-tmp-{pid}-{attempt}"));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
                    let _ = fs::remove_file(&candidate);
                    return Err(format!("failed to write {}: {e}", path.display()));
                }
                tmp_path = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to create temp file beside {}: {e}", path.display())),
        }
    }
    let tmp = tmp_path.ok_or_else(|| format!("failed to allocate unique temp file beside {}", path.display()))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to move temp config into {}: {e}", path.display()));
    }
    Ok(())
}

fn cmd_enable(args: &[String]) -> Result<i32, String> {
    let (target, with_template) = parse_enable_args(args)?;
    let shim = resolve_shim_path();

    match target {
        EnableTarget::Print => {
            print!("{}", format_enable_toml(&shim, with_template));
            Ok(0)
        }
        EnableTarget::ConfigFile(path) => {
            let content = format_enable_toml(&shim, with_template);
            write_enable_config_file(&path, &content)?;
            let tmpl_note = if with_template { ", bolt_badge template included" } else { "" };
            println!("Wrote jj-bolt config to {} (git.executable-path = {shim:?}{tmpl_note}).", path.display());
            Ok(0)
        }
        EnableTarget::Scope(scope) => {
            let _ = Jj::run(&["--version"])?;
            // L3: `--repo` outside a repository must fail clearly instead of reporting success.
            if scope == Scope::Repo {
                let _ = Jj::git_root()?;
            }
            let sf = scope.as_flag();
            if let Some(prev_git) = Jj::config_get(scope, "git.executable-path") {
                let prev_unq = unquote_toml_string(&prev_git);
                if !prev_unq.is_empty() && prev_unq != "git" && !prev_unq.ends_with("jj-bolt-git") && !prev_unq.ends_with("jj-bolt-git.exe") {
                    let _ = Jj::run(&["config", "set", sf, "jj-bolt.saved-git-path", &prev_unq]);
                }
            }
            Jj::run(&["config", "set", sf, "git.executable-path", &shim])?;
            Jj::set_if_absent_managed(scope, "aliases.bolt", "[\"util\", \"exec\", \"--\", \"jj-bolt\"]", "jj-bolt.managed-alias")?;

            if with_template {
                Jj::set_if_absent_managed(scope, "template-aliases.'bolt_badge(c)'", BOLT_BADGE_ALIAS, "jj-bolt.managed-badge-alias")?;
                Jj::set_if_absent_managed(scope, "templates.log", BOLT_LOG_TEMPLATE, "jj-bolt.managed-log-template")?;
            }

            let tmpl_note = if with_template { ", bolt_badge template installed" } else { "" };
            println!("Enabled jj-bolt ({} jj config: git.executable-path = {shim:?}{tmpl_note}; no Git 2.56 required).", scope.label());
            Ok(0)
        }
    }
}

fn cmd_disable(args: &[String]) -> Result<i32, String> {
    let scope = parse_disable_scope_and_preflight(args)?;
    let sf = scope.as_flag();

    if let Some(saved_raw) = Jj::config_get(scope, "jj-bolt.saved-git-path") {
        let saved = unquote_toml_string(&saved_raw);
        Jj::run(&["config", "set", sf, "git.executable-path", &saved])?;
        let _ = Jj::run(&["config", "unset", sf, "jj-bolt.saved-git-path"]);
    } else if Jj::config_get(scope, "git.executable-path").is_some() {
        Jj::run(&["config", "unset", sf, "git.executable-path"])?;
    }

    Jj::unset_if_managed(scope, "aliases.bolt", "jj-bolt.managed-alias");
    Jj::unset_if_managed(scope, "templates.log", "jj-bolt.managed-log-template");
    Jj::unset_if_managed(scope, "template-aliases.'bolt_badge(c)'", "jj-bolt.managed-badge-alias");

    println!("Disabled jj-bolt ({} jj config cleaned).", scope.label());
    Ok(0)
}

/// True for local `jj` / Git operational refs (`refs/jj/keep/*`, non-bare `refs/heads/*`,
/// `refs/stash`, `refs/notes/*`) that are plain by design under `jj` and exempt from
/// `bolt.missing = error` while STILL verified fail-closed for tampering and `+b3-` / `+blake3-` pins (M8).
fn is_local_jj_ref(is_bare: bool, refname: &str) -> bool {
    refname.starts_with("refs/jj/keep/")
        || (!is_bare && (refname == "HEAD" || refname == "refs/stash" || refname.starts_with("refs/heads/") || refname.starts_with("refs/notes/")))
}

fn is_bare(repo: &GitRepo) -> Result<bool, String> {
    let out = repo.run_output(["rev-parse", "--is-bare-repository"])?;
    match out.stdout.trim_ascii_end() {
        b"true" if out.status.success() => Ok(true),
        b"false" if out.status.success() => Ok(false),
        _ => Err(format!("git rev-parse --is-bare-repository failed: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

/// Shared verified-ref scan for `fsck` and `coverage`: one `Verifier` for all refs, so that no commit is hashed twice.
fn walk_verified_refs(
    repo: &mut GitRepo,
    skip_jj_keep: bool,
    enforce_pins: bool,
    mut visit: impl FnMut(&Peeled, Stamp) -> Result<(), String>,
) -> Result<(), String> {
    let peel = if enforce_pins { Peeled::new } else { Peeled::without_statements };
    let mut peeled = Vec::new();
    for (refname, oid) in repo.refs(None)? {
        if !(skip_jj_keep && refname.starts_with("refs/jj/keep/")) {
            peeled.push(peel(repo, &refname, &oid)?);
        }
    }
    let mut verifier = Verifier::new(repo, true);
    for peeled in &peeled {
        if let Some(verified) = peeled.verify(&mut verifier)? {
            visit(peeled, verified.stamp)?;
        }
    }
    Ok(())
}

/// Provenance in the digest family of `version`: full, or only the tree (no parent walk). Enforces an
/// optional `+b3-` or legacy `+blake3-` pin carried in the revision argument, and since such a pin is
/// about the whole history, the provenance is a full one then.
fn load_provenance(rev: &str, version: BoundaryVersion, tree_only: bool) -> Result<VerifiedProvenance, String> {
    let pinned = extract_pin_from_jj_rev_arg(rev)?;
    let resolved = Jj::resolve_rev(rev)?;
    let mut repo = GitRepo::open(Some(&Jj::git_root()?))?;
    if let Some(tag) = named_tag(&mut repo, rev, &resolved)? {
        tag.check(&mut Verifier::new(&mut repo, true), if tree_only { digest::Scope::Tree } else { digest::Scope::Commit })?;
    }
    if tree_only && pinned.is_none() {
        verify_tree_provenance(&mut repo, &resolved, version)
    } else {
        verify_provenance(&mut repo, &resolved, version, pinned).map_err(|e| format!("{}: {e}", sanitize_for_tty(rev)))
    }
}

fn cmd_fsck(args: &[String]) -> Result<i32, String> {
    if !args.is_empty() {
        return Err("usage: jj-bolt fsck".into());
    }
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let is_bare = is_bare(&repo)?;
    let policy = MissingPolicy::of(&repo).map_err(|e| e.to_string())?;
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    walk_verified_refs(&mut repo, false, true, |peeled, stamp| {
        checked += 1;
        carrying_tips += usize::from(stamp == Stamp::Verified);
        if !peeled.pinned
            && !is_local_jj_ref(is_bare, &peeled.refname)
            && let Some(warning) = enforce_missing_policy(policy, &peeled.refname, stamp)?
        {
            eprintln!("jj-bolt: warning: {warning}");
        }
        Ok(())
    })?;
    println!("jj-bolt fsck: {checked} ref(s) verified cleanly ({carrying_tips} carrying BLAKE3 headers).");
    Ok(0)
}

fn cmd_id(args: &[String]) -> Result<i32, String> {
    const USAGE: &str = "usage: jj-bolt id [<rev>]";
    let mut rev: Option<String> = None;
    for a in args {
        match a.as_str() {
            other if other.starts_with('-') => return Err(format!("unknown option for id: {other}")),
            other => set_optional_rev(&mut rev, other, USAGE)?,
        }
    }
    println!("{}", Digest::new(load_verified_id(rev.as_deref().unwrap_or("@"))?).text());
    Ok(0)
}

/// Verified `b31` commit ID, the same value `git bolt id` prints, enforcing an
/// optional `+b3-` or legacy `+blake3-` pin carried in the revision argument.
///
/// It leaves out the `bolt-links` header that `jj-bolt-git` adds on push, so a local
/// unstamped commit and the stamped commit the remote receives share one ID.
fn load_verified_id(rev: &str) -> Result<B3Digest, String> {
    let (id, _) = check_jj_rev(rev, Vec::new(), true)?;
    id.ok_or_else(|| {
        format!("{} has no ID here, because a part of its history is missing (shallow clone); `git fetch --unshallow` gets it", sanitize_for_tty(rev))
    })
}

/// The tag, if `rev` is the name of one (`<tag>`, `<tag>@<remote>`, or a name as Git takes it) and not
/// any other revset. What its tag objects state about the commit is lost once only the ID of that
/// commit is left. `resolved` is what [`Jj::resolve_rev`] returned.
fn named_tag(repo: &mut GitRepo, rev: &str, resolved: &str) -> Result<Option<Peeled>, String> {
    let quoted = |quote| rev.contains(quote).then(|| rev.replace(quote, ""));
    let names: Vec<String> = [Some(rev.to_owned()), quoted('"'), quoted('\'')].into_iter().flatten().collect();
    let is_named = |refname: &str| {
        let Some((remote, tag)) = refname.strip_prefix("refs/jj/remote-tags/").and_then(|rest| rest.split_once('/')) else {
            return refname.strip_prefix("refs/tags/").is_some_and(|tag| names.iter().any(|name| name == tag));
        };
        // Without a Git repository beside it, `jj` keeps a tag only here.
        names.iter().any(|name| name == tag || name.strip_prefix(tag).and_then(|rest| rest.strip_prefix('@')) == Some(remote))
    };
    let mut refs = repo.refs(Some("refs/tags"))?;
    refs.extend(repo.refs(Some("refs/jj/remote-tags"))?);
    refs.retain(|(refname, _)| is_named(refname));
    // `jj` does not know the name, so Git has to.
    if resolved == rev
        && let Some(refname) = repo.resolve_full_refname(rev)?
    {
        let oid = repo.rev_parse(&refname)?;
        refs.push((refname, oid));
    }
    if refs.is_empty() {
        return Ok(None);
    }
    let commit = repo.rev_parse(&format!("{resolved}^{{commit}}"))?;
    for (refname, oid) in refs {
        // A bookmark can have the same name.
        if Peeled::without_statements(repo, &refname, &oid)?.oid == commit {
            return Peeled::new(repo, &refname, &oid).map(Some);
        }
    }
    Ok(None)
}

/// Verifies the commit that `rev` leads to, and compares it with the `expected` digests and with
/// what the name and the tag objects of `rev` state. Returns its ID and what `git bolt check` says.
fn check_jj_rev(rev: &str, mut expected: Vec<Digest>, allow_shallow: bool) -> Result<(Option<B3Digest>, String), String> {
    // M7: extract a `+b3-`/`+blake3-` pin from bookmark/tag name BEFORE revset resolution turns it into a raw OID.
    let pinned = extract_pin_from_jj_rev_arg(rev)?;
    let resolved = Jj::resolve_rev(rev)?;
    let mut repo = GitRepo::open(Some(&Jj::git_root()?))?;
    let start = named_tag(&mut repo, rev, &resolved)?.map_or(resolved, |tag| tag.refname);
    // `git-bolt` compares the digest in the name of a ref itself, but for a symbolic one it takes the name that this leads to.
    if repo.resolve_full_refname(&start)?.as_ref() != Some(&start) {
        expected.extend(pinned);
    }
    // Every digest is compared with the commit, so two that differ cannot both pass.
    let checked = check_revision(&mut repo, &start, &expected, allow_shallow).map_err(|e| e.to_string())?;
    Ok((checked.report.verified.digest, describe(rev, &checked)))
}

/// Extract an optional `+b3-<52-crockford>` (or legacy `+blake3-<64-hex>`) pin
/// from a `jj` bookmark/tag name (stripping trailing `@<remote>` if present, M7).
fn extract_pin_from_jj_rev_arg(rev: &str) -> Result<Option<Digest>, String> {
    // Strip a trailing JJ `@remote` suffix (e.g., `main+b3-<52-crockford>@origin`),
    // without truncating names that contain `@` before the pin (e.g., `topic@x+b3-<52-crockford>`).
    let candidate = match rev.rsplit_once('@') {
        Some((lhs, rhs)) if !rhs.is_empty() && !rhs.contains("+b3-") && !rhs.contains("+blake3-") => lhs,
        _ => rev,
    };
    Digest::in_name(candidate)
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut expected: Vec<Digest> = Vec::new();
    let mut no_shallow = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--expect" => {
                i += 1;
                let raw = args.get(i).ok_or("--expect requires a 52-char lowercase Crockford Base32 (or read-only legacy 64-hex) BLAKE3 digest")?;
                // Same grammar as `git bolt check --expect`: with `b3:` or `blake3:`, or only what follows that.
                let digest = match raw.len() {
                    _ if raw.contains(':') => raw.parse(),
                    64 => Digest::from_hex(raw),
                    _ => Digest::from_b3(raw),
                };
                expected.push(digest.map_err(|e| format!("--expect: {e}"))?);
            }
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(format!("unknown option for check: {other}")),
            other => set_optional_rev(&mut rev, other, "usage: jj-bolt check [<rev>] [--expect <52-crockford>] [--no-shallow]")?,
        }
        i += 1;
    }
    let rev_s = rev.as_deref().unwrap_or("@");
    println!("{}", check_jj_rev(rev_s, expected, !no_shallow)?.1);
    Ok(0)
}

/// Display `jj` commits alongside their verified invisible `bolt-links` status and short BLAKE3 IDs.
fn cmd_log(args: &[String]) -> Result<i32, String> {
    let mut revset = "ancestors(@, 10) | bookmarks()".to_owned();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-r" | "--revisions" => {
                i += 1;
                revset = args.get(i).ok_or("-r requires a revset")?.clone();
            }
            other => return Err(format!("unknown option for log: {other} (expected -r <revset>)")),
        }
        i += 1;
    }
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;

    let tmpl = r#"commit_id ++ "\t" ++ change_id.short(8) ++ "\t" ++ bookmarks ++ "\t" ++ description.first_line() ++ "\n""#;
    let out = Jj::run(&["log", "-r", &revset, "--no-graph", "-T", tmpl])?;

    let (object_format, mut verifier) = (repo.object_format, Verifier::new(&mut repo, true));
    let mut had_tamper = false;
    for line in out.lines() {
        let mut parts = line.splitn(4, '\t');
        let Some(cid_s) = parts.next() else {
            continue;
        };
        let chg_s = parts.next().unwrap_or("");
        let bm_s = parts.next().unwrap_or("");
        let desc_s = parts.next().unwrap_or("");
        if cid_s.len() == object_format.hex_len() && cid_s.bytes().all(|b| b == b'0') {
            continue;
        }
        let Ok(oid) = GitOid::from_hex(cid_s, object_format) else {
            continue;
        };
        let (badge, b3_short) = match verifier.commit(&oid) {
            Ok(verified) => {
                let badge = match verified.stamp {
                    Stamp::Verified => "bolt",
                    Stamp::Partial => "part",
                    Stamp::None | Stamp::Copied => "plain",
                };
                (badge, verified.digest.map_or_else(|| "????????????".to_owned(), |digest| Digest::new(digest).text()[..12].to_owned()))
            }
            Err(e) => {
                had_tamper = true;
                match e.kind {
                    ChainErrorKind::Missing | ChainErrorKind::Shallow | ChainErrorKind::Failed => ("INCOM", "INCOMPLETE  ".to_owned()),
                    _ => ("FAIL", "MISMATCH    ".to_owned()),
                }
            }
        };
        let bm_part = if bm_s.is_empty() { String::new() } else { format!(" [{bm_s}]") };
        println!("[{badge:5}] {chg_s} {} b3:{b3_short}{bm_part} {}", &cid_s[..8], sanitize_for_tty(desc_s));
    }
    Ok(if had_tamper { 1 } else { 0 })
}

fn cmd_coverage(args: &[String]) -> Result<i32, String> {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other}")),
        }
    }
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let policy = MissingPolicy::of(&repo).map_err(|e| e.to_string())?;
    let mut carrying = 0usize;
    let mut plain_tips = Vec::new();
    let mut total_commit_refs = 0usize;

    // L7: exclude internal jj GC-keep pins from ref-tip coverage ratios.
    walk_verified_refs(&mut repo, true, false, |peeled, stamp| {
        total_commit_refs += 1;
        if stamp == Stamp::Verified {
            carrying += 1;
        } else {
            plain_tips.push(sanitize_for_tty(&peeled.refname));
        }
        Ok(())
    })?;

    println!("jj-bolt coverage (policy: bolt.missing={}): {carrying}/{total_commit_refs} ref tips carry BLAKE3 headers.", policy.as_str());
    let limit = if verbose { plain_tips.len() } else { plain_tips.len().min(10) };
    for r in &plain_tips[..limit] {
        println!("  plain tip: {r}");
    }
    if plain_tips.len() > limit {
        println!("  ... and {} more (pass --verbose to list all)", plain_tips.len() - limit);
    }
    Ok(0)
}

fn cmd_policy(args: &[String]) -> Result<i32, String> {
    let mut scope: Option<Scope> = None;
    let mut missing: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--global" | "--user" => {
                if scope == Some(Scope::Repo) {
                    return Err("cannot pass both --global and --local".into());
                }
                scope = Some(Scope::User);
            }
            "--local" | "--repo" => {
                if scope == Some(Scope::User) {
                    return Err("cannot pass both --global and --local".into());
                }
                scope = Some(Scope::Repo);
            }
            "--missing" => {
                i += 1;
                let v = args.get(i).ok_or("--missing requires ignore|warn|error")?;
                missing = Some(v.clone());
            }
            other => return Err(format!("unknown option for policy: {other}")),
        }
        i += 1;
    }
    let scope = scope.unwrap_or(Scope::Repo);
    let pol = missing.ok_or("usage: jj-bolt policy --missing ignore|warn|error [--local | --global]")?;
    let parsed_pol: MissingPolicy = pol.parse()?;
    let mut cmd = Command::new(crate::shim::resolve_real_git()?);
    if scope == Scope::Repo {
        cmd.arg("--git-dir").arg(Jj::git_root()?);
    }
    let layer = if scope == Scope::User { "--global" } else { "--local" };
    let out = cmd.args(["config", layer, "--replace-all", "bolt.missing", parsed_pol.as_str()]).output().map_err(|e| format!("git config failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("git config failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    println!("Set bolt.missing = {pol} ({}).", if scope == Scope::User { "global" } else { "repo" });
    Ok(0)
}

fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    io::stdin().take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("read stdin: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("stdin exceeds {limit}-byte limit"));
    }
    Ok(bytes)
}

fn read_stdin_bounded(max_bytes: usize) -> Result<String, String> {
    String::from_utf8(read_bounded_stdin(max_bytes)?).map_err(|_| "stdin is not valid UTF-8".to_string())
}

fn cmd_forge_comment(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut upsert = false;
    for a in args {
        match a.as_str() {
            "--upsert" => upsert = true,
            other if other.starts_with('-') => return Err(format!("unknown option for forge-comment: {other}")),
            other => set_optional_rev(&mut rev, other, "usage: jj-bolt forge-comment [<rev>] [--upsert]")?,
        }
    }
    let prov = load_provenance(rev.as_deref().unwrap_or("@"), BoundaryVersion::V2, false)?;
    if upsert {
        let body = read_stdin_bounded(4 * 1024 * 1024)?;
        print!("{}", upsert_forge_comment(&body, &prov)?);
    } else {
        println!("{}", format_forge_comment(&prov));
    }
    Ok(0)
}

fn cmd_verify_boundary(
    args: &[String],
    cmd_name: &str,
    label: fn(BoundaryVersion) -> &'static str,
    allow_text_flag: bool,
    parse: fn(&[u8]) -> Result<ExpectedProvenance, String>,
    check: fn(&VerifiedProvenance, &ExpectedProvenance, bool) -> Result<(), String>,
) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut tree_only = false;
    let mut text: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--tree-only" => tree_only = true,
            "--text" if allow_text_flag => {
                i += 1;
                text = Some(args.get(i).ok_or("--text requires Markdown text")?.clone());
            }
            other if other.starts_with('-') => return Err(format!("unknown option for {cmd_name}: {other}")),
            other => {
                let text_hint = if allow_text_flag { " [--text <md>]" } else { "" };
                set_optional_rev(&mut rev, other, &format!("usage: jj-bolt {cmd_name} [<rev>] [--tree-only]{text_hint}"))?;
            }
        }
        i += 1;
    }
    let input = match text {
        Some(t) => t.into_bytes(),
        None => read_bounded_stdin(4 * 1024 * 1024)?,
    };
    let expected = parse(&input)?;
    let rev_s = rev.as_deref().unwrap_or("@");
    let actual = load_provenance(rev_s, expected.version, tree_only)?;
    check(&actual, &expected, tree_only)?;
    println!(
        "OK {} ({} {} verified: tree={})",
        sanitize_for_tty(rev_s),
        label(expected.version),
        if tree_only { "tree-only" } else { "commit+tree+parents" },
        actual.version.display(&actual.tree_b3)
    );
    Ok(0)
}

fn parse_forge_comment_input(bytes: &[u8]) -> Result<ExpectedProvenance, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "stdin is not valid UTF-8".to_string())?;
    parse_forge_comment(text)
}

fn cmd_verify_forge_comment(args: &[String]) -> Result<i32, String> {
    cmd_verify_boundary(args, "verify-forge-comment", BoundaryVersion::forge_tag, true, parse_forge_comment_input, check_forge_comment)
}

fn cmd_patch_headers(args: &[String]) -> Result<i32, String> {
    let rev = parse_optional_single_rev(args, "usage: jj-bolt patch-headers [<rev>]")?;
    let prov = load_provenance(rev, BoundaryVersion::V2, false)?;
    print!("{}", format_patch_headers(&prov));
    Ok(0)
}

fn cmd_verify_patch_headers(args: &[String]) -> Result<i32, String> {
    cmd_verify_boundary(args, "verify-patch-headers", |_| "X-Bolt-*", false, parse_patch_headers_bytes, check_patch_headers)
}

fn cmd_tag_name(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || args.len() > 2 {
        return Err("usage: jj-bolt tag-name <tag> [<rev>]".into());
    }
    let id = load_verified_id(args.get(1).map(String::as_str).unwrap_or("@"))?;
    println!("{}", format_bound_tag(&args[0], &id)?);
    Ok(0)
}

fn cmd_release_meta(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut fmt = "all".to_owned();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                fmt = args.get(i).ok_or("--format requires all|oci|intoto|cargo|pyproject|json")?.clone();
            }
            other if other.starts_with('-') => return Err(format!("unknown option for release-meta: {other}")),
            other => set_optional_rev(&mut rev, other, "usage: jj-bolt release-meta [<rev>] [--format all|oci|intoto|cargo|pyproject|json]")?,
        }
        i += 1;
    }
    let rev_s = rev.as_deref().unwrap_or("@");
    let current = load_provenance(rev_s, BoundaryVersion::V2, false)?;
    // By its ID, so that both are about one commit even if `rev` moves meanwhile.
    let legacy = load_provenance(&current.commit_oid.to_hex(), BoundaryVersion::V1, false)?;
    print!("{}", format_release_meta(&legacy, &current, &fmt)?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_pin_handles_remote_suffix_and_at_in_bookmark_name() {
        let hex = "ab".repeat(32);
        let legacy = Some(Digest::from_hex(&hex).unwrap());
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("main+blake3-{hex}@origin")).unwrap(), legacy);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+blake3-{hex}")).unwrap(), legacy);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+blake3-{hex}@origin")).unwrap(), legacy);
        let current = Some(Digest::new([0xab; 32]));
        let b3 = Digest::new([0xab; 32]).text();
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("main+b3-{b3}@origin")).unwrap(), current);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+b3-{b3}")).unwrap(), current);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+b3-{b3}@origin")).unwrap(), current);
        assert_eq!(extract_pin_from_jj_rev_arg("main@origin").unwrap(), None);
    }

    #[test]
    fn format_enable_toml_escapes_and_handles_template_flag() {
        let plain = format_enable_toml(r#"/nix/store/abc-"1"/bin/jj-bolt-git"#, false);
        assert!(plain.contains(r#"executable-path = "/nix/store/abc-\"1\"/bin/jj-bolt-git""#));
        assert!(plain.contains(r#"bolt = ["util", "exec", "--", "jj-bolt"]"#));
        assert!(!plain.contains("[templates]"));

        let with_t = format_enable_toml("jj-bolt-git", true);
        assert!(with_t.contains("[template-aliases]"));
        assert!(with_t.contains(&toml_basic_string(BOLT_BADGE_ALIAS)));
        assert!(with_t.contains(&toml_basic_string(BOLT_LOG_TEMPLATE)));
    }

    #[test]
    fn parse_enable_args_enforces_mutually_exclusive_targets() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_enable_args(&s(&[])).unwrap(), (EnableTarget::Scope(Scope::User), false));
        assert_eq!(parse_enable_args(&s(&["--print", "--with-template"])).unwrap(), (EnableTarget::Print, true));
        assert_eq!(parse_enable_args(&s(&["--config", "/tmp/jj-bolt.toml"])).unwrap(), (EnableTarget::ConfigFile(PathBuf::from("/tmp/jj-bolt.toml")), false));
        assert!(parse_enable_args(&s(&["--print", "--repo"])).is_err());
        assert!(parse_enable_args(&s(&["--print", "--config", "/tmp/a.toml"])).is_err());
        assert!(parse_enable_args(&s(&["--config"])).is_err());
        assert!(parse_enable_args(&s(&["--config", ""])).is_err());
        assert!(parse_enable_args(&s(&["--bogus"])).is_err());
    }

    #[test]
    fn write_enable_config_file_writes_atomically_and_rejects_symlinks() {
        let dir = env::temp_dir().join(format!("jj-bolt-cli-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("conf.d/jj-bolt.toml");
        let body = format_enable_toml("jj-bolt-git", true);
        write_enable_config_file(&target, &body).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), body);

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = write_enable_config_file(&link, &body).unwrap_err();
            assert!(err.contains("symlink"), "unexpected error: {err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
