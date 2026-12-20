//! `jj-bolt` CLI commands:
//! - Core: `enable`, `disable`, `fsck`, `check`, `id`, `log`, `coverage`, `policy`, `version`
//! - Cross-boundary smuggling: `forge-comment`, `verify-forge-comment`,
//!   `patch-headers`, `verify-patch-headers`, `tag-name`, `release-meta`.

use crate::VERSION;
use crate::boundaries::{
    BoundaryVersion, check_forge_comment, check_patch_headers, format_bound_tag, format_forge_comment, format_patch_headers, format_release_meta,
    parse_forge_comment, parse_patch_headers_bytes, upsert_forge_comment, verify_provenance, verify_provenance_h3, verify_tree_provenance,
    verify_tree_provenance_h3,
};
use crate::shim::{MissingPolicy, enforce_missing_policy, load_missing_policy, verify_single_ref};
use git_bolt::canonical::{ContextKeys, H3Digest, sanitize_for_tty};
use git_bolt::chain::{ChainErrorKind, VerifySession, peel_to_commit_oid, verify_commit_chain_in_session_oid};
use git_bolt::chain::{compute_commit_tree_v3_oid, verify_commit_v3_oid};
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hex::{CommitDigestPin, agree, decode_lower_hex, extract_digest_pin_from_refname, to_hex};
use git_bolt::hooks::{format_inspection_human, inspect_revision_links, read_bounded_stdin, set_missing_policy};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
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
            println!("jj-bolt {VERSION} (pre-1.0 experimental; wire-compatible with git-bolt 5.x / git-bolt-blake3-v3)");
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

/// Shared verified-ref scan for `fsck` and `coverage`, reusing one `VerifySession`.
fn walk_verified_refs(
    repo: &mut GitRepo,
    skip_jj_keep: bool,
    enforce_pins: bool,
    mut visit: impl FnMut(&str, bool, bool) -> Result<(), String>,
) -> Result<(), String> {
    let ctx = ContextKeys::new();
    let refs = repo.for_each_ref_oid(None)?;
    let mut session = VerifySession::new(true);
    for (refname, oid) in &refs {
        if skip_jj_keep && refname.starts_with("refs/jj/keep/") {
            continue;
        }
        if enforce_pins {
            let pin = extract_digest_pin_from_refname(refname)?;
            if let Some(carries) = verify_single_ref(repo, &ctx, refname, oid, MissingPolicy::Ignore, &mut session).map_err(|e| e.to_string())? {
                visit(refname, carries, pin.is_some())?;
            }
        } else {
            let commit_oid = match peel_to_commit_oid(repo, oid) {
                Ok(c) => c,
                Err(e) if e.kind == ChainErrorKind::NotACommit => continue,
                Err(e) => return Err(format!("ref {}: {}", sanitize_for_tty(refname), e.message)),
            };
            let rep = verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, false, &mut session)
                .map_err(|e| format!("ref {}: {}", sanitize_for_tty(refname), e.message))?;
            visit(refname, rep.tip_carries_lines(), false)?;
        }
    }
    Ok(())
}

fn load_verified_provenance(rev: &str) -> Result<crate::boundaries::VerifiedProvenance, String> {
    let pin = extract_pin_from_jj_rev_arg(rev)?;
    let resolved = Jj::resolve_rev(rev)?;
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let p = verify_provenance(&mut repo, &resolved)?;
    match pin {
        Some(CommitDigestPin::LegacyH1(expected)) if p.commit_b3 != expected => {
            return Err(format!(
                "BLAKE3 refname pin mismatch for {}: expected blake3:{}, got blake3:{}",
                sanitize_for_tty(rev),
                to_hex(&expected),
                to_hex(&p.commit_b3)
            ));
        }
        Some(CommitDigestPin::H3(expected)) => {
            let actual = verify_commit_v3_oid(&mut repo, &ContextKeys::new(), &p.commit_oid).map_err(|e| e.message)?;
            if actual != expected {
                return Err(format!(
                    "BLAKE3 refname pin mismatch for {}: expected b3:{}, got b3:{}",
                    sanitize_for_tty(rev),
                    expected.to_crockford(),
                    actual.to_crockford()
                ));
            }
        }
        _ => {}
    }
    Ok(p)
}

fn load_verified_tree_provenance(rev: &str) -> Result<crate::boundaries::VerifiedProvenance, String> {
    if extract_pin_from_jj_rev_arg(rev)?.is_some() {
        return load_verified_provenance(rev);
    }
    let resolved = Jj::resolve_rev(rev)?;
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    verify_tree_provenance(&mut repo, &resolved)
}

/// Full `bolt:v2` provenance (H3 commit, tree and parent IDs), enforcing an
/// optional `+b3-` or legacy `+blake3-` pin carried in the revision argument.
fn load_verified_provenance_h3(rev: &str) -> Result<crate::boundaries::VerifiedProvenance, String> {
    let pin = extract_pin_from_jj_rev_arg(rev)?;
    let resolved = Jj::resolve_rev(rev)?;
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    if let Some(CommitDigestPin::LegacyH1(expected)) = pin {
        let legacy = verify_provenance(&mut repo, &resolved)?;
        if legacy.commit_b3 != expected {
            return Err(format!(
                "BLAKE3 refname pin mismatch for {}: expected blake3:{}, got blake3:{}",
                sanitize_for_tty(rev),
                to_hex(&expected),
                to_hex(&legacy.commit_b3)
            ));
        }
    }
    let p = verify_provenance_h3(&mut repo, &resolved)?;
    if let Some(CommitDigestPin::H3(expected)) = pin
        && *expected.as_bytes() != p.commit_b3
    {
        return Err(format!(
            "BLAKE3 refname pin mismatch for {}: expected b3:{}, got {}",
            sanitize_for_tty(rev),
            expected.to_crockford(),
            BoundaryVersion::V2.display(&p.commit_b3)
        ));
    }
    Ok(p)
}

/// Provenance in the digest family a parsed boundary value uses: full, or
/// tree-only (no parent walk) unless the revision carries a digest pin.
fn load_boundary_provenance(rev: &str, version: BoundaryVersion, tree_only: bool) -> Result<crate::boundaries::VerifiedProvenance, String> {
    let pinned = extract_pin_from_jj_rev_arg(rev)?.is_some();
    match (version, tree_only && !pinned) {
        (BoundaryVersion::V1, false) => load_verified_provenance(rev),
        (BoundaryVersion::V1, true) => load_verified_tree_provenance(rev),
        (BoundaryVersion::V2, false) => load_verified_provenance_h3(rev),
        (BoundaryVersion::V2, true) => {
            let resolved = Jj::resolve_rev(rev)?;
            let git_root = Jj::git_root()?;
            let mut repo = GitRepo::open(Some(&git_root))?;
            verify_tree_provenance_h3(&mut repo, &resolved)
        }
    }
}

fn cmd_fsck(args: &[String]) -> Result<i32, String> {
    if !args.is_empty() {
        return Err("usage: jj-bolt fsck".into());
    }
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let is_bare = repo.is_bare;
    let policy = load_missing_policy(&repo)?;
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    walk_verified_refs(&mut repo, false, true, |refname, carries, pinned| {
        checked += 1;
        if carries {
            carrying_tips += 1;
        } else if !pinned
            && !is_local_jj_ref(is_bare, refname)
            && let Some(warning) = enforce_missing_policy(policy, refname)?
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
    println!("{}", load_verified_id(rev.as_deref().unwrap_or("@"))?.to_crockford());
    Ok(0)
}

/// Verified canonical (stamp-invariant `git-bolt-blake3-v3`) commit ID, the same
/// value `git bolt id` prints, enforcing an optional `+b3-` or legacy `+blake3-`
/// pin carried in the revision argument.
///
/// H3 omits the `bolt-links` header that `jj-bolt-git` adds on push, so a local
/// unstamped commit and the stamped commit the remote receives share one ID,
/// while their legacy H1 digests differ.
fn load_verified_id(rev: &str) -> Result<H3Digest, String> {
    let pin = extract_pin_from_jj_rev_arg(rev)?;
    let resolved = Jj::resolve_rev(rev)?;
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let exp_h1 = pin.and_then(CommitDigestPin::as_legacy_h1);
    let exp_h3 = pin.and_then(CommitDigestPin::as_h3);
    let (report, links) = inspect_revision_links(&mut repo, &resolved, exp_h1.as_ref(), exp_h3.as_ref(), false, false).map_err(|e| e.to_string())?;
    if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    links.and_then(|l| l.digest).ok_or_else(|| "BLAKE3 commit ID unavailable: incomplete or ambiguous history".to_owned())
}

/// Extract an optional `+b3-<52-crockford>` (or legacy `+blake3-<64-hex>`) pin
/// from a `jj` bookmark/tag name (stripping trailing `@<remote>` if present, M7).
fn extract_pin_from_jj_rev_arg(rev: &str) -> Result<Option<CommitDigestPin>, String> {
    // Strip a trailing JJ `@remote` suffix (e.g., `main+b3-<52-crockford>@origin`),
    // without truncating names that contain `@` before the pin (e.g., `topic@x+b3-<52-crockford>`).
    let candidate = match rev.rsplit_once('@') {
        Some((lhs, rhs)) if !rhs.is_empty() && !rhs.contains("+b3-") && !rhs.contains("+blake3-") => lhs,
        _ => rev,
    };
    extract_digest_pin_from_refname(candidate)
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut expected_h1: Option<[u8; 32]> = None;
    let mut expected_h3: Option<H3Digest> = None;
    let mut no_shallow = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--expect" => {
                i += 1;
                let raw = args.get(i).ok_or("--expect requires a 52-char lowercase Crockford Base32 (or read-only legacy 64-hex) BLAKE3 digest")?;
                // Same grammar as `git bolt check --expect` in git-bolt 5.
                let legacy_hex = raw.strip_prefix("blake3:").or(if raw.len() == 64 { Some(raw.as_str()) } else { None });
                if let Some(hex) = legacy_hex {
                    let dig = decode_lower_hex::<32>(hex)?;
                    expected_h1 =
                        agree(expected_h1, Some(dig), |a, b| format!("conflicting legacy --expect digests: blake3:{} vs blake3:{}", to_hex(a), to_hex(b)))?;
                } else {
                    let dig = H3Digest::from_crockford(raw.strip_prefix("b3:").unwrap_or(raw))?;
                    expected_h3 =
                        agree(expected_h3, Some(dig), |a, b| format!("conflicting --expect digests: b3:{} vs b3:{}", a.to_crockford(), b.to_crockford()))?;
                }
            }
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(format!("unknown option for check: {other}")),
            other => set_optional_rev(&mut rev, other, "usage: jj-bolt check [<rev>] [--expect <52-crockford>] [--no-shallow]")?,
        }
        i += 1;
    }
    let rev_s = rev.as_deref().unwrap_or("@");
    // M7: extract a `+b3-`/`+blake3-` pin from bookmark/tag name BEFORE revset resolution turns it into a raw OID.
    match extract_pin_from_jj_rev_arg(rev_s)? {
        Some(CommitDigestPin::H3(pin)) => {
            expected_h3 = agree(Some(pin), expected_h3, |a, b| {
                format!("conflicting BLAKE3 expectations: refname pins b3:{}, --expect requests b3:{}", a.to_crockford(), b.to_crockford())
            })?;
        }
        Some(CommitDigestPin::LegacyH1(pin)) => {
            expected_h1 = agree(Some(pin), expected_h1, |a, b| {
                format!("conflicting BLAKE3 expectations: refname pins blake3:{}, --expect requests blake3:{}", to_hex(a), to_hex(b))
            })?;
        }
        None => {}
    }
    let resolved = Jj::resolve_rev(rev_s)?;
    let git_root = Jj::git_root()?;
    let mut repo = GitRepo::open(Some(&git_root))?;
    let (report, links) =
        inspect_revision_links(&mut repo, &resolved, expected_h1.as_ref(), expected_h3.as_ref(), no_shallow, false).map_err(|e| e.to_string())?;
    if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    println!("{}", format_inspection_human(&resolved, &report, links.as_ref()));
    Ok(0)
}

/// Display `jj` commits alongside verified invisible `bolt-tree`/`bolt-parent` status and short BLAKE3 IDs.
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
    let ctx = ContextKeys::new();

    let tmpl = r#"commit_id ++ "\t" ++ change_id.short(8) ++ "\t" ++ bookmarks ++ "\t" ++ description.first_line() ++ "\n""#;
    let out = Jj::run(&["log", "-r", &revset, "--no-graph", "-T", tmpl])?;

    let mut session = VerifySession::new(true);
    let mut had_tamper = false;
    for line in out.lines() {
        let mut parts = line.splitn(4, '\t');
        let Some(cid_s) = parts.next() else {
            continue;
        };
        let chg_s = parts.next().unwrap_or("");
        let bm_s = parts.next().unwrap_or("");
        let desc_s = parts.next().unwrap_or("");
        if cid_s.len() == repo.object_format.hex_len() && cid_s.bytes().all(|b| b == b'0') {
            continue;
        }
        let Ok(oid) = GitOid::from_hex(cid_s, repo.object_format) else {
            continue;
        };
        let (badge, b3_short) = match verify_commit_chain_in_session_oid(&mut repo, &ctx, &oid, None, true, &mut session) {
            Ok(rep) => {
                let b3 = session.links(&oid).and_then(|l| l.digest).map(|d| d.to_crockford()[..12].to_owned()).unwrap_or_else(|| "????????????".into());
                (if rep.tip_carries_lines() { "bolt" } else { "plain" }, b3)
            }
            Err(e) => {
                had_tamper = true;
                match e.kind {
                    ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary | ChainErrorKind::StoreFailure => ("INCOM", "INCOMPLETE  ".to_owned()),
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
    let policy = load_missing_policy(&repo)?;
    let mut carrying = 0usize;
    let mut plain_tips = Vec::new();
    let mut total_commit_refs = 0usize;

    // L7: exclude internal jj GC-keep pins from ref-tip coverage ratios.
    walk_verified_refs(&mut repo, true, false, |refname, carries, _| {
        total_commit_refs += 1;
        if carries {
            carrying += 1;
        } else {
            plain_tips.push(sanitize_for_tty(refname));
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
    let parsed_pol = MissingPolicy::parse(&pol)?;
    if scope == Scope::User {
        set_missing_policy(true, parsed_pol.as_str())?;
    } else {
        let git_root = Jj::git_root()?;
        let real_git = crate::shim::resolve_real_git()?;
        let out = Command::new(&real_git)
            .arg("--git-dir")
            .arg(&git_root)
            .args(["config", "--local", "bolt.missing", parsed_pol.as_str()])
            .output()
            .map_err(|e| format!("git config failed: {e}"))?;
        if !out.status.success() {
            return Err(format!("git config failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    println!("Set bolt.missing = {pol} ({}).", if scope == Scope::User { "global" } else { "repo" });
    Ok(0)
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
    let prov = load_verified_provenance_h3(rev.as_deref().unwrap_or("@"))?;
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
    parse: fn(&[u8]) -> Result<crate::boundaries::ExpectedProvenance, String>,
    check: fn(&crate::boundaries::VerifiedProvenance, &crate::boundaries::ExpectedProvenance, bool) -> Result<(), String>,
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
    let actual = load_boundary_provenance(rev_s, expected.version, tree_only)?;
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

fn parse_forge_comment_input(bytes: &[u8]) -> Result<crate::boundaries::ExpectedProvenance, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "stdin is not valid UTF-8".to_string())?;
    parse_forge_comment(text)
}

fn cmd_verify_forge_comment(args: &[String]) -> Result<i32, String> {
    cmd_verify_boundary(args, "verify-forge-comment", BoundaryVersion::forge_tag, true, parse_forge_comment_input, check_forge_comment)
}

fn cmd_patch_headers(args: &[String]) -> Result<i32, String> {
    let rev = parse_optional_single_rev(args, "usage: jj-bolt patch-headers [<rev>]")?;
    let prov = load_verified_provenance_h3(rev)?;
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
    let prov = load_verified_provenance(rev.as_deref().unwrap_or("@"))?;
    let mut repo = GitRepo::open(Some(&Jj::git_root()?))?;
    let ctx = ContextKeys::new();
    let commit_h3 = verify_commit_v3_oid(&mut repo, &ctx, &prov.commit_oid).map_err(|e| e.message)?;
    let tree_h3 = compute_commit_tree_v3_oid(&mut repo, &ctx, &prov.commit_oid).map_err(|e| e.message)?;
    print!("{}", format_release_meta(&prov, &commit_h3, &tree_h3, &fmt)?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_pin_handles_remote_suffix_and_at_in_bookmark_name() {
        let hex = "ab".repeat(32);
        let legacy = Some(CommitDigestPin::LegacyH1([0xabu8; 32]));
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("main+blake3-{hex}@origin")).unwrap(), legacy);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+blake3-{hex}")).unwrap(), legacy);
        assert_eq!(extract_pin_from_jj_rev_arg(&format!("topic@x+blake3-{hex}@origin")).unwrap(), legacy);
        let h3 = H3Digest::from_hex(&hex).unwrap();
        let b3 = h3.to_crockford();
        let current = Some(CommitDigestPin::H3(h3));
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
