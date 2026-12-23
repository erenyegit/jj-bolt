//! `jj-bolt-git` — transparent `git.executable-path` shim for Jujutsu (`jj`).
//!
//! Configured with one line in `~/.config/jj/config.toml`:
//! ```toml
//! [git]
//! executable-path = "jj-bolt-git"
//! ```
//! Works on any Git version (no Git 2.56 native config hooks required) and on
//! both colocated and non-colocated `jj` repositories:
//! - On `fetch` (including `jj git clone`): parses `git fetch --porcelain` as
//!   raw bytes (never dropping refs on non-UTF-8 refnames), verifies every
//!   fetched ref's BLAKE3 chain via `git-bolt`, and rolls back ALL mutated or
//!   pruned refs on ANY non-UTF-8, parse, setup, partial-fetch, or verification
//!   error before `jj` can import a single commit.
//! - On `push`: deterministically stamps unsigned unpushed commits in
//!   topological order using `git-bolt`'s exact `SPEC.md` format (preserving
//!   `change-id`, skipping `gpgsig`-signed and remote commits), verifies every
//!   stamped tip before pushing, translates `--force-with-lease` for both
//!   updates and deletion-only pushes, and rewrites porcelain output cleanly.

pub use crate::refs::MissingPolicy;
use crate::refs::{Peeled, enforce_missing_policy};
use crate::state::{BoltState, BoltStateLock};
use git_bolt::canonical::{has_signature, split_header_body};
use git_bolt::chain::{ChainErrorKind, Stamp, Verifier, stamp_commit};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, parse_commit, scrubbed_git_cmd};
use git_bolt::text::sanitize_for_tty;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(unix)]
fn strip_os_prefix(s: &OsStr, prefix: &str) -> Option<OsString> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let rest = s.as_bytes().strip_prefix(prefix.as_bytes())?;
    Some(OsString::from_vec(rest.to_vec()))
}

#[cfg(windows)]
fn strip_os_prefix(s: &OsStr, prefix: &str) -> Option<OsString> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = s.encode_wide().collect();
    let pwide: Vec<u16> = prefix.encode_utf16().collect();
    let rest = wide.strip_prefix(pwide.as_slice())?;
    Some(OsString::from_wide(rest))
}

#[cfg(unix)]
fn bytes_to_os_string(bytes: &[u8]) -> Result<OsString, String> {
    use std::os::unix::ffi::OsStringExt;
    Ok(OsString::from_vec(bytes.to_vec()))
}

#[cfg(windows)]
fn bytes_to_os_string(bytes: &[u8]) -> Result<OsString, String> {
    std::str::from_utf8(bytes).map(OsString::from).map_err(|_| "non-UTF-8 Git path or refname is not supported on Windows".to_string())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Resolve the underlying real `git` executable without recursing into `jj-bolt-git`: the program that
/// `JJ_BOLT_REAL_GIT` names, or else the first `git` in `PATH` or a usual place that is not this one.
pub fn resolve_real_git() -> Result<PathBuf, String> {
    const NAMED: &str = "JJ_BOLT_REAL_GIT";
    let canonical = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let own = env::current_exe().ok().map(|exe| canonical(&exe));
    let is_own = |path: &Path| own.as_deref().is_some_and(|own| canonical(path) == own);
    if let Some(named) = env::var_os(NAMED).filter(|path| !path.is_empty()).map(PathBuf::from) {
        if !named.is_absolute() || !is_executable_file(&named) {
            return Err(format!("{NAMED}={} must be the absolute path of an executable file", named.display()));
        }
        if is_own(&named) {
            return Err(format!("{NAMED}={} points to the wrapper executable itself", named.display()));
        }
        return Ok(named);
    }
    // A relative entry of PATH could make a `./git` in the current directory run.
    let path = env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = env::split_paths(&path).filter(|dir| dir.is_absolute()).collect();
    // Git puts the directory of its own programs in front of PATH for the programs it runs. Prefer the `git` that users know.
    let (internal, usual): (Vec<_>, Vec<_>) = dirs.into_iter().partition(|dir| dir.ends_with("git-core"));
    let fallbacks = if cfg!(unix) { &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"][..] } else { &[] };
    let name = format!("git{}", env::consts::EXE_SUFFIX);
    let candidates = usual.into_iter().chain(internal).chain(fallbacks.iter().map(PathBuf::from)).map(|dir| dir.join(&name));
    let mut found = candidates.filter(|path| is_executable_file(path) && !is_own(path));
    found.next().ok_or_else(|| format!("there is no `git` in PATH besides this wrapper, and {NAMED} names none"))
}

/// Parsed global Git flags and subcommand position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitInvocation {
    pub git_dir: Option<PathBuf>,
    pub chdir: Option<PathBuf>,
    pub subcmd: Option<(usize, OsString)>,
}

/// Parse Git's top-level options before the subcommand.
pub(crate) fn parse_git_invocation(args: &[OsString]) -> GitInvocation {
    let mut git_dir: Option<PathBuf> = None;
    let mut chdir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let s = args[i].as_os_str();
        if s == OsStr::new("--") {
            return GitInvocation { git_dir, chdir, subcmd: None };
        }
        if !s.as_encoded_bytes().starts_with(b"-") {
            return GitInvocation { git_dir, chdir, subcmd: Some((i, s.to_os_string())) };
        }
        if s == OsStr::new("--git-dir") {
            if let Some(v) = args.get(i + 1) {
                git_dir = Some(PathBuf::from(v));
                i += 2;
                continue;
            }
        } else if s == OsStr::new("-C") {
            if let Some(v) = args.get(i + 1) {
                let p = PathBuf::from(v);
                chdir = Some(match chdir {
                    Some(prev) if p.is_relative() => prev.join(p),
                    _ => p,
                });
                i += 2;
                continue;
            }
        } else if matches!(s.to_str(), Some("-c" | "--work-tree" | "--namespace" | "--super-prefix" | "--config-env" | "--attr-source")) {
            i += 2;
            continue;
        } else if let Some(v) = strip_os_prefix(s, "--git-dir=") {
            git_dir = Some(PathBuf::from(v));
        }
        i += 1;
    }
    GitInvocation { git_dir, chdir, subcmd: None }
}

/// One byte-oriented parsed line from `git fetch --porcelain`.
/// Keeping `dst_ref` as raw bytes allows complete rollback even when a malicious
/// remote advertises a non-UTF-8 refname alongside a forged branch (C1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPorcelainUpdate {
    pub flag: u8,
    pub old_oid: GitOid,
    pub new_oid: GitOid,
    pub dst_ref: Vec<u8>,
}

impl FetchPorcelainUpdate {
    pub fn dst_ref_str(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.dst_ref).map_err(|_| "git fetch --porcelain contains a non-UTF-8 refname".to_string())
    }

    pub fn dst_ref_lossy_sanitized(&self) -> String {
        sanitize_for_tty(&String::from_utf8_lossy(&self.dst_ref))
    }
}

/// Result of parsing `git fetch --porcelain` as raw bytes: preserves every
/// parseable ref update (for rollback even on partial corruption) while
/// reporting the first malformed line error (if any) so callers fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchPorcelainParse {
    pub updates: Vec<FetchPorcelainUpdate>,
    pub first_error: Option<String>,
}

impl FetchPorcelainParse {
    /// Fail closed on any malformed line or non-UTF-8 destination refname.
    pub(crate) fn check_strict(&self) -> Result<(), String> {
        if let Some(err) = &self.first_error {
            return Err(err.clone());
        }
        for u in &self.updates {
            let _ = u.dst_ref_str()?;
        }
        Ok(())
    }
}

/// Parse one Git object ID token, accepting both SHA-1 (40 hex) and SHA-256 (64 hex) widths.
fn parse_oid_token(token: &[u8]) -> Option<GitOid> {
    let s = std::str::from_utf8(token).ok()?;
    let fmt = match token.len() {
        40 => ObjectFormat::Sha1,
        64 => ObjectFormat::Sha256,
        _ => return None,
    };
    GitOid::from_hex(s, fmt).ok()
}

fn parse_fetch_porcelain_line(line: &[u8], line_no: usize) -> Result<FetchPorcelainUpdate, String> {
    // Minimum SHA-1 line: "<flag> <40> <40> <1+>" = 85 bytes. SHA-256 lines are longer.
    if line.len() < 85 || line[1] != b' ' {
        return Err(format!("malformed fetch porcelain line {line_no}"));
    }
    let old_start = 2usize;
    let old_end =
        line[old_start..].iter().position(|&b| b == b' ').map(|p| old_start + p).ok_or_else(|| format!("malformed fetch porcelain line {line_no}"))?;
    let new_start = old_end + 1;
    let new_end =
        line[new_start..].iter().position(|&b| b == b' ').map(|p| new_start + p).ok_or_else(|| format!("malformed fetch porcelain line {line_no}"))?;
    let flag = line[0];
    let old_res = parse_oid_token(&line[old_start..old_end]);
    let new_res = parse_oid_token(&line[new_start..new_end]);
    let dst_ref = &line[new_end + 1..];
    match (old_res, new_res) {
        (Some(old_oid), Some(new_oid)) if old_oid.format() == new_oid.format() && !dst_ref.is_empty() => {
            Ok(FetchPorcelainUpdate { flag, old_oid, new_oid, dst_ref: dst_ref.to_vec() })
        }
        _ => Err(format!("malformed OIDs on fetch porcelain line {line_no}")),
    }
}

/// Parse `git fetch --porcelain` lines (`<flag> <old> <new> <refname>`) as raw
/// bytes so non-UTF-8 refnames never abort collection of mutated refs needed
/// for rollback. OID width follows the repository's object format (SHA-1 or SHA-256).
pub(crate) fn parse_fetch_porcelain_bytes(stdout: &[u8]) -> FetchPorcelainParse {
    let mut updates = Vec::new();
    let mut first_error: Option<String> = None;

    for (idx, raw_line) in stdout.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        match parse_fetch_porcelain_line(line, idx + 1) {
            Ok(u) => updates.push(u),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }

    FetchPorcelainParse { updates, first_error }
}

/// Strictly parse `git fetch --porcelain` lines, failing closed on any malformed
/// or non-UTF-8 line.
#[cfg(test)]
pub(crate) fn parse_fetch_porcelain(stdout: &[u8]) -> Result<Vec<FetchPorcelainUpdate>, String> {
    let parsed = parse_fetch_porcelain_bytes(stdout);
    parsed.check_strict()?;
    Ok(parsed.updates)
}

/// Run the `jj-bolt-git` shim with raw process arguments (excluding `argv[0]`).
pub fn run_shim(args: &[OsString]) -> i32 {
    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    if env::var("JJ_BOLT_SKIP_HOOK").as_deref() == Ok("1") {
        return passthrough(&real_git, args);
    }

    let inv = parse_git_invocation(args);
    match &inv.subcmd {
        Some((_, s)) if s == OsStr::new("fetch") => match handle_fetch(&real_git, args, &inv) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("jj-bolt: error: {e}");
                1
            }
        },
        Some((sub_idx, s)) if s == OsStr::new("push") => match handle_push(&real_git, args, &inv, *sub_idx) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("jj-bolt: error: {e}");
                1
            }
        },
        _ => targeted_passthrough(&real_git, &inv, args),
    }
}

fn passthrough(real_git: &Path, args: &[OsString]) -> i32 {
    match Command::new(real_git).args(args).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("jj-bolt-git: failed to run {}: {e}", real_git.display());
            1
        }
    }
}

fn targeted_passthrough(real_git: &Path, inv: &GitInvocation, args: &[OsString]) -> i32 {
    match git_cmd_for_inv(real_git, inv).args(args).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("jj-bolt-git: failed to run {}: {e}", real_git.display());
            1
        }
    }
}

impl GitInvocation {
    fn joined_git_dir(&self) -> Option<PathBuf> {
        let gd = self.git_dir.as_ref()?;
        Some(if gd.is_relative() {
            match &self.chdir {
                Some(c) => c.join(gd),
                None => gd.clone(),
            }
        } else {
            gd.clone()
        })
    }
}

fn resolve_target_dir(inv: &GitInvocation) -> Option<PathBuf> {
    if let Some(gd) = inv.joined_git_dir() {
        return Some(gd);
    }
    if let Some(env_gd) = env::var_os("GIT_DIR")
        && !env_gd.is_empty()
    {
        return Some(PathBuf::from(env_gd));
    }
    inv.chdir.clone()
}

/// Build a `git` command targeting the same repository as `inv`, using `--git-dir`
/// whenever `--git-dir` (or `GIT_DIR`) was supplied so `safe.bareRepository=explicit`
/// never fails repository discovery on non-colocated `jj` stores (H1).
fn git_cmd_for_inv(real_git: &Path, inv: &GitInvocation) -> Command {
    let mut cmd = scrubbed_git_cmd(real_git, None);
    if let Some(resolved) = inv.joined_git_dir() {
        cmd.arg("--git-dir").arg(resolved);
    } else {
        if let Some(c) = &inv.chdir {
            cmd.arg("-C").arg(c);
        }
        if let Some(env_gd) = env::var_os("GIT_DIR")
            && !env_gd.is_empty()
        {
            cmd.arg("--git-dir").arg(env_gd);
        }
    }
    cmd
}

fn resolve_git_dir_abs(real_git: &Path, inv: &GitInvocation) -> Option<PathBuf> {
    let target_dir = resolve_target_dir(inv);
    match git_cmd_for_inv(real_git, inv).args(["rev-parse", "--path-format=absolute", "--git-dir"]).output() {
        Ok(o) if o.status.success() => {
            let mut s = o.stdout.as_slice();
            while matches!(s.last(), Some(b'\n' | b'\r')) {
                s = &s[..s.len() - 1];
            }
            if s.is_empty() { target_dir } else { bytes_to_os_string(s).ok().map(PathBuf::from).or(target_dir) }
        }
        _ => target_dir,
    }
}

/// Verify fetched refs on `jj git fetch` / `jj git clone`; roll back ALL ref
/// mutations (including prunes, non-UTF-8 refnames, and partial fetches) on ANY error.
fn handle_fetch(real_git: &Path, args: &[OsString], inv: &GitInvocation) -> Result<i32, String> {
    let has_porcelain = args.iter().any(|a| a == "--porcelain");
    // NOTE (L2): on `git fetch`, `-n` means `--no-tags`, NOT `--dry-run`!
    let has_dry_run = args.iter().any(|a| a == "--dry-run");
    let has_help = args.iter().any(|a| a == "--help" || a == "-h");
    if has_dry_run || has_help {
        return Ok(targeted_passthrough(real_git, inv, args));
    }
    if !has_porcelain {
        return Err("refusing unverified `git fetch` without `--porcelain` (set JJ_BOLT_SKIP_HOOK=1 to bypass)".into());
    }

    let git_dir_abs = resolve_git_dir_abs(real_git, inv).ok_or_else(|| "could not resolve target Git directory for fetch rollback".to_string())?;

    let out = git_cmd_for_inv(real_git, inv)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("failed to run {}: {e}", real_git.display()))?;

    let code = out.status.code().unwrap_or(1);
    let parsed = parse_fetch_porcelain_bytes(&out.stdout);
    let mutated_refs: Vec<&FetchPorcelainUpdate> = parsed.updates.iter().filter(|u| is_mutated_fetch_line(u)).collect();
    let rollback = || {
        if !mutated_refs.is_empty() {
            rollback_fetched_refs(real_git, &git_dir_abs, &mutated_refs);
        }
    };

    // C1: Even if `git fetch` failed partially (exit != 0), roll back EVERY ref it wrote!
    if !out.status.success() {
        rollback();
        return Ok(code);
    }

    // Single fail-closed validation/verification block: ANY parse, UTF-8, setup, or BLAKE3
    // error triggers `rollback()` so no early exit can ever leave unverified refs behind.
    let mut warnings: Vec<String> = Vec::new();
    let check_res: Result<(), String> = (|| {
        parsed.check_strict()?;
        let verify_targets: Vec<&FetchPorcelainUpdate> =
            parsed.updates.iter().filter(|u| matches!(u.flag, b' ' | b'+' | b'*' | b't') && !u.new_oid.is_zero()).collect();
        if verify_targets.is_empty() {
            return Ok(());
        }
        let mut repo = GitRepo::open(Some(&git_dir_abs))?;
        if let Some(bad) = parsed.updates.iter().find(|u| u.old_oid.format() != repo.object_format || u.new_oid.format() != repo.object_format) {
            return Err(format!(
                "git fetch --porcelain OID format for {} does not match repository object format {}",
                bad.dst_ref_lossy_sanitized(),
                repo.object_format.as_str()
            ));
        }
        let missing_policy = MissingPolicy::of(&repo).map_err(|e| e.to_string())?;
        let peeled = verify_targets.iter().map(|u| Peeled::new(&mut repo, u.dst_ref_str()?, &u.new_oid)).collect::<Result<Vec<_>, String>>()?;
        let mut verifier = Verifier::new(&mut repo, true);
        for fetched in &peeled {
            verify_fetched_ref(&mut verifier, fetched, missing_policy, &mut warnings)?;
        }
        Ok(())
    })();

    if let Err(err_msg) = check_res {
        rollback();
        return Err(err_msg);
    }

    for w in warnings {
        eprintln!("jj-bolt: warning: {w}");
    }
    let _ = io::stdout().write_all(&out.stdout);
    Ok(0)
}

fn is_mutated_fetch_line(u: &FetchPorcelainUpdate) -> bool {
    matches!(u.flag, b' ' | b'+' | b'*' | b't' | b'-') && (u.old_oid != u.new_oid)
}

fn verify_fetched_ref(verifier: &mut Verifier<'_>, fetched: &Peeled, missing_policy: MissingPolicy, warnings: &mut Vec<String>) -> Result<(), String> {
    let Some(verified) = fetched.verify(verifier)? else {
        return Ok(());
    };
    if !fetched.pinned
        && let Some(warning) = enforce_missing_policy(missing_policy, &fetched.refname, verified.stamp)?
    {
        warnings.push(warning);
    }
    Ok(())
}

/// Roll back every mutated/pruned ref (including raw non-UTF-8 refnames on Unix!)
/// from an aborted fetch, checking each exit status and emitting an explicit
/// diagnostic on stderr if any rollback fails.
fn rollback_fetched_refs(real_git: &Path, git_dir: &Path, mutated: &[&FetchPorcelainUpdate]) {
    for u in mutated {
        let dst_os = match bytes_to_os_string(&u.dst_ref) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("jj-bolt: warning: cannot roll back ref {}: {e}", u.dst_ref_lossy_sanitized());
                continue;
            }
        };
        let mut cmd = scrubbed_git_cmd(real_git, Some(git_dir));
        if u.old_oid.is_zero() {
            // Newly created ref: delete it if still pointing at `new_oid`.
            cmd.arg("update-ref").arg("-d").arg(&dst_os).arg(u.new_oid.to_hex());
        } else if u.new_oid.is_zero() {
            // Pruned ref (`flag == b'-'`): restore it to `old_oid`.
            cmd.arg("update-ref").arg(&dst_os).arg(u.old_oid.to_hex());
        } else {
            // Updated ref: restore from `new_oid` back to `old_oid`.
            cmd.arg("update-ref").arg(&dst_os).arg(u.old_oid.to_hex()).arg(u.new_oid.to_hex());
        }
        match cmd.output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                eprintln!("jj-bolt: warning: failed to roll back ref {}: {}", u.dst_ref_lossy_sanitized(), String::from_utf8_lossy(&o.stderr).trim());
            }
            Err(e) => {
                eprintln!("jj-bolt: warning: failed to spawn git update-ref for {}: {e}", u.dst_ref_lossy_sanitized());
            }
        }
    }
}

/// Rewrite parent OID lines in raw commit bytes according to `commits_map`,
/// returning `Some(new_bytes)` iff at least one parent changed.
fn reparent_raw_commit(raw: &[u8], commits_map: &BTreeMap<GitOid, GitOid>, fmt: ObjectFormat) -> Option<Vec<u8>> {
    let (header_bytes, body_opt) = split_header_body(raw);
    let mut changed = false;
    let mut out = Vec::with_capacity(raw.len());
    for (idx, line) in header_bytes.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        if let Some(hex_bytes) = line.strip_prefix(b"parent ")
            && let Ok(hex_str) = std::str::from_utf8(hex_bytes)
            && let Ok(p_oid) = GitOid::from_hex(hex_str, fmt)
            && let Some(mapped) = commits_map.get(&p_oid)
        {
            out.extend_from_slice(b"parent ");
            out.extend_from_slice(mapped.to_hex().as_bytes());
            changed = true;
        } else {
            out.extend_from_slice(line);
        }
    }
    if !changed {
        return None;
    }
    if let Some(body) = body_opt {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(body);
    }
    Some(out)
}

/// Parse `[+]<git-oid>:<refs/...>` refspec token using the repository's object
/// format, preserving Git's optional force-update `+` prefix.
fn parse_oid_refspec(s: &str, fmt: ObjectFormat) -> Option<(bool, GitOid, &str)> {
    let (force, refspec) = match s.strip_prefix('+') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let (lhs, rhs) = refspec.split_once(':')?;
    if !rhs.starts_with("refs/") {
        return None;
    }
    let oid = GitOid::from_hex(lhs, fmt).ok()?;
    if oid.is_zero() {
        return None;
    }
    Some((force, oid, rhs))
}

/// Parse `--force-with-lease=<dst_ref>:<git-oid>` token using the repository's object format.
fn parse_lease_arg(s: &str, fmt: ObjectFormat) -> Option<(&str, GitOid)> {
    let rest = s.strip_prefix("--force-with-lease=")?;
    let (dst_ref, hex_oid) = rest.split_once(':')?;
    let oid = GitOid::from_hex(hex_oid, fmt).ok()?;
    Some((dst_ref, oid))
}

/// Find the remote name passed to `git push` (first positional arg after `push` flags / `--`).
fn extract_push_remote(push_args: &[OsString]) -> Option<String> {
    let mut i = 0usize;
    let mut after_dd = false;
    while i < push_args.len() {
        let s = push_args[i].to_str()?;
        if !after_dd {
            if s == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if matches!(s, "--repo" | "--receive-pack" | "--exec" | "-o" | "--push-option") {
                i += 2;
                continue;
            }
            if s.starts_with('-') {
                i += 1;
                continue;
            }
        }
        return Some(s.to_owned());
    }
    None
}

/// List commits in topological order (oldest first) reachable from `tip` that
/// are not yet on `remote`'s own remote-tracking refs, remote tags, or excluded
/// base commits (M3: scoped per remote so plain history on `remote` is never
/// replaced by another remote's stamped twin; M6: never excludes local tags).
fn list_unpushed_commits(real_git: &Path, git_dir: &Path, remote: &str, tip: &GitOid, extra_excludes: &[GitOid]) -> Result<Vec<GitOid>, String> {
    let mut cmd = scrubbed_git_cmd(real_git, Some(git_dir));
    cmd.args([
        "rev-list",
        "--reverse",
        "--topo-order",
        &tip.to_hex(),
        "--not",
        &format!("--glob=refs/remotes/{remote}/*"),
        &format!("--glob=refs/jj/remote-bookmarks/{remote}/*"),
        &format!("--glob=refs/jj/remote-tags/{remote}/*"),
    ]);
    for ex in extra_excludes {
        if !ex.is_zero() {
            cmd.arg(ex.to_hex());
        }
    }
    let out = cmd.output().map_err(|e| format!("failed to run git rev-list: {e}"))?;
    if !out.status.success() {
        return Err(format!("git rev-list failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 git rev-list output".to_string())?;
    let mut commits = Vec::new();
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        commits.push(GitOid::from_hex(s, tip.format())?);
    }
    Ok(commits)
}

/// Whether `git-bolt` 1 to 5 stamped this commit, and no later version.
fn has_older_stamp(raw: &[u8]) -> bool {
    let header = split_header_body(raw).0;
    let has = |field: &[u8]| header.split(|&b| b == b'\n').any(|line| line.starts_with(field));
    (has(b"bolt-links blake3-v3 ") || has(b"bolt-tree blake3 ")) && !has(b"bolt-links b31 ")
}

struct PushRefspec {
    arg_idx: usize,
    force: bool,
    tip_oid: GitOid,
    dst_ref: String,
    chain: Vec<GitOid>,
}

/// Stamp unsigned unpushed commits on `jj git push`, verify every stamped or
/// already-carrying tip before uploading, and translate `--force-with-lease`
/// (including deletions).
fn handle_push(real_git: &Path, args: &[OsString], inv: &GitInvocation, sub_idx: usize) -> Result<i32, String> {
    let push_args = &args[sub_idx + 1..];
    if push_args.iter().any(|a| a == "--dry-run" || a == "-n" || a == "--help" || a == "-h") {
        return Ok(targeted_passthrough(real_git, inv, args));
    }
    if push_args.iter().any(|a| a.to_str().is_none()) {
        return Err("non-UTF-8 push arguments are not supported; refusing to bypass BLAKE3 protection".into());
    }

    let git_dir_abs = resolve_git_dir_abs(real_git, inv);
    let mut repo = GitRepo::open(git_dir_abs.as_deref())?;
    let missing_policy = MissingPolicy::of(&repo).map_err(|e| e.to_string())?;
    let remote = extract_push_remote(push_args).unwrap_or_else(|| "origin".to_owned());

    let mut leases_by_ref: HashMap<String, GitOid> = HashMap::new();
    let mut lease_args: Vec<(usize, String, GitOid)> = Vec::new();
    let mut refspecs: Vec<PushRefspec> = Vec::new();
    for (idx, a) in push_args.iter().enumerate() {
        if let Some(s) = a.to_str() {
            if let Some((dst_ref, oid)) = parse_lease_arg(s, repo.object_format) {
                leases_by_ref.insert(dst_ref.to_owned(), oid);
                lease_args.push((idx, dst_ref.to_owned(), oid));
            } else if let Some((force, tip_oid, dst_ref)) = parse_oid_refspec(s, repo.object_format) {
                refspecs.push(PushRefspec { arg_idx: idx, force, tip_oid, dst_ref: dst_ref.to_owned(), chain: Vec::new() });
            }
        }
    }
    if refspecs.is_empty() && leases_by_ref.is_empty() {
        return Err("refusing unstamped `git push` without explicit OID refspec or `--force-with-lease` (set JJ_BOLT_SKIP_HOOK=1 to bypass)".into());
    }

    // L4: Serialize load -> stamp -> push -> save across concurrent pushes.
    let _state_lock = BoltStateLock::acquire(&repo.git_dir)?;
    let mut state = BoltState::load_for_format(&repo.git_dir, repo.object_format)?;

    // Prune any cached stamped objects that were garbage-collected (L4).
    let stale_keys: Vec<(String, GitOid)> = state.commits.iter().filter(|&(_, stamped)| repo.object_info(stamped).is_err()).map(|(k, _)| k.clone()).collect();
    let mut state_changed = !stale_keys.is_empty();
    for k in stale_keys {
        state.commits.remove(&k);
    }

    // Pre-scan every refspec's unpushed chain for this remote so we can:
    // 1. Freeze signed commits AND all of their unpushed ancestors (M4), preventing
    //    duplicate publication or signature invalidation across multi-bookmark pushes.
    // 2. Scope reparenting strictly to commits unpushed to `remote` or previously
    //    stamped for `remote` (M3), never replacing plain history already on `remote`.
    let mut unpushed_union: HashSet<GitOid> = HashSet::new();
    for spec in &mut refspecs {
        let mut excludes = Vec::new();
        if let Some(l_oid) = leases_by_ref.get(&spec.dst_ref) {
            if repo.object_info(l_oid).is_ok() {
                excludes.push(*l_oid);
            }
            if let Some(mapped) = state.translate_lease(&remote, &spec.dst_ref, l_oid)
                && repo.object_info(&mapped).is_ok()
            {
                excludes.push(mapped);
            }
        }
        let chain = list_unpushed_commits(real_git, &repo.git_dir, &remote, &spec.tip_oid, &excludes)?;
        unpushed_union.extend(chain.iter().copied());
        spec.chain = chain;
    }

    // M4: Build parent links within `unpushed_union` and freeze every signed commit
    // plus all of its unpushed ancestors.
    let mut unpushed_parents: HashMap<GitOid, Vec<GitOid>> = HashMap::new();
    let mut frozen_by_signature: HashSet<GitOid> = HashSet::new();
    let mut sig_stack: Vec<GitOid> = Vec::new();
    for &oid in &unpushed_union {
        let (kind, raw) = repo.read_object(&oid)?;
        if kind != ObjKind::Commit {
            continue;
        }
        let (_, parents) = parse_commit(&raw, repo.object_format)?;
        unpushed_parents.insert(oid, parents);
        if has_signature(&raw) && frozen_by_signature.insert(oid) {
            sig_stack.push(oid);
        }
    }
    while let Some(cur) = sig_stack.pop() {
        if let Some(parents) = unpushed_parents.get(&cur) {
            for &p in parents {
                if unpushed_union.contains(&p) && frozen_by_signature.insert(p) {
                    sig_stack.push(p);
                }
            }
        }
    }

    // Per-remote mapping table for reparenting (M3): starts from confirmed mappings
    // for `remote` alone, excluding any commit frozen by signature in this push.
    let mut remote_commits: BTreeMap<GitOid, GitOid> =
        state.commits_for_remote(&remote).into_iter().filter(|(orig, _)| !frozen_by_signature.contains(orig)).collect();

    let mut pushed_refs: HashMap<String, (GitOid, GitOid)> = HashMap::new();
    let mut warned_shallow = false;
    let mut new_args: Vec<OsString> = args.to_vec();

    for (arg_idx, dst_ref, lease_oid) in lease_args {
        if let Some(mapped_lease) = state.translate_lease(&remote, &dst_ref, &lease_oid) {
            new_args[sub_idx + 1 + arg_idx] = OsString::from(format!("--force-with-lease={dst_ref}:{}", mapped_lease.to_hex()));
        }
    }

    for spec in refspecs {
        for orig_oid in spec.chain {
            if frozen_by_signature.contains(&orig_oid) {
                continue;
            }
            if let Some(&cached) = remote_commits.get(&orig_oid)
                && repo.object_info(&cached).is_ok()
            {
                continue;
            }
            let (kind, raw) = repo.read_object(&orig_oid)?;
            if kind != ObjKind::Commit {
                continue;
            }
            // A new parent makes a stamp that is already there one for another commit, so it is replaced.
            let target_oid = match reparent_raw_commit(&raw, &remote_commits, repo.object_format) {
                Some(reparented) => repo.write_object(ObjKind::Commit, &reparented)?,
                // It may be published where nobody looked, so one with a stamp of an older version stays as it is.
                None if has_older_stamp(&raw) => continue,
                None => orig_oid,
            };
            // M2: a digest covers the whole history, so there is none for a parent beyond a shallow boundary.
            // The parents of the commit at the boundary itself are missing altogether.
            let stamped_oid = match stamp_commit(&mut repo, &target_oid) {
                Ok(oid) => oid,
                Err(e) if e.kind == ChainErrorKind::Shallow || (e.kind == ChainErrorKind::Missing && repo.shallow.contains(&target_oid)) => {
                    // It already has a stamp for its own files and parents. Only the history behind it cannot be checked here.
                    if target_oid == orig_oid && Verifier::new(&mut repo, true).commit(&orig_oid).map_err(|e| e.message)?.stamp == Stamp::Partial {
                        continue;
                    }
                    let msg = format!("cannot stamp the commits of ref {} beyond the .git/shallow boundary: {}", sanitize_for_tty(&spec.dst_ref), e.message);
                    match missing_policy {
                        MissingPolicy::Error => return Err(format!("{msg} (bolt.missing=error)")),
                        MissingPolicy::Ignore | MissingPolicy::Warn => {
                            if !warned_shallow {
                                eprintln!("jj-bolt: warning: {msg}; pushing unstamped");
                                warned_shallow = true;
                            }
                            continue;
                        }
                    }
                }
                Err(e) => return Err(e.message),
            };
            if stamped_oid != orig_oid {
                remote_commits.insert(orig_oid, stamped_oid);
                state.commits.insert((remote.clone(), orig_oid), stamped_oid);
            }
        }
        // Frozen commits were filtered out of `remote_commits` above and skipped in the stamping loop.
        let final_tip = remote_commits.get(&spec.tip_oid).copied().unwrap_or(spec.tip_oid);
        let force_prefix = if spec.force { "+" } else { "" };
        new_args[sub_idx + 1 + spec.arg_idx] = OsString::from(format!("{force_prefix}{}:{}", final_tip.to_hex(), spec.dst_ref));
        pushed_refs.insert(spec.dst_ref, (spec.tip_oid, final_tip));
    }

    // M5: verify everything that is pushed, so that jj-bolt can NEVER publish a wrong stamp or a ref whose
    // name or tag object states a wrong digest. This includes commits that were not stamped here.
    let mut final_tips: Vec<(&String, &GitOid)> = pushed_refs.iter().map(|(dst_ref, (_, final_tip))| (dst_ref, final_tip)).collect();
    final_tips.sort_unstable();
    let blame = |why: String| format!("pre-push check failed: {why}");
    let peeled = final_tips.iter().map(|(dst_ref, tip)| Peeled::new(&mut repo, dst_ref, tip)).collect::<Result<Vec<_>, _>>().map_err(blame)?;
    let mut verifier = Verifier::new(&mut repo, true);
    for pushed in &peeled {
        pushed.verify(&mut verifier).map_err(blame)?;
    }

    let out = git_cmd_for_inv(real_git, inv)
        .args(&new_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("failed to run {}: {e}", real_git.display()))?;

    let code = out.status.code().unwrap_or(1);

    let (rewritten_stdout, succeeded_refs, deleted_refs) = process_push_porcelain(&out.stdout, &pushed_refs);
    for dst_ref in succeeded_refs {
        if let Some(&(orig_tip, stamped_tip)) = pushed_refs.get(&dst_ref)
            && stamped_tip != orig_tip
        {
            state.leases.insert((remote.clone(), dst_ref), (orig_tip, stamped_tip));
            state_changed = true;
        }
    }
    for dst_ref in deleted_refs {
        if state.leases.remove(&(remote.clone(), dst_ref)).is_some() {
            state_changed = true;
        }
    }
    if state_changed {
        state.save(&repo.git_dir)?;
    }

    let _ = io::stdout().write_all(&rewritten_stdout);
    Ok(code)
}

/// Process `git push --porcelain` output: identify succeeded (including `=`
/// already up-to-date) and deleted destination refs, and rewrite
/// `<stamped>:<dst_ref>` back to `<orig>:<dst_ref>`.
pub(crate) fn process_push_porcelain(stdout: &[u8], pushed_refs: &HashMap<String, (GitOid, GitOid)>) -> (Vec<u8>, HashSet<String>, HashSet<String>) {
    let Ok(text) = std::str::from_utf8(stdout) else {
        return (stdout.to_vec(), HashSet::new(), HashSet::new());
    };
    let mut succeeded = HashSet::new();
    let mut deleted = HashSet::new();
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if let Some((flag_s, rest)) = line.split_once('\t')
            && flag_s.len() == 1
            && let Some((refspec, tail)) = rest.split_once('\t')
            && let Some((src, dst)) = refspec.split_once(':')
        {
            match flag_s.as_bytes()[0] {
                b' ' | b'+' | b'*' | b'=' => {
                    succeeded.insert(dst.to_owned());
                }
                b'-' => {
                    deleted.insert(dst.to_owned());
                }
                _ => {}
            }
            if let Some((orig, stamped)) = pushed_refs.get(dst)
                && src == stamped.to_hex()
            {
                out.push_str(&format!("{flag_s}\t{}:{dst}\t{tail}", orig.to_hex()));
                continue;
            }
        }
        out.push_str(line);
    }
    (out.into_bytes(), succeeded, deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_git_invocation_extracts_git_dir_and_subcmd() {
        let args: Vec<OsString> =
            ["-c", "core.fsmonitor=false", "--git-dir", "/tmp/repo/.git", "fetch", "--porcelain", "origin"].into_iter().map(OsString::from).collect();
        let inv = parse_git_invocation(&args);
        assert_eq!(inv.git_dir, Some(PathBuf::from("/tmp/repo/.git")));
        assert_eq!(inv.subcmd, Some((4, OsString::from("fetch"))));

        // Non-UTF-8 Unix paths before the subcommand must not disable fetch/push interception.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = OsString::from_vec(b"/tmp/repo-\xff/.git".to_vec());
            let args2 = vec![OsString::from("--git-dir"), non_utf8.clone(), OsString::from("push"), OsString::from("origin")];
            let inv2 = parse_git_invocation(&args2);
            assert_eq!(inv2.git_dir, Some(PathBuf::from(&non_utf8)));
            assert_eq!(inv2.subcmd, Some((2, OsString::from("push"))));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let mut wide: Vec<u16> = "--git-dir=C:\\tmp\\repo-".encode_utf16().collect();
            wide.push(0xD800); // unpaired surrogate valid in NTFS
            wide.extend("\\.git".encode_utf16());
            let eq_arg = OsString::from_wide(&wide);
            let args2 = vec![eq_arg, OsString::from("fetch"), OsString::from("--porcelain")];
            let inv2 = parse_git_invocation(&args2);
            assert!(inv2.git_dir.is_some());
            assert_eq!(inv2.subcmd, Some((1, OsString::from("fetch"))));
        }
    }

    #[test]
    fn parse_oid_refspec_preserves_force_prefix() {
        let hex = "aa".repeat(20);
        let forced = format!("+{hex}:refs/heads/main");
        let (force, oid, dst) = parse_oid_refspec(&forced, ObjectFormat::Sha1).unwrap();
        assert!(force);
        assert_eq!(oid, GitOid::Sha1([0xaa; 20]));
        assert_eq!(dst, "refs/heads/main");
        let plain = format!("{hex}:refs/heads/main");
        let (force2, oid2, dst2) = parse_oid_refspec(&plain, ObjectFormat::Sha1).unwrap();
        assert!(!force2);
        assert_eq!(oid2, oid);
        assert_eq!(dst2, "refs/heads/main");
    }

    #[test]
    fn parse_fetch_porcelain_handles_raw_bytes_and_fails_closed() {
        let a = "11".repeat(20);
        let b = "22".repeat(20);
        let z = "00".repeat(20);
        let sample = format!(
            "* {z} {a} refs/jj/remote-bookmarks/origin/main\n  {a} {b} refs/jj/remote-bookmarks/origin/dev\n- {a} {z} refs/jj/remote-bookmarks/origin/old\n"
        );
        let parsed = parse_fetch_porcelain(sample.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].flag, b'*');
        assert_eq!(parsed[1].flag, b' ');
        assert_eq!(parsed[2].flag, b'-');

        // C1: Byte-oriented parser collects BOTH valid and non-UTF-8 refs for rollback,
        // while strict `parse_fetch_porcelain` fails closed!
        let mut mixed = Vec::new();
        mixed.extend_from_slice(format!("* {z} {a} refs/jj/remote-bookmarks/origin/evil\n* {z} {b} refs/jj/remote-bookmarks/origin/x").as_bytes());
        mixed.push(0xff);
        mixed.push(b'\n');
        let raw = parse_fetch_porcelain_bytes(&mixed);
        assert_eq!(raw.updates.len(), 2, "both refs must be collected for rollback");
        assert!(parse_fetch_porcelain(&mixed).is_err(), "non-UTF-8 refname must fail closed");
        assert!(parse_fetch_porcelain(b"garbage line without oids\n").is_err());
    }

    #[test]
    fn parse_fetch_porcelain_handles_sha256_oids() {
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        let z = "00".repeat(32);
        let sample = format!("+ {z} {a} refs/jj/remote-bookmarks/origin/main\n  {a} {b} refs/jj/remote-bookmarks/origin/dev\n");
        let parsed = parse_fetch_porcelain(sample.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].flag, b'+');
        assert_eq!(parsed[0].dst_ref, b"refs/jj/remote-bookmarks/origin/main");
        assert_eq!(parsed[1].flag, b' ');
        assert!(parsed[0].old_oid.is_zero());
        assert_eq!(parsed[1].old_oid, parsed[0].new_oid);
    }

    #[test]
    fn process_push_porcelain_rewrites_and_tracks_deleted_and_uptodate() {
        let orig = GitOid::Sha1([0xaa; 20]);
        let stamped = GitOid::Sha1([0xbb; 20]);
        let mut map = HashMap::new();
        map.insert("refs/heads/main".to_owned(), (orig, stamped));
        map.insert("refs/heads/rej".to_owned(), (orig, stamped));
        map.insert("refs/heads/same".to_owned(), (orig, stamped));
        let input = format!(
            "To /tmp/up.git\n \t{}:refs/heads/main\t1111111..2222222\n=\t{}:refs/heads/same\t[up to date]\n!\t{}:refs/heads/rej\t[rejected] (stale info)\n-\t:refs/heads/gone\t[deleted]\nDone\n",
            stamped.to_hex(),
            stamped.to_hex(),
            stamped.to_hex()
        );
        let (out, ok, del) = process_push_porcelain(input.as_bytes(), &map);
        let out_s = String::from_utf8(out).unwrap();
        assert!(ok.contains("refs/heads/main"));
        assert!(ok.contains("refs/heads/same"));
        assert!(!ok.contains("refs/heads/rej"));
        assert!(del.contains("refs/heads/gone"));
        assert!(out_s.contains(&format!(" \t{}:refs/heads/main\t", orig.to_hex())));
        assert!(out_s.contains(&format!("!\t{}:refs/heads/rej\t", orig.to_hex())));
    }
}
