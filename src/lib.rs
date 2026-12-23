//! `jj-bolt` — transparent, zero-friction BLAKE3 integrity for Jujutsu (`jj`),
//! 100% wire-compatible with [`git_bolt`], with native support for both Git
//! SHA-1 (40-hex) and SHA-256 (64-hex) repositories.
//!
//! - [`state`]: atomic local persistence of pre-bolt -> stamped commit mappings
//!   and last-pushed lease translations inside `<git-dir>/jj-bolt-state`.
//! - [`shim`]: `jj-bolt-git`, the transparent `git.executable-path` shim that
//!   verifies fetched refs (with atomic rollback on mismatch) and stamps
//!   unpushed commits on `jj git push` while preserving `change-id`.
//! - [`boundaries`]: cross-boundary BLAKE3 provenance helpers for web forges
//!   (invisible Markdown `<!-- bolt:v2 ... -->` comments), RFC 5322 email patch
//!   headers (`X-Bolt-*`), digest-bound tags, OCI container annotations,
//!   in-toto/SLSA `DigestSet`s, Cargo `[package.metadata.bolt]`, and Python
//!   `pyproject.toml` `[tool.bolt]`.
//! - `refs`: what a ref leads to, and what its name and its tag objects state about it.
//! - [`cli`]: `jj-bolt` user CLI (`enable`, `disable`, `fsck`, `check`, `id`,
//!   `log`, `coverage`, `policy`, `forge-comment`, `verify-forge-comment`,
//!   `patch-headers`, `verify-patch-headers`, `tag-name`, `release-meta`,
//!   `version`).

pub mod boundaries;
pub mod cli;
mod refs;
pub mod shim;
pub mod state;

/// Current experimental pre-1.0 version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Convert a signed process exit status into an `ExitCode`, mapping `0` to
/// `ExitCode::SUCCESS` and clamping any non-zero status to `1..=255` so an
/// out-of-range failure code can never silently truncate to success.
pub fn exit_code_from_i32(code: i32) -> std::process::ExitCode {
    if code == 0 { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::from(u8::try_from(code.clamp(1, 255)).unwrap_or(1)) }
}
