// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

//! Self-update support for the center-driven agent version management.
//!
//! v1 only supports writable "binary" installations: the agent downloads the
//! signed-manifest artifact the center names, verifies its size/sha256,
//! decompresses gzip payloads, smoke-tests `--version`, atomically swaps its
//! own executable and retains the previous binary + SQLite database backup for
//! a single rollback. Package-managed installs (deb/rpm under /usr/bin) are
//! refused with a reason directing the operator to the package manager.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::center::CenterClient;

/// State directory (relative to the config dir, next to agent.db).
pub fn state_dir(db_path: &str) -> PathBuf {
    let parent = Path::new(db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    parent.join("agent-updates")
}

/// Payload of the center's `agent-update` command.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct AgentUpdatePayload {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub compression: String,
    #[serde(default)]
    pub download_path: String,
}

/// Persisted update state (pending confirmation / rollback backup).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UpdateState {
    #[serde(default)]
    pub pending: bool,
    #[serde(default)]
    pub attempted: bool,
    #[serde(default)]
    pub previous_version: String,
    #[serde(default)]
    pub target_version: String,
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub has_backup: bool,
    #[serde(default)]
    pub updated_at: String,
}

/// What the startup hook should do after inspecting the update marker.
#[derive(Debug, Clone, PartialEq)]
pub enum StartupAction {
    None,
    /// First boot of a newly-installed binary: marker switched to attempted;
    /// the caller confirms once the agent reaches its healthy main loop.
    Attempting(String),
    /// Previous boot of the new binary never confirmed: restored the backup.
    Restored(String),
    /// Restore was attempted but failed; running binary continues.
    RestoreFailed(String),
}

/// Result of applying an `agent-update` command.
#[derive(Debug, Clone, PartialEq)]
pub enum ApplyOutcome {
    AlreadyCurrent(String),
    Installed { from_version: String, to_version: String },
}

/// Capability snapshot reported in AgentMeta.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateCapability {
    pub os: String,
    pub arch: String,
    pub install_mode: String,
    pub update_capable: bool,
    pub reason: String,
}

/// Canonical version string: strips legacy prefixes and adds the release `v`
/// prefix for numeric versions (Cargo's `0.2.4` -> `v0.2.4`). Dev builds keep
/// `dev`.
pub fn canonical_version(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return s;
    }
    let lower = s.to_ascii_lowercase();
    for prefix in ["mibee-agent-rs/", "mibee-agent/", "mibee-steward/"] {
        if lower.starts_with(prefix) {
            s = s[prefix.len()..].trim().to_string();
            break;
        }
    }
    if s.is_empty() {
        return s;
    }
    let lower = s.to_ascii_lowercase();
    if lower == "dev" || lower.starts_with("dev-") || lower.starts_with("dev+") {
        return "dev".to_string();
    }
    if s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        return format!("v{s}");
    }
    s
}

/// Platform OS name matching the center's artifact coordinates (Go GOOS).
pub fn os_name() -> String {
    match std::env::consts::OS {
        "macos" => "darwin".to_string(),
        other => other.to_string(),
    }
}

/// Platform architecture matching the center's artifact coordinates (Go GOARCH).
pub fn arch_name() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        "x86" => "386".to_string(),
        "arm" => "arm".to_string(),
        other => other.to_string(),
    }
}

/// True for package-managed system directories (deb/rpm owned binaries).
pub fn is_package_managed_path(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/");
    for prefix in [
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/usr/share/",
        "/snap/",
    ] {
        if s.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Per-call sequence for the writability probe file name. The probe is
/// create-new + remove; a pid-only name collided between concurrent
/// capability() checks in the same process (parallel tests, or a self-update
/// racing the startup check): the second caller saw AlreadyExists and reported
/// the directory as NOT writable.
static WRITE_PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(
        ".write-probe-{}-{}",
        std::process::id(),
        WRITE_PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    match fs::OpenOptions::new().create_new(true).write(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Computes install mode and whether online self-update is safe/applicable.
pub fn capability(db_path: &str) -> UpdateCapability {
    let os = os_name();
    let arch = arch_name();
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => {
            return UpdateCapability {
                os,
                arch,
                install_mode: "unknown".to_string(),
                update_capable: false,
                reason: "cannot determine agent executable path; upgrade manually".to_string(),
            }
        }
    };
    if is_package_managed_path(&exe) {
        return UpdateCapability {
            os,
            arch,
            install_mode: "package".to_string(),
            update_capable: false,
            reason: "managed by the system package manager; upgrade with apt/dnf or your package manager".to_string(),
        };
    }
    #[cfg(not(unix))]
    {
        return UpdateCapability {
            os,
            arch,
            install_mode: "binary".to_string(),
            update_capable: false,
            reason: "online self-update is not supported on this platform; upgrade manually".to_string(),
        };
    }
    #[cfg(unix)]
    {
        let Some(exe_dir) = exe.parent() else {
            return UpdateCapability {
                os,
                arch,
                install_mode: "binary".to_string(),
                update_capable: false,
                reason: "agent executable has no parent directory; upgrade manually".to_string(),
            };
        };
        let cfg_dir = Path::new(db_path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        if !dir_writable(exe_dir) {
            return UpdateCapability {
                os,
                arch,
                install_mode: "binary".to_string(),
                update_capable: false,
                reason: "agent binary directory is not writable; upgrade manually or via the package manager".to_string(),
            };
        }
        if !dir_writable(&cfg_dir) || !dir_writable(&state_dir(db_path)) {
            return UpdateCapability {
                os,
                arch,
                install_mode: "binary".to_string(),
                update_capable: false,
                reason: "agent config directory is not writable; upgrade manually or via the package manager".to_string(),
            };
        }
        UpdateCapability {
            os,
            arch,
            install_mode: "binary".to_string(),
            update_capable: true,
            reason: String::new(),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn validate_payload(payload: &AgentUpdatePayload) -> Result<(), String> {
    if payload.version.trim().is_empty() {
        return Err("update payload missing version".to_string());
    }
    if payload.os.trim().to_ascii_lowercase() != os_name() || payload.arch.trim().to_ascii_lowercase() != arch_name() {
        return Err(format!(
            "update artifact {} {} does not match this agent ({})",
            payload.os,
            payload.arch,
            format!("{}/{}", os_name(), arch_name())
        ));
    }
    let filename = payload.filename.trim();
    if filename.is_empty() || filename == "." || filename == ".." || filename.contains('/') || filename.contains('\\') {
        return Err("update payload has an invalid filename".to_string());
    }
    let sha = payload.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("update payload sha256 must be 64 hex characters".to_string());
    }
    if payload.size == 0 {
        return Err("update payload size must be positive".to_string());
    }
    match payload.compression.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "gzip" => {}
        other => return Err(format!("unsupported artifact compression {other:?}")),
    }
    let path = payload.download_path.trim();
    if !path.starts_with("/api/v1/agents/update/artifacts/") || path.contains("..") || path.contains('\\') {
        return Err("update payload has an invalid download_path".to_string());
    }
    Ok(())
}

/// Verifies compressed artifact size + sha256 and decompresses gzip payloads.
pub fn verify_and_decompress(bytes: &[u8], payload: &AgentUpdatePayload) -> Result<Vec<u8>, String> {
    if bytes.len() as u64 != payload.size {
        return Err(format!(
            "artifact size mismatch: downloaded {} bytes, expected {}",
            bytes.len(),
            payload.size
        ));
    }
    let got = sha256_hex(bytes);
    let want = payload.sha256.trim().to_ascii_lowercase();
    if got != want {
        return Err(format!("artifact sha256 mismatch: got {got}, expected {want}"));
    }
    match payload.compression.trim().to_ascii_lowercase().as_str() {
        "gzip" => {
            let mut dec = flate2::read::GzDecoder::new(bytes);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("decompress gzip artifact: {e}"))?;
            if out.is_empty() {
                return Err("decompressed artifact is empty".to_string());
            }
            Ok(out)
        }
        _ => Ok(bytes.to_vec()),
    }
}

/// Runs the candidate binary with `--version` and checks its identity/version.
pub fn smoke_test_binary(path: &Path, expected_version: &str) -> Result<(), String> {
    let out = std::process::Command::new(path)
        .arg("--version")
        .output()
        .map_err(|e| format!("smoke test: failed to execute candidate: {e}"))?;
    if !out.status.success() {
        return Err(format!("smoke test: candidate --version exited with {}", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if !trimmed.contains("mibee-agent") {
        return Err("smoke test: candidate --version output does not identify mibee-agent".to_string());
    }
    let want = canonical_version(expected_version);
    let want_bare = want.trim_start_matches('v');
    if !trimmed.contains(&want) && !trimmed.contains(want_bare) {
        return Err(format!("smoke test: candidate reported {trimmed:?}, expected {want}"));
    }
    Ok(())
}

fn set_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = fs::metadata(path)
            .map_err(|e| format!("metadata {}: {e}", path.display()))?
            .permissions();
        perm.set_mode(0o755);
        fs::set_permissions(path, perm).map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_file_atomic(path: &Path, bytes: &[u8], executable: bool) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| format!("no parent directory for {}", path.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}", dir.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if executable {
        if let Err(e) = set_executable(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    Ok(())
}

fn read_state(sdir: &Path) -> UpdateState {
    let path = sdir.join("state.json");
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => UpdateState::default(),
    }
}

fn write_state(sdir: &Path, st: &UpdateState) -> Result<(), String> {
    fs::create_dir_all(sdir).map_err(|e| format!("create state dir: {e}"))?;
    let raw = serde_json::to_vec_pretty(st).map_err(|e| format!("serialize update state: {e}"))?;
    write_file_atomic(&sdir.join("state.json"), &raw, false)
}

fn db_file_name(db_path: &str) -> String {
    Path::new(db_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "agent.db".to_string())
}

fn backup_exe_and_db(exe: &Path, db_path: &str, sdir: &Path) -> Result<(), String> {
    fs::create_dir_all(sdir).map_err(|e| format!("create state dir: {e}"))?;
    let current = fs::read(exe).map_err(|e| format!("read current agent binary: {e}"))?;
    let backup_bin_tmp = sdir.join("previous-agent.tmp");
    fs::write(&backup_bin_tmp, &current).map_err(|e| format!("write previous binary backup: {e}"))?;
    set_executable(&backup_bin_tmp)?;
    fs::rename(&backup_bin_tmp, sdir.join("previous-agent"))
        .map_err(|e| format!("commit previous binary backup: {e}"))?;

    let db_dir_tmp = sdir.join("previous-db.tmp");
    let _ = fs::remove_dir_all(&db_dir_tmp);
    fs::create_dir_all(&db_dir_tmp).map_err(|e| format!("create db backup dir: {e}"))?;
    let main = Path::new(db_path);
    if main.is_file() {
        let name = db_file_name(db_path);
        fs::copy(main, db_dir_tmp.join(&name)).map_err(|e| format!("backup agent db: {e}"))?;
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{db_path}{suffix}"));
            if side.is_file() {
                fs::copy(&side, db_dir_tmp.join(format!("{name}{suffix}")))
                    .map_err(|e| format!("backup agent db{suffix}: {e}"))?;
            }
        }
    } else {
        return Err(format!("agent database {} is missing; cannot create rollback backup", db_path));
    }
    let db_dir = sdir.join("previous-db");
    let _ = fs::remove_dir_all(&db_dir);
    fs::rename(&db_dir_tmp, &db_dir).map_err(|e| format!("commit db backup: {e}"))?;
    Ok(())
}

fn restore_db_files(db_path: &str, backup_dir: &Path) -> Result<(), String> {
    let name = db_file_name(db_path);
    let backup_main = backup_dir.join(&name);
    if !backup_main.is_file() {
        return Err("previous database backup is missing".to_string());
    }
    let main = Path::new(db_path);
    let dir = main
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    fs::create_dir_all(&dir).map_err(|e| format!("create db dir: {e}"))?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(PathBuf::from(format!("{db_path}{suffix}")));
    }
    let bytes = fs::read(&backup_main).map_err(|e| format!("read db backup: {e}"))?;
    write_file_atomic(main, &bytes, false)?;
    for suffix in ["-wal", "-shm"] {
        let backup_side = backup_dir.join(format!("{name}{suffix}"));
        if backup_side.is_file() {
            let bytes = fs::read(&backup_side).map_err(|e| format!("read db backup{suffix}: {e}"))?;
            let target = PathBuf::from(format!("{db_path}{suffix}"));
            write_file_atomic(&target, &bytes, false)?;
        }
    }
    Ok(())
}

/// Writes the candidate, smoke-tests it, retains backups and atomically swaps
/// the executable. The caller re-execs afterwards.
pub fn install_swap(
    exe: &Path,
    db_path: &str,
    candidate: &[u8],
    current_version: &str,
    target_version: &str,
) -> Result<(), String> {
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "agent executable has no parent directory".to_string())?;
    let sdir = state_dir(db_path);
    fs::create_dir_all(exe_dir).map_err(|e| format!("create binary dir: {e}"))?;
    fs::create_dir_all(&sdir).map_err(|e| format!("create state dir: {e}"))?;
    let fname = exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mibee-agent".to_string());
    let tmp = exe_dir.join(format!(".{fname}.new-{}", std::process::id()));
    fs::write(&tmp, candidate).map_err(|e| format!("write candidate binary: {e}"))?;
    set_executable(&tmp)?;
    if let Err(e) = smoke_test_binary(&tmp, target_version) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = backup_exe_and_db(exe, db_path, &sdir) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let st = UpdateState {
        pending: true,
        attempted: false,
        previous_version: canonical_version(current_version),
        target_version: canonical_version(target_version),
        current_version: canonical_version(target_version),
        has_backup: true,
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(e) = write_state(&sdir, &st) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, exe) {
        let _ = fs::remove_file(&tmp);
        let _ = write_state(&sdir, &UpdateState::default());
        return Err(format!("swap agent binary: {e}"));
    }
    Ok(())
}

/// Restores the locally retained previous binary + database backup.
pub fn restore_previous_with_exe(exe: &Path, db_path: &str) -> Result<String, String> {
    let sdir = state_dir(db_path);
    let st = read_state(&sdir);
    let backup_bin = sdir.join("previous-agent");
    let backup_db = sdir.join("previous-db");
    if !st.has_backup || !backup_bin.is_file() || !backup_db.join(db_file_name(db_path)).is_file() {
        return Err(
            "no previous version backup available on this agent; rollback requires a locally retained previous binary and database backup"
                .to_string(),
        );
    }
    let bytes = fs::read(&backup_bin).map_err(|e| format!("read previous binary backup: {e}"))?;
    if bytes.is_empty() {
        return Err("previous binary backup is empty".to_string());
    }
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "agent executable has no parent directory".to_string())?;
    fs::create_dir_all(exe_dir).map_err(|e| format!("create binary dir: {e}"))?;
    let fname = exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mibee-agent".to_string());
    let tmp = exe_dir.join(format!(".{fname}.rollback-{}", std::process::id()));
    fs::write(&tmp, &bytes).map_err(|e| format!("write rollback candidate: {e}"))?;
    set_executable(&tmp)?;
    if let Err(e) = restore_db_files(db_path, &backup_db) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, exe) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("restore previous binary: {e}"));
    }
    let restored = if st.previous_version.is_empty() {
        "previous".to_string()
    } else {
        canonical_version(&st.previous_version)
    };
    let next = UpdateState {
        current_version: restored.clone(),
        ..Default::default()
    };
    let _ = write_state(&sdir, &next);
    let _ = fs::remove_file(&backup_bin);
    let _ = fs::remove_dir_all(&backup_db);
    Ok(restored)
}

/// Startup hook: confirms a pending update first boot or auto-restores when
/// the previous boot of the new binary never reached the healthy point.
pub fn startup_check_with_exe(exe: &Path, db_path: &str, current_version: &str) -> StartupAction {
    let sdir = state_dir(db_path);
    let mut st = read_state(&sdir);
    if !st.pending {
        return StartupAction::None;
    }
    let cur = canonical_version(current_version);
    let target = canonical_version(&st.target_version);
    if cur != target {
        // Not the pending target binary (e.g. service started the old binary
        // after an interrupted swap). Clear the marker, keep the backup.
        if cur == canonical_version(&st.previous_version) {
            st.pending = false;
            st.attempted = false;
            let _ = write_state(&sdir, &st);
        }
        return StartupAction::None;
    }
    if !st.attempted {
        st.attempted = true;
        let _ = write_state(&sdir, &st);
        return StartupAction::Attempting(cur);
    }
    match restore_previous_with_exe(exe, db_path) {
        Ok(prev) => StartupAction::Restored(prev),
        Err(e) => StartupAction::RestoreFailed(e),
    }
}

/// Startup hook using the running executable.
pub fn startup_check(db_path: &str, current_version: &str) -> StartupAction {
    match std::env::current_exe() {
        Ok(exe) => startup_check_with_exe(&exe, db_path, current_version),
        Err(e) => {
            let sdir = state_dir(db_path);
            let st = read_state(&sdir);
            if st.pending {
                StartupAction::RestoreFailed(format!("cannot determine executable for restore: {e}"))
            } else {
                StartupAction::None
            }
        }
    }
}

/// Marks the new binary healthy (called once the agent reaches its main loop).
pub fn confirm_update(db_path: &str, current_version: &str) -> bool {
    let sdir = state_dir(db_path);
    let mut st = read_state(&sdir);
    if !st.pending {
        return false;
    }
    let cur = canonical_version(current_version);
    if cur != canonical_version(&st.target_version) {
        return false;
    }
    st.pending = false;
    st.attempted = false;
    st.current_version = cur;
    let _ = write_state(&sdir, &st);
    true
}

/// Validates, downloads, verifies, smoke-tests and installs the artifact named
/// by a center `agent-update` command. Returns whether a re-exec is required.
pub async fn apply_update(
    client: &CenterClient,
    db_path: &str,
    payload: &AgentUpdatePayload,
    current_version: &str,
) -> Result<ApplyOutcome, String> {
    validate_payload(payload)?;
    let target = canonical_version(&payload.version);
    let current = canonical_version(current_version);
    if target == current {
        return Ok(ApplyOutcome::AlreadyCurrent(target));
    }
    let cap = capability(db_path);
    if !cap.update_capable {
        let reason = if cap.reason.is_empty() {
            "agent cannot self-update".to_string()
        } else {
            cap.reason
        };
        return Err(format!("agent cannot self-update: {reason}"));
    }
    let bytes = client
        .download_agent_artifact(payload.download_path.trim())
        .await
        .map_err(|e| format!("download artifact: {e}"))?;
    let candidate = verify_and_decompress(&bytes, payload)?;
    let exe = std::env::current_exe().map_err(|e| format!("resolve agent executable: {e}"))?;
    install_swap(&exe, db_path, &candidate, current_version, &payload.version)?;
    Ok(ApplyOutcome::Installed {
        from_version: current,
        to_version: target,
    })
}

/// Restores the locally retained previous binary + DB backup. Returns the
/// restored version; the caller re-execs afterwards.
pub fn rollback(db_path: &str, current_version: &str) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("resolve agent executable: {e}"))?;
    let cap = capability(db_path);
    if cap.install_mode == "package" {
        return Err(format!(
            "agent cannot self-rollback: {}",
            cap.reason
        ));
    }
    let restored = restore_previous_with_exe(&exe, db_path)?;
    let _ = current_version;
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn canonical_version_normalizes_prefixes_and_tags() {
        assert_eq!(canonical_version("v0.11.0"), "v0.11.0");
        assert_eq!(canonical_version("0.11.0"), "v0.11.0");
        assert_eq!(canonical_version("mibee-agent-rs/0.2.4"), "v0.2.4");
        assert_eq!(canonical_version("mibee-agent/v0.10.0"), "v0.10.0");
        assert_eq!(canonical_version("mibee-agent-rs/dev"), "dev");
        assert_eq!(canonical_version("dev-abc"), "dev");
        assert_eq!(canonical_version(""), "");
    }

    #[test]
    fn platform_names_are_center_coordinates() {
        assert_eq!(os_name(), match std::env::consts::OS {
            "macos" => "darwin".to_string(),
            other => other.to_string(),
        });
        assert!(!arch_name().is_empty());
        assert!(!os_name().is_empty());
    }

    #[test]
    fn package_paths_detected() {
        assert!(is_package_managed_path(Path::new("/usr/bin/mibee-agent")));
        assert!(is_package_managed_path(Path::new("/usr/sbin/mibee-agent")));
        assert!(!is_package_managed_path(Path::new("/opt/mibee/mibee-agent")));
        assert!(!is_package_managed_path(Path::new("/home/user/bin/mibee-agent")));
    }

    #[test]
    fn capability_writable_binary_dir_is_update_capable() {
        // The test binary normally lives in a writable target dir; force the
        // check via a temporary db path in a writable temp dir.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let cap = capability(db.to_str().unwrap());
        if is_package_managed_path(&std::env::current_exe().unwrap()) {
            assert_eq!(cap.install_mode, "package");
            assert!(!cap.update_capable);
        } else {
            assert_eq!(cap.install_mode, "binary");
            assert!(cap.update_capable, "reason={}", cap.reason);
            assert!(cap.reason.is_empty());
        }
    }

    #[test]
    fn verify_and_decompress_checks_size_hash_and_gzip() {
        let payload_bytes = b"#!/bin/sh
echo mibee-agent v0.3.0
";
        let comp = gzip(payload_bytes);
        let payload = AgentUpdatePayload {
            version: "v0.3.0".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "mibee-agent-linux-amd64.gz".into(),
            sha256: sha256_hex(&comp),
            size: comp.len() as u64,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        let out = verify_and_decompress(&comp, &payload).unwrap();
        assert_eq!(out, payload_bytes);

        let mut bad_size = payload.clone();
        bad_size.size += 1;
        assert!(verify_and_decompress(&comp, &bad_size).unwrap_err().contains("size mismatch"));

        let mut bad_hash = payload.clone();
        bad_hash.sha256 = "0".repeat(64);
        assert!(verify_and_decompress(&comp, &bad_hash).unwrap_err().contains("sha256 mismatch"));

        let mut plain = payload.clone();
        plain.compression = "none".into();
        plain.size = 4;
        plain.sha256 = sha256_hex(b"test");
        assert_eq!(verify_and_decompress(b"test", &plain).unwrap(), b"test");
    }

    #[test]
    fn payload_validation_rejects_bad_shapes() {
        let good = AgentUpdatePayload {
            version: "v0.3.0".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "mibee-agent-linux-amd64.gz".into(),
            sha256: "a".repeat(64),
            size: 10,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        assert!(validate_payload(&good).is_ok());

        let mut bad = good.clone();
        bad.os = "plan9".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.filename = "../evil".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.download_path = "http://evil.example/x".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.download_path = "/api/v1/agents/update/artifacts/../../etc/passwd".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.compression = "bzip2".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.sha256 = "xyz".into();
        assert!(validate_payload(&bad).is_err());

        let mut bad = good.clone();
        bad.size = 0;
        assert!(validate_payload(&bad).is_err());
    }

    #[test]
    fn smoke_test_checks_identity_and_version() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good");
        fs::write(&good, "#!/bin/sh
echo 'mibee-agent v0.3.0'
").unwrap();
        set_executable(&good).unwrap();
        assert!(smoke_test_binary(&good, "v0.3.0").is_ok());
        assert!(smoke_test_binary(&good, "0.3.0").is_ok());
        assert!(smoke_test_binary(&good, "v0.4.0").is_err());

        let wrong = dir.path().join("wrong");
        fs::write(&wrong, "#!/bin/sh
echo 'something-else v0.3.0'
").unwrap();
        set_executable(&wrong).unwrap();
        assert!(smoke_test_binary(&wrong, "v0.3.0").is_err());

        let failing = dir.path().join("failing");
        fs::write(&failing, "#!/bin/sh
exit 3
").unwrap();
        set_executable(&failing).unwrap();
        assert!(smoke_test_binary(&failing, "v0.3.0").is_err());

        let missing = dir.path().join("missing");
        assert!(smoke_test_binary(&missing, "v0.3.0").is_err());
    }

    #[test]
    fn install_swap_confirm_and_rollback_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        let db = dir.path().join("agent.db");
        fs::write(&exe, "#!/bin/sh
echo 'mibee-agent v0.2.0'
").unwrap();
        set_executable(&exe).unwrap();
        fs::write(&db, b"old-db").unwrap();
        let db_s = db.to_str().unwrap();

        let candidate = b"#!/bin/sh
echo 'mibee-agent v0.3.0'
";
        install_swap(&exe, db_s, candidate, "v0.2.0", "v0.3.0").unwrap();
        assert_eq!(fs::read(&exe).unwrap(), candidate);
        assert_eq!(fs::read(&db).unwrap(), b"old-db");

        // First boot of the new binary -> Attempting.
        assert_eq!(
            startup_check_with_exe(&exe, db_s, "v0.3.0"),
            StartupAction::Attempting("v0.3.0".into())
        );
        // Healthy main loop confirms; backup remains for manual rollback.
        assert!(confirm_update(db_s, "v0.3.0"));
        assert!(!confirm_update(db_s, "v0.3.0"));
        fs::write(&db, b"new-db").unwrap();
        let restored = restore_previous_with_exe(&exe, db_s).unwrap();
        assert_eq!(restored, "v0.2.0");
        assert_eq!(fs::read(&exe).unwrap(), b"#!/bin/sh
echo 'mibee-agent v0.2.0'
");
        assert_eq!(fs::read(&db).unwrap(), b"old-db");
        // Backup consumed: a second rollback is refused.
        assert!(restore_previous_with_exe(&exe, db_s).is_err());
        // No pending marker after rollback.
        assert_eq!(startup_check_with_exe(&exe, db_s, "v0.2.0"), StartupAction::None);
    }

    #[test]
    fn unconfirmed_update_auto_restores_on_next_boot() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        let db = dir.path().join("agent.db");
        fs::write(&exe, "#!/bin/sh
echo 'mibee-agent v0.2.0'
").unwrap();
        set_executable(&exe).unwrap();
        fs::write(&db, b"old-db").unwrap();
        let db_s = db.to_str().unwrap();
        let candidate = b"#!/bin/sh
echo 'mibee-agent v0.3.0'
";
        install_swap(&exe, db_s, candidate, "v0.2.0", "v0.3.0").unwrap();

        // New binary boots once (attempted) then crashes before confirming.
        assert_eq!(
            startup_check_with_exe(&exe, db_s, "v0.3.0"),
            StartupAction::Attempting("v0.3.0".into())
        );
        fs::write(&db, b"new-db").unwrap();
        assert_eq!(
            startup_check_with_exe(&exe, db_s, "v0.3.0"),
            StartupAction::Restored("v0.2.0".into())
        );
        assert_eq!(fs::read(&exe).unwrap(), b"#!/bin/sh
echo 'mibee-agent v0.2.0'
");
        assert_eq!(fs::read(&db).unwrap(), b"old-db");
    }

    #[test]
    fn pending_marker_for_other_version_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        let db = dir.path().join("agent.db");
        fs::write(&exe, "old").unwrap();
        fs::write(&db, b"old-db").unwrap();
        let db_s = db.to_str().unwrap();
        install_swap(&exe, db_s, b"#!/bin/sh
echo 'mibee-agent v0.3.0'
", "v0.2.0", "v0.3.0").unwrap();
        // Old binary starts (swap interrupted) -> marker cleared, no restore.
        assert_eq!(startup_check_with_exe(&exe, db_s, "v0.2.0"), StartupAction::None);
        let st = read_state(&state_dir(db_s));
        assert!(!st.pending);
        assert!(st.has_backup);
    }

    #[test]
    fn install_swap_rejects_bad_smoke_test_and_missing_db() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "old").unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let db_s = db.to_str().unwrap();
        // Wrong version in candidate -> smoke test fails, exe untouched.
        let err = install_swap(&exe, db_s, b"#!/bin/sh
echo 'mibee-agent v9.0.0'
", "v0.2.0", "v0.3.0")
            .unwrap_err();
        assert!(err.contains("smoke test"), "{err}");
        assert_eq!(fs::read(&exe).unwrap(), b"old");

        // Missing DB -> backup refused, exe untouched.
        let missing_db = dir.path().join("missing.db");
        let err = install_swap(
            &exe,
            missing_db.to_str().unwrap(),
            b"#!/bin/sh
echo 'mibee-agent v0.3.0'
",
            "v0.2.0",
            "v0.3.0",
        )
        .unwrap_err();
        assert!(err.contains("missing"), "{err}");
        assert_eq!(fs::read(&exe).unwrap(), b"old");
    }

    #[test]
    fn apply_update_already_current_short_circuits() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let payload = AgentUpdatePayload {
            version: "0.2.4".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "mibee-agent-linux-amd64.gz".into(),
            sha256: "a".repeat(64),
            size: 10,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        // No network client is exercised for already-current / invalid payloads.
        let client = CenterClient::new("http://127.0.0.1:1".into(), "t".into(), std::time::Duration::from_millis(50));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let out = rt.block_on(apply_update(&client, db.to_str().unwrap(), &payload, "mibee-agent-rs/0.2.4"));
        assert_eq!(out.unwrap(), ApplyOutcome::AlreadyCurrent("v0.2.4".into()));

        let mut bad = payload;
        bad.os = "plan9".into();
        let err = rt.block_on(apply_update(&client, db.to_str().unwrap(), &bad, "v0.2.0")).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn canonical_version_prefix_only_becomes_empty() {
        assert_eq!(canonical_version("mibee-agent-rs/"), "");
        assert_eq!(canonical_version("   "), "");
    }

    #[test]
    fn dir_writable_false_when_parent_is_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        assert!(!dir_writable(&file.join("child")));
        assert!(dir_writable(dir.path()));
    }

    #[test]
    fn validate_payload_rejects_empty_version_dot_filename_and_backslash_path() {
        let mut p = AgentUpdatePayload {
            version: "  ".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "a".into(),
            sha256: "a".repeat(64),
            size: 1,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        assert!(validate_payload(&p).unwrap_err().contains("missing version"));
        p.version = "v0.3.0".into();
        p.filename = ".".into();
        assert!(validate_payload(&p).is_err());
        p.filename = "a".into();
        p.download_path = "/api/v1/agents/update/artifacts/linux/amd64\\evil".into();
        assert!(validate_payload(&p).is_err());
    }

    #[test]
    fn verify_and_decompress_rejects_empty_and_corrupt_gzip() {
        let gz_empty = gzip(b"");
        let mut payload = AgentUpdatePayload {
            version: "v0.3.0".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "a.gz".into(),
            sha256: sha256_hex(&gz_empty),
            size: gz_empty.len() as u64,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        assert!(verify_and_decompress(&gz_empty, &payload)
            .unwrap_err()
            .contains("empty"));

        // Corrupt the trailing CRC32 so the gzip stream fails its checksum.
        let mut broken = gzip(b"hello world").to_vec();
        let n = broken.len();
        broken[n - 4] ^= 0xff;
        payload.sha256 = sha256_hex(&broken);
        payload.size = broken.len() as u64;
        assert!(verify_and_decompress(&broken, &payload)
            .unwrap_err()
            .contains("decompress"));
    }

    #[test]
    fn write_file_atomic_errors_when_rename_target_is_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("targetdir");
        fs::create_dir(&target).unwrap();
        let err = write_file_atomic(&target, b"x", false).unwrap_err();
        assert!(err.contains("rename"), "{err}");
    }

    #[test]
    fn read_state_corrupt_json_falls_back_to_default() {
        let dir = tempfile::tempdir().unwrap();
        let sdir = dir.path().join("agent-updates");
        fs::create_dir_all(&sdir).unwrap();
        fs::write(sdir.join("state.json"), b"{not json").unwrap();
        assert_eq!(read_state(&sdir), UpdateState::default());
    }

    #[test]
    fn backup_and_restore_carry_sqlite_side_files() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        let db = dir.path().join("agent.db");
        fs::write(&exe, "old").unwrap();
        set_executable(&exe).unwrap();
        fs::write(&db, b"main-db").unwrap();
        let db_s = db.to_str().unwrap();
        fs::write(format!("{db_s}-wal"), b"wal").unwrap();
        fs::write(format!("{db_s}-shm"), b"shm").unwrap();
        install_swap(&exe, db_s, b"#!/bin/sh\necho 'mibee-agent v0.3.0'\n", "v0.2.0", "v0.3.0").unwrap();
        // Simulate the new binary writing a fresh DB + side files.
        fs::write(&db, b"new-db").unwrap();
        fs::write(format!("{db_s}-wal"), b"new-wal").unwrap();
        let restored = restore_previous_with_exe(&exe, db_s).unwrap();
        assert_eq!(restored, "v0.2.0");
        assert_eq!(fs::read(&db).unwrap(), b"main-db");
        assert_eq!(fs::read(format!("{db_s}-wal")).unwrap(), b"wal");
        assert_eq!(fs::read(format!("{db_s}-shm")).unwrap(), b"shm");
    }

    #[test]
    fn restore_db_files_missing_backup_is_error() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("empty-backup");
        fs::create_dir_all(&backup).unwrap();
        let db = dir.path().join("agent.db");
        let err = restore_db_files(db.to_str().unwrap(), &backup).unwrap_err();
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn restore_previous_rejects_empty_binary_backup() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "old").unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let sdir = state_dir(db.to_str().unwrap());
        fs::create_dir_all(sdir.join("previous-db")).unwrap();
        fs::write(sdir.join("previous-agent"), b"").unwrap();
        fs::write(sdir.join("previous-db").join("agent.db"), b"old-db").unwrap();
        let st = UpdateState {
            pending: true,
            attempted: true,
            previous_version: "v0.2.0".into(),
            target_version: "v0.3.0".into(),
            has_backup: true,
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        let err = restore_previous_with_exe(&exe, db.to_str().unwrap()).unwrap_err();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn startup_check_failed_restore_reports_restore_failed() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "#!/bin/sh\necho 'mibee-agent v0.3.0'\n").unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let sdir = state_dir(db.to_str().unwrap());
        let st = UpdateState {
            pending: true,
            attempted: true,
            previous_version: "v0.2.0".into(),
            target_version: "v0.3.0".into(),
            has_backup: false,
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        assert!(matches!(
            startup_check_with_exe(&exe, db.to_str().unwrap(), "v0.3.0"),
            StartupAction::RestoreFailed(_)
        ));
    }

    #[test]
    fn startup_check_without_pending_is_none_and_confirm_mismatch_false() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let db_s = db.to_str().unwrap();
        assert_eq!(startup_check(db_s, "v0.2.0"), StartupAction::None);

        let sdir = state_dir(db_s);
        let st = UpdateState {
            pending: true,
            attempted: false,
            previous_version: "v0.2.0".into(),
            target_version: "v0.3.0".into(),
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        assert!(!confirm_update(db_s, "v0.2.0"), "version mismatch must not confirm");
        assert!(read_state(&sdir).pending);
    }

    #[test]
    fn rollback_without_backup_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let err = rollback(db.to_str().unwrap(), "v0.2.0").unwrap_err();
        assert!(err.contains("no previous version backup"), "{err}");
    }

    #[test]
    fn restore_previous_when_previous_version_unknown_reports_previous() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "old-exe").unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let sdir = state_dir(db.to_str().unwrap());
        fs::create_dir_all(sdir.join("previous-db")).unwrap();
        fs::write(sdir.join("previous-agent"), b"prev-exe").unwrap();
        fs::write(sdir.join("previous-db").join("agent.db"), b"old-db").unwrap();
        let st = UpdateState {
            pending: true,
            attempted: true,
            previous_version: String::new(),
            target_version: "v0.3.0".into(),
            has_backup: true,
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        let restored = restore_previous_with_exe(&exe, db.to_str().unwrap()).unwrap();
        assert_eq!(restored, "previous");
        assert_eq!(fs::read(&exe).unwrap(), b"prev-exe");
    }

    #[test]
    fn restore_previous_reports_db_restore_failure() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "old-exe").unwrap();
        // db path occupied by a directory: backup present, but restoring the
        // file over a directory fails inside restore_db_files.
        let db = dir.path().join("agent.db");
        fs::create_dir(&db).unwrap();
        let sdir = state_dir(db.to_str().unwrap());
        fs::create_dir_all(sdir.join("previous-db")).unwrap();
        fs::write(sdir.join("previous-agent"), b"prev-exe").unwrap();
        fs::write(sdir.join("previous-db").join("agent.db"), b"old-db").unwrap();
        let st = UpdateState {
            pending: true,
            attempted: true,
            previous_version: "v0.2.0".into(),
            target_version: "v0.3.0".into(),
            has_backup: true,
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        let err = restore_previous_with_exe(&exe, db.to_str().unwrap()).unwrap_err();
        assert!(err.contains("rename"), "{err}");
        assert_eq!(fs::read(&exe).unwrap(), b"old-exe", "binary untouched on db restore failure");
    }

    #[test]
    fn restore_previous_reports_binary_rename_failure() {
        let dir = tempfile::tempdir().unwrap();
        // exe path is a directory: the final rename fails after db restore.
        let exe = dir.path().join("mibee-agent");
        fs::create_dir(&exe).unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let sdir = state_dir(db.to_str().unwrap());
        fs::create_dir_all(sdir.join("previous-db")).unwrap();
        fs::write(sdir.join("previous-agent"), b"prev-exe").unwrap();
        fs::write(sdir.join("previous-db").join("agent.db"), b"old-db").unwrap();
        let st = UpdateState {
            pending: true,
            attempted: true,
            previous_version: "v0.2.0".into(),
            target_version: "v0.3.0".into(),
            has_backup: true,
            ..Default::default()
        };
        write_state(&sdir, &st).unwrap();
        let err = restore_previous_with_exe(&exe, db.to_str().unwrap()).unwrap_err();
        assert!(err.contains("restore previous binary"), "{err}");
        assert_eq!(fs::read(&db).unwrap(), b"old-db", "db was restored before binary rename");
    }

    #[test]
    fn install_swap_refuses_when_state_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("mibee-agent");
        fs::write(&exe, "old").unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        // Pre-create state.json as a directory so persisting the pending marker fails.
        let sdir = state_dir(db.to_str().unwrap());
        fs::create_dir_all(sdir.join("state.json")).unwrap();
        let err = install_swap(
            &exe,
            db.to_str().unwrap(),
            b"#!/bin/sh
echo 'mibee-agent v0.3.0'
",
            "v0.2.0",
            "v0.3.0",
        )
        .unwrap_err();
        assert!(err.contains("rename"), "{err}");
        assert_eq!(fs::read(&exe).unwrap(), b"old", "binary untouched");
    }

    #[test]
    fn apply_update_download_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agent.db");
        fs::write(&db, b"db").unwrap();
        let db_s = db.to_str().unwrap();
        let payload = AgentUpdatePayload {
            version: "v9.9.9".into(),
            os: os_name(),
            arch: arch_name(),
            filename: "mibee-agent.gz".into(),
            sha256: "a".repeat(64),
            size: 10,
            compression: "gzip".into(),
            download_path: "/api/v1/agents/update/artifacts/linux/amd64".into(),
        };
        let client = CenterClient::new("http://127.0.0.1:1".into(), "t".into(), std::time::Duration::from_millis(50));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let err = rt.block_on(apply_update(&client, db_s, &payload, "v0.2.0")).unwrap_err();
        if capability(db_s).update_capable {
            assert!(err.contains("download artifact"), "{err}");
        } else {
            assert!(err.contains("cannot self-update"), "{err}");
        }
    }
}
