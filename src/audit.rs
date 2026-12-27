//! Structured append-only Admin Audit Log (`audit.jsonl`) with size-based rotation,
//! strict secret redaction, graceful degradation to an in-memory 500-entry ring buffer
//! when unwritable, and optional RFC 5424 Syslog forwarding.

use crate::controller::{log_line, rotated_log_path, timestamp_rfc3339_now};
use crate::syslog::SyslogSender;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const AUDIT_RING_CAPACITY: usize = 500;
const AUDIT_MAX_ROTATED_FILES: u32 = 5;
const MAX_FIELD_LEN: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub ts: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub client_ip: String,
    pub action: String,
    pub target: String,
    /// `"ok"` | `"denied"` | `"error"`
    pub result: String,
    pub detail: String,
}

#[derive(Debug)]
struct AuditInner {
    path: Option<PathBuf>,
    max_bytes: u64,
    max_files: u32,
    writable: bool,
    error_reported: bool,
    entries: VecDeque<AuditEntry>,
    syslog: Option<SyslogSender>,
}

/// Thread-safe append-only JSONL audit logger with automatic rotation and in-memory fallback.
#[derive(Debug)]
pub struct AuditLogger {
    inner: Mutex<AuditInner>,
}

impl AuditLogger {
    pub fn new(path: Option<PathBuf>, max_bytes: u64) -> Self {
        Self::with_max_files(path, max_bytes, AUDIT_MAX_ROTATED_FILES)
    }

    pub fn with_max_files(path: Option<PathBuf>, max_bytes: u64, max_files: u32) -> Self {
        let mut entries = VecDeque::with_capacity(AUDIT_RING_CAPACITY);
        if let Some(ref p) = path {
            seed_entries_from_file(p, &mut entries);
        }
        Self {
            inner: Mutex::new(AuditInner {
                path,
                max_bytes,
                max_files,
                writable: true,
                error_reported: false,
                entries,
                syslog: None,
            }),
        }
    }

    pub fn in_memory() -> Self {
        Self::with_max_files(None, 0, 0)
    }

    /// Attach or replace the optional RFC 5424 Syslog forwarder for real-time audit streaming.
    pub fn set_syslog(&self, syslog: Option<SyslogSender>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.syslog = syslog;
        }
    }

    /// Update the backing audit log path and rotation size during a live config reload.
    pub fn update_config(&self, path: Option<PathBuf>, max_bytes: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            let path_changed = guard.path != path;
            guard.path = path;
            guard.max_bytes = max_bytes;
            if path_changed {
                guard.writable = true;
                guard.error_reported = false;
            }
        }
    }

    pub fn is_writable(&self) -> bool {
        self.inner.lock().map(|g| g.writable).unwrap_or(false)
    }

    pub fn path_display(&self) -> Option<String> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.path.as_ref().map(|p| p.display().to_string()))
    }

    /// Append a sanitized audit record to the in-memory ring buffer, rotating JSONL file,
    /// and optional Syslog forwarder.
    pub fn record(
        &self,
        actor: &str,
        client_ip: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: &str,
    ) -> AuditEntry {
        self.record_with_role(actor, None, client_ip, action, target, result, detail)
    }

    /// Append a sanitized audit record carrying an optional RBAC `role` (`viewer`/`operator`/`admin`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_role(
        &self,
        actor: &str,
        role: Option<&str>,
        client_ip: &str,
        action: &str,
        target: &str,
        result: &str,
        detail: &str,
    ) -> AuditEntry {
        let normalized_result = match result.trim().to_ascii_lowercase().as_str() {
            "ok" => "ok",
            "denied" => "denied",
            _ => "error",
        };
        let sanitized_role = role
            .map(|r| sanitize_audit_text(r, 32))
            .filter(|r| !r.is_empty());
        let entry = AuditEntry {
            ts: timestamp_rfc3339_now(),
            actor: sanitize_audit_text(actor, 64),
            role: sanitized_role,
            client_ip: sanitize_audit_text(client_ip, 64),
            action: sanitize_audit_text(action, 80),
            target: sanitize_audit_text(target, 128),
            result: normalized_result.to_string(),
            detail: sanitize_audit_text(detail, MAX_FIELD_LEN),
        };
        self.record_entry(entry.clone());
        entry
    }

    /// Insert a pre-constructed entry (also used for `--demo-ui` fixture seeding).
    pub fn record_entry(&self, entry: AuditEntry) {
        let syslog_target = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.entries.len() >= AUDIT_RING_CAPACITY {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry.clone());

            if let Some(ref path) = guard.path.clone() {
                let max_bytes = guard.max_bytes;
                let max_files = guard.max_files;
                match append_entry_to_file(path, &entry, max_bytes, max_files) {
                    Ok(()) => {
                        guard.writable = true;
                        guard.error_reported = false;
                    }
                    Err(err) => {
                        guard.writable = false;
                        if !guard.error_reported {
                            guard.error_reported = true;
                            log_line(&format!(
                                "Warning: audit log '{}' is not writable ({err}); continuing with {AUDIT_RING_CAPACITY}-entry in-memory ring buffer",
                                path.display()
                            ));
                        }
                    }
                }
            }
            guard.syslog.clone()
        };

        if let Some(syslog) = syslog_target {
            syslog.send_audit(&entry);
        }
    }

    /// Return the most recent audit entries (newest first), clamped to `1..=500`.
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let cap = limit.clamp(1, AUDIT_RING_CAPACITY);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.iter().rev().take(cap).cloned().collect()
    }

    /// Export recent audit entries in JSON Lines format (chronological order).
    pub fn export_jsonl(&self, limit: usize) -> String {
        let mut items = self.recent(limit);
        items.reverse();
        let mut out = String::new();
        for entry in items {
            if let Ok(line) = serde_json::to_string(&entry) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

/// Sanitize audit strings: collapse control characters/newlines, strip common credential
/// patterns (`password=...`, `token=...`, `Bearer ...`, `GenieKey ...`, `dmfc-enc-v1:...`,
/// `dmfc-setup-...`), and bound length.
pub fn sanitize_audit_text(raw: &str, max_len: usize) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let redacted = redact_secret_patterns(single_line.trim());
    if redacted.chars().count() <= max_len {
        redacted
    } else {
        let mut truncated: String = redacted.chars().take(max_len.saturating_sub(3)).collect();
        truncated.push_str("...");
        truncated
    }
}

fn redact_secret_patterns(input: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    let mut redact_next = false;

    for raw_tok in input.split_whitespace() {
        if redact_next {
            tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        let lower = raw_tok.to_ascii_lowercase();
        if lower == "bearer" || lower == "geniekey" || lower == "basic" {
            tokens.push(raw_tok.to_string());
            redact_next = true;
            continue;
        }
        if lower.starts_with("dmfc-enc-v1:") || lower.starts_with("dmfc-setup-") {
            tokens.push("[REDACTED]".to_string());
            continue;
        }
        if let Some((key, _val)) = raw_tok.split_once('=') {
            let key_lower = key.to_ascii_lowercase();
            if key_lower.contains("password")
                || key_lower.contains("passwd")
                || key_lower.contains("secret")
                || key_lower.contains("token")
                || key_lower.contains("user_key")
                || key_lower.contains("routing_key")
                || key_lower.contains("api_key")
            {
                tokens.push(format!("{key}=[REDACTED]"));
                continue;
            }
        }
        if let Some((key, _val)) = raw_tok.split_once(':') {
            let key_lower = key.to_ascii_lowercase();
            if key_lower == "password"
                || key_lower == "token"
                || key_lower == "secret"
                || key_lower == "authorization"
                || key_lower == "x-gotify-key"
            {
                tokens.push(format!("{key}:[REDACTED]"));
                continue;
            }
        }
        tokens.push(raw_tok.to_string());
    }

    tokens.join(" ")
}

fn seed_entries_from_file(path: &Path, out: &mut VecDeque<AuditEntry>) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed) {
            if out.len() >= AUDIT_RING_CAPACITY {
                out.pop_front();
            }
            out.push_back(entry);
        }
    }
}

fn rotate_audit_if_needed(path: &Path, max_bytes: u64, max_files: u32) -> io::Result<()> {
    if max_bytes == 0 {
        return Ok(());
    }
    let current_len = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if current_len < max_bytes {
        return Ok(());
    }

    if max_files == 0 {
        OpenOptions::new().write(true).truncate(true).open(path)?;
        return Ok(());
    }

    let oldest = rotated_log_path(path, max_files);
    if oldest.exists() {
        fs::remove_file(&oldest)?;
    }

    for idx in (1..max_files).rev() {
        let src = rotated_log_path(path, idx);
        let dst = rotated_log_path(path, idx + 1);
        if src.exists() {
            fs::rename(&src, &dst)?;
        }
    }

    let first_backup = rotated_log_path(path, 1);
    fs::rename(path, &first_backup)?;
    Ok(())
}

fn append_entry_to_file(
    path: &Path,
    entry: &AuditEntry,
    max_bytes: u64,
    max_files: u32,
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    rotate_audit_if_needed(path, max_bytes, max_files)?;
    let line = serde_json::to_string(entry)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")?;
    Ok(())
}
