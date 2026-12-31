#![allow(unsafe_code)]

use crate::error::CowError;
use crate::pool::validate_fork_label;
use crate::{ForkId, WorkspacePool};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Maximum forks allowed in a single range expansion or parallel execution batch.
pub const MAX_EXEC_FORKS: usize = 256;

/// Default maximum bytes captured per subprocess output stream (`stdout` and `stderr` independently).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Configuration for parallel command execution across forks.
#[derive(Clone, Debug)]
pub struct ExecConfig {
    pub parallel: usize,
    pub max_output_bytes: usize,
    pub timeout_secs: Option<u64>,
    pub clean_env: bool,
}

impl Default for ExecConfig {
    fn default() -> Self {
        Self {
            parallel: 8,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            timeout_secs: None,
            clean_env: false,
        }
    }
}

/// Captured outcome of running a subprocess inside one isolated fork.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecResult {
    pub fork_id: ForkId,
    pub exit_code: i32,
    pub timed_out: bool,
    pub elapsed_ms: f64,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
}

/// Parses comma-separated fork IDs and inclusive ranges like `agent-0..agent-15`.
pub fn parse_fork_selector(spec: &str) -> Result<Vec<ForkId>, CowError> {
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((left, right)) = split_range(token) {
            let (p1, n1) = split_numeric_suffix(left)
                .ok_or_else(|| CowError::InvalidForkLabel(token.to_string()))?;
            let (p2, n2) = split_numeric_suffix(right)
                .ok_or_else(|| CowError::InvalidForkLabel(token.to_string()))?;
            if p1 != p2 || n2 < n1 {
                return Err(CowError::InvalidForkLabel(token.to_string()));
            }
            let count = n2 - n1 + 1;
            if out.len() + count > MAX_EXEC_FORKS {
                return Err(CowError::LimitExceeded(format!(
                    "fork selector exceeds limit {MAX_EXEC_FORKS}"
                )));
            }
            for idx in n1..=n2 {
                let label = format!("{p1}{idx}");
                validate_fork_label(&label)?;
                out.push(ForkId(label));
            }
        } else {
            validate_fork_label(token)?;
            if out.len() >= MAX_EXEC_FORKS {
                return Err(CowError::LimitExceeded(format!(
                    "fork selector exceeds limit {MAX_EXEC_FORKS}"
                )));
            }
            out.push(ForkId(token.to_string()));
        }
    }
    if out.is_empty() {
        return Err(CowError::InvalidForkLabel(spec.to_string()));
    }
    Ok(out)
}

fn split_range(token: &str) -> Option<(&str, &str)> {
    if let Some((l, r)) = token.split_once("..=") {
        Some((l, r))
    } else {
        token.split_once("..")
    }
}

fn split_numeric_suffix(s: &str) -> Option<(&str, usize)> {
    let first_digit = s
        .bytes()
        .rposition(|b| !b.is_ascii_digit())
        .map_or(0, |i| i + 1);
    if first_digit == s.len() {
        return None;
    }
    let num: usize = s[first_digit..].parse().ok()?;
    Some((&s[..first_digit], num))
}

/// Runs `cmd` with `args` across `forks` with bounded worker parallelism and isolated `TMPDIR`/env.
pub fn run_parallel_exec(
    pool: &WorkspacePool,
    forks: &[ForkId],
    cmd: &str,
    args: &[String],
    cfg: &ExecConfig,
) -> Result<Vec<ExecResult>, CowError> {
    if cmd.is_empty() {
        return Err(CowError::InvalidPath(std::path::PathBuf::from("")));
    }
    if cfg.parallel == 0 || cfg.parallel > MAX_EXEC_FORKS {
        return Err(CowError::LimitExceeded(format!(
            "parallelism {} must be in 1..={MAX_EXEC_FORKS}",
            cfg.parallel
        )));
    }
    if forks.len() > MAX_EXEC_FORKS {
        return Err(CowError::LimitExceeded(format!(
            "fork batch {} exceeds {MAX_EXEC_FORKS}",
            forks.len()
        )));
    }

    let handles: Vec<_> = forks
        .iter()
        .map(|fid| pool.fork_handle(fid))
        .collect::<Result<Vec<_>, _>>()?;

    let workers = cfg.parallel.min(handles.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<Result<ExecResult, CowError>>>> =
        Mutex::new((0..handles.len()).map(|_| None).collect());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= handles.len() {
                    break;
                }
                let res = run_single_fork(&handles[idx], cmd, args, cfg);
                slots.lock().unwrap()[idx] = Some(res);
            });
        }
    });

    let mut out = Vec::with_capacity(handles.len());
    for slot in slots.into_inner().unwrap() {
        out.push(slot.expect("every fork task must populate its slot")?);
    }
    Ok(out)
}

fn run_single_fork(
    handle: &crate::ForkHandle,
    cmd: &str,
    args: &[String],
    cfg: &ExecConfig,
) -> Result<ExecResult, CowError> {
    let _lease =
        crate::sys::ForkLease::acquire_shared_exec(handle.meta_dir(), handle.id().as_str())?;
    fs::create_dir_all(handle.tmp_dir()).map_err(|e| CowError::io(handle.tmp_dir(), e))?;
    let _ = fs::set_permissions(handle.tmp_dir(), fs::Permissions::from_mode(0o700));

    let started = Instant::now();
    let mut command = Command::new(cmd);
    command.args(args).current_dir(handle.path());
    if cfg.clean_env {
        command.env_clear();
        for key in ["PATH", "HOME", "LANG", "LC_ALL", "TERM", "USER"] {
            if let Ok(val) = std::env::var(key) {
                command.env(key, val);
            }
        }
    }
    command
        .env("TMPDIR", handle.tmp_dir())
        .env("COW_FORK_ID", handle.id().as_str())
        .env("COW_FORK_ROOT", handle.path())
        .env("COW_STRATEGY", format!("{:?}", handle.strategy()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = command
        .spawn()
        .map_err(|e| CowError::io(handle.path(), e))?;
    let pgid = child.id() as libc::pid_t;
    let max_bytes = cfg.max_output_bytes;
    let timeout = cfg.timeout_secs.map(Duration::from_secs);

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let (stdout_res, stderr_res, wait_res, timed_out) = std::thread::scope(|s| {
        let t_out = s.spawn(move || read_bounded(child_stdout, max_bytes));
        let t_err = s.spawn(move || read_bounded(child_stderr, max_bytes));
        let (wait_res, timed_out) = wait_with_timeout(&mut child, pgid, timeout);
        // Reap any lingering background process in the fork's process group before returning.
        // SAFETY: `pgid` was created exclusively by `process_group(0)` for this child.
        unsafe { libc::killpg(pgid, libc::SIGKILL) };
        (
            t_out.join().unwrap(),
            t_err.join().unwrap(),
            wait_res,
            timed_out,
        )
    });
    let status = wait_res.map_err(|e| CowError::io(handle.path(), e))?;
    let (stdout_bytes, out_trunc) = stdout_res.map_err(|e| CowError::io(handle.path(), e))?;
    let (stderr_bytes, err_trunc) = stderr_res.map_err(|e| CowError::io(handle.path(), e))?;

    Ok(ExecResult {
        fork_id: handle.id().clone(),
        exit_code: if timed_out {
            124
        } else {
            status.code().unwrap_or(-1)
        },
        timed_out,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        output_truncated: out_trunc || err_trunc,
    })
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    pgid: libc::pid_t,
    timeout: Option<Duration>,
) -> (std::io::Result<std::process::ExitStatus>, bool) {
    let Some(limit) = timeout else {
        return (child.wait(), false);
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (Ok(status), false),
            Ok(None) => {
                if start.elapsed() >= limit {
                    // SAFETY: `pgid` is this child's dedicated process group.
                    unsafe { libc::killpg(pgid, libc::SIGKILL) };
                    return (child.wait(), true);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return (Err(e), false),
        }
    }
}

fn read_bounded<R: Read>(reader: Option<R>, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let Some(mut r) = reader else {
        return Ok((Vec::new(), false));
    };
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() < limit {
            let take = (limit - out.len()).min(n);
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_and_rejects_oversized_or_invalid_selectors() {
        let ids = parse_fork_selector("agent-0..agent-3,solo").unwrap();
        let strs: Vec<&str> = ids.iter().map(ForkId::as_str).collect();
        assert_eq!(
            strs,
            vec!["agent-0", "agent-1", "agent-2", "agent-3", "solo"]
        );
        assert!(parse_fork_selector("agent-5..agent-2").is_err());
        assert!(parse_fork_selector("agent-0..other-3").is_err());
        assert!(parse_fork_selector("agent-0..agent-999").is_err());
        assert!(parse_fork_selector("../bad").is_err());
    }
}
