#![allow(unsafe_code)]

use crate::error::CowError;
use crate::pool::validate_fork_label;
use crate::quota::{measure_fork_quota, QuotaBreach};
use crate::{ForkId, WorkspacePool};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum forks allowed in a single range expansion or parallel execution batch.
pub const MAX_EXEC_FORKS: usize = 256;

/// Default maximum bytes captured per subprocess output stream (`stdout` and `stderr` independently).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default minimum adaptive quota polling interval (milliseconds).
pub const DEFAULT_QUOTA_POLL_MIN_MS: u64 = 50;

/// Default post-kill pipe drain deadline (milliseconds) preventing escaped `setsid` pipe-holders
/// from hanging `exec`.
pub const DEFAULT_PIPE_DRAIN_DEADLINE_MS: u64 = 200;

/// Reason a subprocess invocation terminated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecTermination {
    /// Child process exited normally (or was terminated by an external signal).
    #[default]
    Exited,
    /// Child process group was terminated by `timeout_secs` (exit code `124`).
    TimedOut,
    /// Workspace quota was breached live during execution (`137`) or upon post-exit check
    /// (preserving the child's actual exit status).
    QuotaExceeded,
}

/// Configuration for parallel command execution across forks.
#[derive(Clone, Debug)]
pub struct ExecConfig {
    pub parallel: usize,
    pub max_output_bytes: usize,
    pub timeout_secs: Option<u64>,
    pub clean_env: bool,
    /// Minimum adaptive quota poll interval in milliseconds (floored at 50 ms, capped at 2000 ms).
    pub quota_poll_min_ms: u64,
    /// Maximum time to drain stdout/stderr after child termination when a descendant holds pipes open.
    pub pipe_drain_deadline_ms: u64,
}

impl Default for ExecConfig {
    fn default() -> Self {
        Self {
            parallel: 8,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            timeout_secs: None,
            clean_env: false,
            quota_poll_min_ms: DEFAULT_QUOTA_POLL_MIN_MS,
            pipe_drain_deadline_ms: DEFAULT_PIPE_DRAIN_DEADLINE_MS,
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
    #[serde(default)]
    pub termination: ExecTermination,
    #[serde(default)]
    pub quota_exceeded: bool,
    #[serde(default)]
    pub quota_breach: Option<QuotaBreach>,
    #[serde(default)]
    pub pipe_drain_timed_out: bool,
}

/// Enables Linux `PR_SET_CHILD_SUBREAPER` strictly for the `cow-wt exec` CLI binary.
#[doc(hidden)]
pub fn enable_cli_subreaper() {
    crate::sys::enable_child_subreaper();
}

/// Kills and reaps any escaped descendants reparented to the `cow-wt exec` CLI process.
#[doc(hidden)]
pub fn reap_cli_subreaper_descendants() {
    crate::sys::kill_and_reap_subreaper_children();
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

/// Runs `cmd` with `args` across `forks` with bounded worker parallelism, isolated `TMPDIR`/env,
/// PID-reuse-safe process-group reaping (`waitid(WNOWAIT)` -> `killpg` -> `wait`), non-blocking
/// bounded pipe drain, and adaptive unlocked workspace quota monitoring.
///
/// Library callers are never switched into `PR_SET_CHILD_SUBREAPER`; hostile same-UID `setsid(2)`
/// descendants require a PID namespace, delegated cgroup v2 (`cgroup.kill`), or the `cow-wt exec`
/// CLI binary on Linux.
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
    let active_direct_pids: Mutex<HashSet<libc::pid_t>> = Mutex::new(HashSet::new());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= handles.len() {
                    break;
                }
                let res = run_single_fork(pool, &handles[idx], cmd, args, cfg, &active_direct_pids);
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

struct WaitOutcome {
    status: ExitStatus,
    termination: ExecTermination,
    live_breach: Option<QuotaBreach>,
}

fn run_single_fork(
    pool: &WorkspacePool,
    handle: &crate::ForkHandle,
    cmd: &str,
    args: &[String],
    cfg: &ExecConfig,
    active_direct_pids: &Mutex<HashSet<libc::pid_t>>,
) -> Result<ExecResult, CowError> {
    let _lease =
        crate::sys::ForkLease::acquire_shared_exec(handle.meta_dir(), handle.id().as_str())?;
    fs::create_dir_all(handle.tmp_dir()).map_err(|e| CowError::io(handle.tmp_dir(), e))?;
    let _ = fs::set_permissions(handle.tmp_dir(), fs::Permissions::from_mode(0o700));

    // Lock-free atomic snapshot of fork's quota & birth base (never acquires PoolLock).
    let quota_ctx = pool.read_quota_context_unlocked(handle.id())?;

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

    let (mut child, pgid) = {
        let mut guard = active_direct_pids.lock().unwrap();
        let child = command
            .spawn()
            .map_err(|e| CowError::io(handle.path(), e))?;
        let pgid = child.id() as libc::pid_t;
        guard.insert(pgid);
        (child, pgid)
    };

    let max_bytes = cfg.max_output_bytes;
    let timeout = cfg.timeout_secs.map(Duration::from_secs);
    let drain_deadline = Duration::from_millis(cfg.pipe_drain_deadline_ms);
    let child_done = Arc::new(AtomicBool::new(false));

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let done_out = Arc::clone(&child_done);
    let done_err = Arc::clone(&child_done);

    let (stdout_res, stderr_res, wait_res) = std::thread::scope(|s| {
        let t_out = s.spawn(move || {
            read_bounded_nonblocking(child_stdout, max_bytes, done_out, drain_deadline)
        });
        let t_err = s.spawn(move || {
            read_bounded_nonblocking(child_stderr, max_bytes, done_err, drain_deadline)
        });

        let wait_res = wait_monitor_and_reap(
            &mut child,
            pgid,
            timeout,
            cfg,
            handle,
            &quota_ctx,
            active_direct_pids,
        );
        // Signal readers AFTER leader has been killed + reaped so drain deadline starts now.
        child_done.store(true, Ordering::Release);
        {
            active_direct_pids.lock().unwrap().remove(&pgid);
        }

        (t_out.join().unwrap(), t_err.join().unwrap(), wait_res)
    });

    let outcome = wait_res?;
    let (stdout_bytes, out_trunc, out_drain_to) =
        stdout_res.map_err(|e| CowError::io(handle.path(), e))?;
    let (stderr_bytes, err_trunc, err_drain_to) =
        stderr_res.map_err(|e| CowError::io(handle.path(), e))?;

    let mut termination = outcome.termination;
    let mut quota_breach = outcome.live_breach;
    let exit_code = match termination {
        ExecTermination::TimedOut => 124,
        ExecTermination::QuotaExceeded => 137,
        ExecTermination::Exited => outcome.status.code().unwrap_or(-1),
    };

    // Post-exit quota check (when child exited cleanly or non-zero without timeout/live kill):
    // preserves the child's actual exit status while marking `termination = QuotaExceeded`.
    if termination == ExecTermination::Exited && !quota_ctx.quota.is_unbounded() {
        let final_usage = measure_fork_quota(
            handle.meta_dir(),
            handle.id().as_str(),
            handle.strategy(),
            &quota_ctx.birth_base,
            quota_ctx.fork_watermark_ns,
            &quota_ctx.quota,
            quota_ctx.pool_max_files,
            quota_ctx.pool_max_depth,
            false,
        )?;
        if let Some(breach) = final_usage.breach {
            termination = ExecTermination::QuotaExceeded;
            quota_breach = Some(breach);
        }
    }

    let timed_out = termination == ExecTermination::TimedOut;
    let quota_exceeded = termination == ExecTermination::QuotaExceeded;

    Ok(ExecResult {
        fork_id: handle.id().clone(),
        exit_code,
        timed_out,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        output_truncated: out_trunc || err_trunc,
        termination,
        quota_exceeded,
        quota_breach,
        pipe_drain_timed_out: out_drain_to || err_drain_to,
    })
}

/// Checks if `pid` has exited WITHOUT reaping it (`WNOWAIT`), keeping `pgid` pinned until `killpg`.
fn check_child_exited_nowait(pid: libc::pid_t) -> io::Result<bool> {
    // SAFETY: `libc::siginfo_t` is a plain C POD struct; zeroing ensures `si_pid() == 0` when no event.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `waitid(P_PID, pid, &mut info, WEXITED | WNOWAIT | WNOHANG)` inspects exit without reaping.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `info` was initialized by `waitid`; `si_pid() != 0` iff child is now a zombie.
    Ok(unsafe { info.si_pid() } != 0)
}

fn killpg_then_reap(child: &mut std::process::Child, pgid: libc::pid_t) -> io::Result<ExitStatus> {
    // SAFETY: `pgid` is this child's dedicated process group and the leader has NOT been reaped yet,
    // so the kernel cannot have recycled `pgid` to an unrelated process group.
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
    child.wait()
}

fn wait_monitor_and_reap(
    child: &mut std::process::Child,
    pgid: libc::pid_t,
    timeout: Option<Duration>,
    cfg: &ExecConfig,
    handle: &crate::ForkHandle,
    quota_ctx: &crate::pool::UnlockedQuotaContext,
    active_direct_pids: &Mutex<HashSet<libc::pid_t>>,
) -> Result<WaitOutcome, CowError> {
    let start = Instant::now();
    let monitor_quota = !quota_ctx.quota.is_unbounded();
    let min_poll = Duration::from_millis(cfg.quota_poll_min_ms.max(50));
    let max_poll = Duration::from_millis(2000);
    let mut next_quota_poll = start + min_poll;
    let mut poll_iters = 0usize;

    loop {
        // 1. Detect exit WITHOUT reaping so `killpg` runs while the zombie leader still pins `pgid`.
        match check_child_exited_nowait(pgid) {
            Ok(true) => {
                let status =
                    killpg_then_reap(child, pgid).map_err(|e| CowError::io(handle.path(), e))?;
                return Ok(WaitOutcome {
                    status,
                    termination: ExecTermination::Exited,
                    live_breach: None,
                });
            }
            Ok(false) => {}
            Err(e) => {
                // Never signal `pgid` after `ECHILD`: the direct child is already gone/reaped,
                // so `pgid` is no longer pinned and could have been recycled.
                if e.raw_os_error() != Some(libc::ECHILD) {
                    let _ = killpg_then_reap(child, pgid);
                }
                return Err(CowError::io(handle.path(), e));
            }
        }

        // 2. Timeout takes precedence if it fires before a quota breach.
        if let Some(limit) = timeout {
            if start.elapsed() >= limit {
                let status =
                    killpg_then_reap(child, pgid).map_err(|e| CowError::io(handle.path(), e))?;
                return Ok(WaitOutcome {
                    status,
                    termination: ExecTermination::TimedOut,
                    live_breach: None,
                });
            }
        }

        // 3. Adaptive unlocked quota polling (`max(50ms, 4 * last_walk_ms).min(2000ms)`).
        if monitor_quota && Instant::now() >= next_quota_poll {
            let t_walk = Instant::now();
            let walk_res = measure_fork_quota(
                handle.meta_dir(),
                handle.id().as_str(),
                handle.strategy(),
                &quota_ctx.birth_base,
                quota_ctx.fork_watermark_ns,
                &quota_ctx.quota,
                quota_ctx.pool_max_files,
                quota_ctx.pool_max_depth,
                true,
            );
            let walk_dur = t_walk.elapsed();
            let adaptive_interval = min_poll.max(walk_dur.saturating_mul(4)).min(max_poll);
            next_quota_poll = Instant::now() + adaptive_interval;

            match walk_res {
                Ok(usage) => {
                    if let Some(breach) = usage.breach {
                        let status = killpg_then_reap(child, pgid)
                            .map_err(|e| CowError::io(handle.path(), e))?;
                        return Ok(WaitOutcome {
                            status,
                            termination: ExecTermination::QuotaExceeded,
                            live_breach: Some(breach),
                        });
                    }
                }
                Err(err) => {
                    // Fail closed on non-ENOENT I/O or confinement errors during live quota walk.
                    let _ = killpg_then_reap(child, pgid);
                    return Err(err);
                }
            }
        }

        // Periodically reap reparented zombies when running under the CLI subreaper.
        poll_iters = poll_iters.wrapping_add(1);
        if poll_iters % 20 == 0 {
            let guard = active_direct_pids.lock().unwrap();
            crate::sys::reap_reparented_zombies_except(&guard);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}

fn set_fd_nonblocking(raw_fd: libc::c_int) -> io::Result<()> {
    // SAFETY: `raw_fd` is a valid open pipe file descriptor.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is valid and `flags | O_NONBLOCK` preserves existing flags.
    let rc = unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_bounded_nonblocking<R: Read + AsRawFd>(
    reader: Option<R>,
    limit: usize,
    child_done: Arc<AtomicBool>,
    drain_deadline: Duration,
) -> io::Result<(Vec<u8>, bool, bool)> {
    let Some(mut r) = reader else {
        return Ok((Vec::new(), false, false));
    };
    let raw_fd = r.as_raw_fd();
    set_fd_nonblocking(raw_fd)?;

    let mut out = Vec::new();
    let mut truncated = false;
    let mut drain_timed_out = false;
    let mut deadline_at: Option<Instant> = None;
    let mut buf = [0u8; 8192];

    loop {
        // Non-blocking drain of currently buffered bytes.
        let mut saw_eof = false;
        loop {
            match r.read(&mut buf) {
                Ok(0) => {
                    saw_eof = true;
                    break;
                }
                Ok(n) => {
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
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if saw_eof {
            break;
        }

        if child_done.load(Ordering::Acquire) {
            let dl = *deadline_at.get_or_insert_with(|| Instant::now() + drain_deadline);
            if Instant::now() >= dl {
                drain_timed_out = true;
                break;
            }
        }

        let poll_timeout_ms: libc::c_int = if let Some(dl) = deadline_at {
            let rem = dl.saturating_duration_since(Instant::now());
            (rem.as_millis().min(20) as libc::c_int).max(1)
        } else {
            20
        };
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` struct with open `raw_fd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
    }

    // Explicitly drop pipe fd so any escaped writer sees EPIPE/SIGPIPE rather than blocking us.
    drop(r);
    Ok((out, truncated, drain_timed_out))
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
