pub mod parallel;

pub use parallel::{
    enable_cli_subreaper, parse_fork_selector, reap_cli_subreaper_descendants, run_parallel_exec,
    ExecConfig, ExecResult, ExecTermination, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PIPE_DRAIN_DEADLINE_MS, DEFAULT_QUOTA_POLL_MIN_MS,
};
