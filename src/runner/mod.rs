pub mod parallel;

pub use parallel::{
    parse_fork_selector, run_parallel_exec, ExecConfig, ExecResult, DEFAULT_MAX_OUTPUT_BYTES,
};
