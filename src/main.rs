use clap::{error::ErrorKind, Args, Parser, Subcommand, ValueEnum};
use cow_worktree_fs::runner::{enable_cli_subreaper, reap_cli_subreaper_descendants};
use cow_worktree_fs::{
    parse_fork_selector, run_benchmark, run_parallel_exec, verify_patch_bundle, BenchConfig,
    BundleLimits, CheckpointFaultMode, CowError, ExecConfig, FaultMode, ForkId, MergeError,
    PoolConfig, WorkspacePool, WorkspaceQuota, DEFAULT_EPHEMERA_GLOBS,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(
    name = "cow-wt",
    version,
    about = "Zero-FUSE Copy-on-Write speculative workspace CLI"
)]
struct Cli {
    /// Workspace root directory (defaults to current working directory).
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum CliDiffFormat {
    #[default]
    Text,
    Json,
    CanonicalJson,
    Sarif,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum CliPlanFormat {
    #[default]
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Debug, Default, Args)]
struct QuotaFlags {
    /// Maximum logical bytes (`st_size`) across fork + `$TMPDIR`.
    #[arg(long = "max-bytes")]
    max_total_bytes: Option<u64>,
    /// Maximum allocated disk bytes (`st_blocks * 512`) across fork + `$TMPDIR`.
    #[arg(long = "max-allocated-bytes")]
    max_allocated_bytes: Option<u64>,
    /// Maximum non-base delta bytes inside the fork directory.
    #[arg(long = "max-delta-bytes")]
    max_delta_bytes: Option<u64>,
    /// Maximum logical bytes inside the fork's isolated `$TMPDIR`.
    #[arg(long = "max-tmp-bytes")]
    max_tmp_bytes: Option<u64>,
    /// Maximum deduplicated bytes inside the fork's checkpoint object store.
    #[arg(long = "max-checkpoint-bytes")]
    max_checkpoint_bytes: Option<u64>,
    /// Maximum filesystem entry count across fork + `$TMPDIR`.
    #[arg(long = "max-files")]
    max_files: Option<usize>,
    /// Maximum distinct `(dev, ino)` inode count across fork + `$TMPDIR`.
    #[arg(long = "max-inodes")]
    max_inodes: Option<u64>,
}

impl QuotaFlags {
    fn into_quota(self) -> WorkspaceQuota {
        WorkspaceQuota {
            max_total_bytes: self.max_total_bytes,
            max_allocated_bytes: self.max_allocated_bytes,
            max_delta_bytes: self.max_delta_bytes,
            max_tmp_bytes: self.max_tmp_bytes,
            max_checkpoint_bytes: self.max_checkpoint_bytes,
            max_files: self.max_files,
            max_inodes: self.max_inodes,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a workspace pool and record its base BLAKE3 Merkle manifest.
    Init {
        /// Comma-separated ephemera globs excluded from diffs/merges by default.
        #[arg(long = "ephemera-glob")]
        ephemera_glob: Option<String>,
        #[command(flatten)]
        quota: QuotaFlags,
        #[arg(long)]
        json: bool,
    },
    /// Fork N speculative workspaces in parallel.
    Fork {
        #[arg(long, default_value_t = 1)]
        count: usize,
        #[arg(long, default_value = "agent")]
        prefix: String,
        #[arg(long)]
        json: bool,
    },
    /// Execute a command in parallel across selected forks with isolated TMPDIR/env.
    Exec {
        /// Comma-separated fork IDs or ranges (e.g. `agent-0..agent-15`).
        #[arg(long)]
        forks: String,
        #[arg(long, default_value_t = 8)]
        parallel: usize,
        /// Optional per-fork wall-clock timeout in seconds (kills process group on timeout).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Clear inherited environment variables except minimal baseline (`PATH`, `HOME`, `LANG`, `TERM`, `USER`, `TMPDIR`, `COW_*`).
        #[arg(long = "clean-env")]
        clean_env: bool,
        #[arg(long)]
        json: bool,
        /// Command and arguments after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Compute stat-cached BLAKE3 Merkle diff for a fork (`text`, `json`, `canonical-json`, `sarif`).
    Diff {
        fork_id: String,
        #[arg(long)]
        include_ephemera: bool,
        #[arg(long, value_enum)]
        format: Option<CliDiffFormat>,
        #[arg(long)]
        json: bool,
    },
    /// Plan a multi-workspace 3-way merge, reporting conflict matrix, waves, and plan digest.
    Plan {
        /// Fork IDs to analyze (or omit / pass `--all` to plan across all active forks).
        fork_ids: Vec<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        include_ephemera: bool,
        #[arg(long, value_enum)]
        format: Option<CliPlanFormat>,
        #[arg(long)]
        json: bool,
    },
    /// Manage stackable per-fork checkpoints and durable atomic rollbacks.
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointCommands,
    },
    /// Inspect or configure per-workspace resource quotas.
    Quota {
        #[command(subcommand)]
        action: QuotaCommands,
    },
    /// Export a self-contained, tamper-evident patch bundle from a fork into an external directory.
    Export {
        fork_id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        include_ephemera: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify or atomically apply a self-contained patch bundle.
    Bundle {
        #[command(subcommand)]
        action: BundleCommands,
    },
    /// Atomically merge one or more forks using N-way 3-way conflict solving.
    Merge {
        #[arg(required = true)]
        fork_ids: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        /// Require live under-lock plan digest to match a prior `cow-wt plan` `report_blake3`.
        #[arg(long = "expect-plan")]
        expect_plan: Option<String>,
        #[arg(long)]
        include_ephemera: bool,
        #[arg(long)]
        json: bool,
    },
    /// Discard one or more forks (or `--all`).
    Discard {
        fork_ids: Vec<String>,
        #[arg(long)]
        all: bool,
        /// Override active exec busy leases (or force-discard tainted hardlink forks).
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run a reproducible CoW fork latency and disk block delta benchmark.
    Bench {
        #[arg(long, default_value_t = 4000)]
        files: usize,
        #[arg(long = "cache-mb", default_value_t = 256)]
        cache_mb: usize,
        #[arg(long, default_value_t = 32)]
        forks: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CheckpointCommands {
    /// Create a named checkpoint on a fork.
    Create {
        fork_id: String,
        label: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// List checkpoints on a fork in creation order.
    List {
        fork_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Atomically roll back a fork to a prior checkpoint (pruning newer checkpoints).
    Rollback {
        fork_id: String,
        label: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Drop a single checkpoint from a fork and garbage-collect unreferenced objects.
    Drop {
        fork_id: String,
        label: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum QuotaCommands {
    /// Show configured quota limits and measured resource consumption for a fork.
    Show {
        fork_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Set pool-wide default quota (or a per-fork override when `--fork` is given).
    Set {
        /// Optional fork ID to override instead of the pool-wide default.
        #[arg(long)]
        fork: Option<String>,
        /// Clear the per-fork override (or reset pool default to unbounded).
        #[arg(long)]
        clear: bool,
        #[command(flatten)]
        quota: QuotaFlags,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BundleCommands {
    /// Verify a patch bundle's schema, bounds, blobs, and pinned BLAKE3 receipt.
    Verify {
        dir: PathBuf,
        #[arg(long = "expect-blake3")]
        expect_blake3: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify once via a held directory fd and atomically apply a patch bundle to the workspace.
    Apply {
        dir: PathBuf,
        #[arg(long = "expect-blake3")]
        expect_blake3: Option<String>,
        #[arg(long = "strict-base")]
        strict_base: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct ForkSummary {
    id: String,
    path: PathBuf,
    strategy: cow_worktree_fs::CowStrategy,
}

struct CliErr {
    code: u8,
    message: String,
}

impl From<CowError> for CliErr {
    fn from(err: CowError) -> Self {
        let code = match &err {
            CowError::HardlinkInPlaceViolation { .. } => 2,
            CowError::QuotaExceeded { .. } => 3,
            CowError::ForkBusy(_) => 4,
            _ => 1,
        };
        Self {
            code,
            message: err.to_string(),
        }
    }
}

impl From<String> for CliErr {
    fn from(message: String) -> Self {
        Self { code: 1, message }
    }
}

impl From<&str> for CliErr {
    fn from(message: &str) -> Self {
        Self {
            code: 1,
            message: message.to_string(),
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => ExitCode::SUCCESS,
                _ => ExitCode::from(64),
            };
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", err.message);
            ExitCode::from(err.code)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, CliErr> {
    match cli.command {
        Commands::Init {
            ephemera_glob,
            quota,
            json,
        } => {
            let globs: Vec<String> = match ephemera_glob {
                Some(raw) => raw
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => DEFAULT_EPHEMERA_GLOBS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            };
            let default_quota = quota.into_quota();
            let cfg = PoolConfig::default()
                .with_ephemera_globs(globs.clone())
                .with_default_quota(default_quota);
            let pool = WorkspacePool::open_or_init(&cli.root, cfg)?;
            let manifest = pool.base_manifest()?;
            if json {
                let out = serde_json::json!({
                    "root": pool.root(),
                    "strategy": pool.probe_strategy(),
                    "entries": manifest.entries.len(),
                    "ephemera_globs": globs,
                    "default_quota": pool.config().default_quota,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else {
                println!(
                    "initialized {} (strategy={:?}, entries={})",
                    pool.root().display(),
                    pool.probe_strategy(),
                    manifest.entries.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Fork {
            count,
            prefix,
            json,
        } => {
            if count == 0 || count > 256 {
                return Err(format!("count must be in 1..=256, got {count}").into());
            }
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let labels: Vec<String> = (0..count).map(|i| format!("{prefix}-{i}")).collect();
            let t0 = Instant::now();
            let handles = pool.fork_batch(&labels)?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if json {
                let rows: Vec<ForkSummary> = handles
                    .into_iter()
                    .map(|h| ForkSummary {
                        id: h.id().0.clone(),
                        path: h.path().to_path_buf(),
                        strategy: h.strategy(),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows).unwrap());
            } else {
                println!(
                    "created {} fork(s) in {:.2} ms (strategy={:?})",
                    handles.len(),
                    elapsed_ms,
                    pool.probe_strategy()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Exec {
            forks,
            parallel,
            timeout_secs,
            clean_env,
            json,
            cmd,
        } => {
            enable_cli_subreaper();
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let fork_ids = parse_fork_selector(&forks)?;
            let (program, args) = cmd.split_first().ok_or("missing command after --")?;
            let cfg = ExecConfig {
                parallel,
                timeout_secs,
                clean_env,
                ..ExecConfig::default()
            };
            let results = run_parallel_exec(&pool, &fork_ids, program, args, &cfg);
            reap_cli_subreaper_descendants();
            let results = results?;
            let any_quota = results.iter().any(|r| r.quota_exceeded);
            let any_failed = results.iter().any(|r| r.exit_code != 0 || r.timed_out);
            if json {
                println!("{}", serde_json::to_string_pretty(&results).unwrap());
            } else {
                for r in &results {
                    println!(
                        "{}: exit={} termination={:?} ({:.1} ms)",
                        r.fork_id, r.exit_code, r.termination, r.elapsed_ms
                    );
                    if !r.stdout.is_empty() {
                        print!("{}", r.stdout);
                    }
                    if !r.stderr.is_empty() {
                        eprint!("{}", r.stderr);
                    }
                }
            }
            Ok(if any_quota {
                ExitCode::from(3)
            } else if any_failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Diff {
            fork_id,
            include_ephemera,
            format,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let fid = ForkId(fork_id);
            let effective_fmt = match (format, json) {
                (Some(f), _) => f,
                (None, true) => CliDiffFormat::Json,
                (None, false) => CliDiffFormat::Text,
            };
            match effective_fmt {
                CliDiffFormat::CanonicalJson => {
                    let report = pool.canonical_diff(&fid, include_ephemera)?;
                    println!("{}", report.to_canonical_json_string()?);
                    Ok(if report.violations.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    })
                }
                CliDiffFormat::Sarif => {
                    let sarif = pool.diff_sarif(&fid, include_ephemera)?;
                    let has_error = sarif
                        .runs
                        .iter()
                        .flat_map(|r| r.results.iter())
                        .any(|res| res.level == "error");
                    println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
                    Ok(if has_error {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                CliDiffFormat::Json => {
                    let diff = pool.diff_with_options(&fid, include_ephemera)?;
                    println!("{}", serde_json::to_string_pretty(&diff).unwrap());
                    Ok(if diff.violations.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    })
                }
                CliDiffFormat::Text => {
                    let diff = pool.diff_with_options(&fid, include_ephemera)?;
                    println!(
                        "added={} modified={} deleted={} violations={} (cache_hits={}/{})",
                        diff.added.len(),
                        diff.modified.len(),
                        diff.deleted.len(),
                        diff.violations.len(),
                        diff.stats.cache_hits,
                        diff.stats.files_scanned
                    );
                    Ok(if diff.violations.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    })
                }
            }
        }
        Commands::Plan {
            fork_ids,
            all,
            include_ephemera,
            format,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let targets: Vec<ForkId> = if all || fork_ids.is_empty() {
                pool.list_forks()?
            } else {
                fork_ids.into_iter().map(ForkId).collect()
            };
            let effective_fmt = match (format, json) {
                (Some(f), _) => f,
                (None, true) => CliPlanFormat::Json,
                (None, false) => CliPlanFormat::Text,
            };
            match effective_fmt {
                CliPlanFormat::Sarif => {
                    let sarif = pool.plan_sarif(&targets, include_ephemera)?;
                    let has_conflicts = sarif.runs.iter().any(|r| !r.results.is_empty());
                    println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
                    Ok(if has_conflicts {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                CliPlanFormat::Json => {
                    let report = pool.plan_merge(&targets, include_ephemera)?;
                    let has_conflicts =
                        !report.conflicts.is_empty() || !report.tainted_forks.is_empty();
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    Ok(if has_conflicts {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                CliPlanFormat::Text => {
                    let report = pool.plan_merge(&targets, include_ephemera)?;
                    let has_conflicts =
                        !report.conflicts.is_empty() || !report.tainted_forks.is_empty();
                    println!(
                        "plan_blake3={} clean_subset={} waves={} conflicts={} tainted={}",
                        report.report_blake3,
                        report.clean_subset.len(),
                        report.waves.len(),
                        report.conflicts.len(),
                        report.tainted_forks.len()
                    );
                    Ok(if has_conflicts {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
            }
        }
        Commands::Checkpoint { action } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            match action {
                CheckpointCommands::Create {
                    fork_id,
                    label,
                    force,
                    json,
                } => {
                    let meta =
                        pool.checkpoint_create_with_options(&ForkId(fork_id), &label, force)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&meta).unwrap());
                    } else {
                        println!(
                            "created checkpoint {} (seq={}, files={}, modified={})",
                            meta.label, meta.seq, meta.file_count, meta.modified_from_base
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                CheckpointCommands::List { fork_id, json } => {
                    let list = pool.checkpoint_list(&ForkId(fork_id))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&list).unwrap());
                    } else {
                        for cp in &list {
                            println!(
                                "seq={} label={} files={} bytes={} modified={}",
                                cp.seq,
                                cp.label,
                                cp.file_count,
                                cp.total_bytes,
                                cp.modified_from_base
                            );
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                CheckpointCommands::Rollback {
                    fork_id,
                    label,
                    force,
                    json,
                } => {
                    let receipt = pool.checkpoint_rollback_with_options(
                        &ForkId(fork_id),
                        &label,
                        force,
                        CheckpointFaultMode::None,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
                    } else {
                        println!(
                            "rolled back {} to {} (seq={}, pruned={})",
                            receipt.fork_id,
                            receipt.restored_label,
                            receipt.restored_seq,
                            receipt.pruned_checkpoints.len()
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                CheckpointCommands::Drop {
                    fork_id,
                    label,
                    force,
                    json,
                } => {
                    pool.checkpoint_drop_with_options(&ForkId(fork_id), &label, force)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "dropped": label
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("dropped checkpoint {label}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Commands::Quota { action } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            match action {
                QuotaCommands::Show { fork_id, json } => {
                    let fid = ForkId(fork_id);
                    let quota = pool.effective_quota(&fid)?;
                    let usage = pool.check_quota(&fid)?;
                    let breached = usage.breach.is_some();
                    if json {
                        let out = serde_json::json!({
                            "fork_id": fid,
                            "quota": quota,
                            "usage": usage,
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "{}: total={} alloc={} delta={} tmp={} ckpt={} files={} inodes={} breach={:?}",
                            fid,
                            usage.total_bytes,
                            usage.allocated_bytes,
                            usage.delta_bytes,
                            usage.tmp_bytes,
                            usage.checkpoint_bytes,
                            usage.files,
                            usage.inodes,
                            usage.breach
                        );
                    }
                    Ok(if breached {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    })
                }
                QuotaCommands::Set {
                    fork,
                    clear,
                    quota,
                    json,
                } => {
                    let q = if clear {
                        WorkspaceQuota::default()
                    } else {
                        quota.into_quota()
                    };
                    if let Some(fork_id) = fork {
                        let fid = ForkId(fork_id);
                        let override_opt = if clear { None } else { Some(q.clone()) };
                        pool.set_fork_quota(&fid, override_opt)?;
                        let effective = pool.effective_quota(&fid)?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "scope": "fork",
                                    "fork_id": fid,
                                    "quota": effective,
                                }))
                                .unwrap()
                            );
                        } else {
                            println!("updated quota for fork {fid}");
                        }
                    } else {
                        pool.set_pool_quota(q.clone())?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "scope": "pool",
                                    "quota": q,
                                }))
                                .unwrap()
                            );
                        } else {
                            println!("updated pool default quota");
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Commands::Export {
            fork_id,
            out,
            include_ephemera,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let receipt = pool.export_patch_bundle(&ForkId(fork_id), &out, include_ephemera)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
            } else {
                println!(
                    "exported bundle to {} (ops={} blobs={} bundle_blake3={})",
                    out.display(),
                    receipt.op_count,
                    receipt.blob_count,
                    receipt.bundle_blake3
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bundle { action } => match action {
            BundleCommands::Verify {
                dir,
                expect_blake3,
                json,
            } => {
                let verified = verify_patch_bundle(&dir, &BundleLimits::default())?;
                if let Some(exp) = expect_blake3.as_deref() {
                    if verified.receipt.bundle_blake3 != exp {
                        return Err(format!(
                            "bundle_blake3 mismatch: expected `{exp}`, observed `{}`",
                            verified.receipt.bundle_blake3
                        )
                        .into());
                    }
                }
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verified.receipt).unwrap()
                    );
                } else {
                    println!(
                        "verified bundle {} (ops={} blobs={} bundle_blake3={})",
                        dir.display(),
                        verified.receipt.op_count,
                        verified.receipt.blob_count,
                        verified.receipt.bundle_blake3
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            BundleCommands::Apply {
                dir,
                expect_blake3,
                strict_base,
                json,
            } => {
                let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
                match pool.apply_patch_bundle(&dir, expect_blake3.as_deref(), strict_base) {
                    Ok(receipt) => {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
                        } else {
                            println!(
                                "applied bundle {}: upserted={} deleted={}",
                                dir.display(),
                                receipt.files_upserted,
                                receipt.files_deleted
                            );
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(MergeError::Conflicts(conflicts)) => {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&conflicts).unwrap());
                        } else {
                            eprintln!("bundle apply aborted with {} conflict(s)", conflicts.len());
                        }
                        Ok(ExitCode::from(2))
                    }
                    Err(MergeError::Backend(e)) => Err(e.into()),
                }
            }
        },
        Commands::Merge {
            fork_ids,
            dry_run,
            expect_plan,
            include_ephemera,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let ids: Vec<ForkId> = fork_ids.into_iter().map(ForkId).collect();
            if dry_run {
                if let Some(expected) = expect_plan.as_deref() {
                    let report = pool.plan_merge(&ids, include_ephemera)?;
                    if report.report_blake3 != expected {
                        return Err(format!(
                            "merge plan digest mismatch: expected `{expected}`, observed `{}`",
                            report.report_blake3
                        )
                        .into());
                    }
                }
                match pool.merge_dry_run(&ids, include_ephemera) {
                    Ok(plan) => {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
                        } else {
                            println!(
                                "dry-run clean: upserts={} deletes={}",
                                plan.upserts.len(),
                                plan.deletes.len()
                            );
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    Err(MergeError::Conflicts(conflicts)) => {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&conflicts).unwrap());
                        } else {
                            eprintln!("dry-run conflicts: {}", conflicts.len());
                        }
                        return Ok(ExitCode::from(2));
                    }
                    Err(MergeError::Backend(e)) => return Err(e.into()),
                }
            }
            match pool.merge_atomic_with_plan_digest(
                &ids,
                expect_plan.as_deref(),
                include_ephemera,
                FaultMode::None,
            ) {
                Ok(receipt) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
                    } else {
                        println!(
                            "merged {} fork(s): upserted={} deleted={}",
                            receipt.forks_merged.len(),
                            receipt.files_upserted,
                            receipt.files_deleted
                        );
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(MergeError::Conflicts(conflicts)) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&conflicts).unwrap());
                    } else {
                        eprintln!("merge aborted with {} conflict(s)", conflicts.len());
                    }
                    Ok(ExitCode::from(2))
                }
                Err(MergeError::Backend(e)) => Err(e.into()),
            }
        }
        Commands::Discard {
            fork_ids,
            all,
            force,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())?;
            let targets: Vec<ForkId> = if all {
                pool.list_forks()?
            } else {
                if fork_ids.is_empty() {
                    return Err("specify fork IDs or --all".into());
                }
                fork_ids.into_iter().map(ForkId).collect()
            };
            let discarded: Vec<String> = targets.iter().map(|f| f.0.clone()).collect();
            pool.discard_batch_with_options(&targets, force)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "discarded": discarded }))
                        .unwrap()
                );
            } else {
                println!("discarded {} fork(s)", discarded.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bench {
            files,
            cache_mb,
            forks,
            json,
        } => {
            let cfg = BenchConfig {
                files,
                cache_mb,
                forks,
                root_dir: cli.root,
            };
            let report = run_benchmark(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "strategy={:?} fs={} files={} cache_mb={} forks={} total_ms={:.2} p50_ms={:.2} p95_ms={:.2} unique_delta_mib={:.2} savings={:.2}%",
                    report.strategy,
                    report.fs_type,
                    report.files,
                    report.cache_mb,
                    report.forks,
                    report.fork_total_ms,
                    report.fork_p50_ms,
                    report.fork_p95_ms,
                    (report.unique_inode_blocks_delta_bytes as f64) / (1024.0 * 1024.0),
                    report.space_savings_pct
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
