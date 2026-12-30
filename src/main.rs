use clap::{error::ErrorKind, Parser, Subcommand};
use cow_worktree_fs::{
    parse_fork_selector, run_benchmark, run_parallel_exec, BenchConfig, ExecConfig, FaultMode,
    ForkId, MergeError, PoolConfig, WorkspacePool, DEFAULT_EPHEMERA_GLOBS,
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

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a workspace pool and record its base BLAKE3 Merkle manifest.
    Init {
        /// Comma-separated ephemera globs excluded from diffs/merges by default.
        #[arg(long = "ephemera-glob")]
        ephemera_glob: Option<String>,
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
    /// Compute stat-cached BLAKE3 Merkle diff for a fork.
    Diff {
        fork_id: String,
        #[arg(long)]
        include_ephemera: bool,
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
        #[arg(long)]
        json: bool,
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

#[derive(Serialize)]
struct ForkSummary {
    id: String,
    path: PathBuf,
    strategy: cow_worktree_fs::CowStrategy,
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
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Init {
            ephemera_glob,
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
            let cfg = PoolConfig::default().with_ephemera_globs(globs.clone());
            let pool = WorkspacePool::open_or_init(&cli.root, cfg).map_err(|e| e.to_string())?;
            let manifest = pool.base_manifest().map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::json!({
                    "root": pool.root(),
                    "strategy": pool.probe_strategy(),
                    "entries": manifest.entries.len(),
                    "ephemera_globs": globs,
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
                return Err(format!("count must be in 1..=256, got {count}"));
            }
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let labels: Vec<String> = (0..count).map(|i| format!("{prefix}-{i}")).collect();
            let t0 = Instant::now();
            let handles = pool.fork_batch(&labels).map_err(|e| e.to_string())?;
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
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let fork_ids = parse_fork_selector(&forks).map_err(|e| e.to_string())?;
            let (program, args) = cmd.split_first().ok_or("missing command after --")?;
            let cfg = ExecConfig {
                parallel,
                timeout_secs,
                clean_env,
                ..ExecConfig::default()
            };
            let results = run_parallel_exec(&pool, &fork_ids, program, args, &cfg)
                .map_err(|e| e.to_string())?;
            let any_failed = results.iter().any(|r| r.exit_code != 0);
            if json {
                println!("{}", serde_json::to_string_pretty(&results).unwrap());
            } else {
                for r in &results {
                    println!(
                        "{}: exit={} ({:.1} ms)",
                        r.fork_id, r.exit_code, r.elapsed_ms
                    );
                    if !r.stdout.is_empty() {
                        print!("{}", r.stdout);
                    }
                    if !r.stderr.is_empty() {
                        eprint!("{}", r.stderr);
                    }
                }
            }
            Ok(if any_failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Diff {
            fork_id,
            include_ephemera,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let diff = pool
                .diff_with_options(&ForkId(fork_id), include_ephemera)
                .map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff).unwrap());
            } else {
                println!(
                    "added={} modified={} deleted={} violations={} (cache_hits={}/{})",
                    diff.added.len(),
                    diff.modified.len(),
                    diff.deleted.len(),
                    diff.violations.len(),
                    diff.stats.cache_hits,
                    diff.stats.files_scanned
                );
            }
            Ok(if diff.violations.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Commands::Plan {
            fork_ids,
            all,
            include_ephemera,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let targets: Vec<ForkId> = if all || fork_ids.is_empty() {
                pool.list_forks().map_err(|e| e.to_string())?
            } else {
                fork_ids.into_iter().map(ForkId).collect()
            };
            let report = pool
                .plan_merge(&targets, include_ephemera)
                .map_err(|e| e.to_string())?;
            let has_conflicts = !report.conflicts.is_empty() || !report.tainted_forks.is_empty();
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "plan_blake3={} clean_subset={} waves={} conflicts={} tainted={}",
                    report.report_blake3,
                    report.clean_subset.len(),
                    report.waves.len(),
                    report.conflicts.len(),
                    report.tainted_forks.len()
                );
            }
            Ok(if has_conflicts {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Merge {
            fork_ids,
            dry_run,
            expect_plan,
            include_ephemera,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let ids: Vec<ForkId> = fork_ids.into_iter().map(ForkId).collect();
            if dry_run {
                if let Some(expected) = expect_plan.as_deref() {
                    let report = pool
                        .plan_merge(&ids, include_ephemera)
                        .map_err(|e| e.to_string())?;
                    if report.report_blake3 != expected {
                        return Err(format!(
                            "merge plan digest mismatch: expected `{expected}`, observed `{}`",
                            report.report_blake3
                        ));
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
                    Err(MergeError::Backend(e)) => return Err(e.to_string()),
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
                Err(MergeError::Backend(e)) => Err(e.to_string()),
            }
        }
        Commands::Discard {
            fork_ids,
            all,
            json,
        } => {
            let pool = WorkspacePool::open_or_init(&cli.root, PoolConfig::default())
                .map_err(|e| e.to_string())?;
            let targets: Vec<ForkId> = if all {
                pool.list_forks().map_err(|e| e.to_string())?
            } else {
                if fork_ids.is_empty() {
                    return Err("specify fork IDs or --all".to_string());
                }
                fork_ids.into_iter().map(ForkId).collect()
            };
            let discarded: Vec<String> = targets.iter().map(|f| f.0.clone()).collect();
            pool.discard_batch(&targets).map_err(|e| e.to_string())?;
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
            let report = run_benchmark(&cfg).map_err(|e| e.to_string())?;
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
