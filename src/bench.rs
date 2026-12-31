use crate::error::CowError;
use crate::export::{verify_patch_bundle, BundleLimits};
use crate::sys::{detect_fs_type, statvfs_free_bytes};
use crate::{CowStrategy, ForkId, PoolConfig, WorkspacePool};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Parameters for the reproducible CoW latency and block-delta benchmark.
#[derive(Clone, Debug)]
pub struct BenchConfig {
    pub files: usize,
    pub cache_mb: usize,
    pub forks: usize,
    pub root_dir: PathBuf,
}

/// Machine-readable telemetry emitted by `cow-wt bench --json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchReport {
    pub os: String,
    pub arch: String,
    pub fs_type: String,
    pub strategy: CowStrategy,
    pub files: usize,
    pub cache_mb: usize,
    pub forks: usize,
    pub base_payload_bytes: u64,
    pub init_ms: f64,
    pub fork_total_ms: f64,
    pub fork_p50_ms: f64,
    pub fork_p95_ms: f64,
    pub fork_max_ms: f64,
    pub fork_mean_ms: f64,
    pub statfs_delta_bytes: u64,
    pub unique_inode_blocks_delta_bytes: u64,
    pub naive_copy_bytes: u64,
    pub space_savings_pct: f64,
    pub diff_untouched_ms: f64,
    pub diff_1_edit_ms: f64,
    pub diff_cache_hit_rate: f64,
    #[serde(default)]
    pub checkpoint_create_ms: f64,
    #[serde(default)]
    pub checkpoint_rollback_ms: f64,
    #[serde(default)]
    pub plan_ms: f64,
    #[serde(default)]
    pub quota_check_ms: f64,
    #[serde(default)]
    pub export_bundle_ms: f64,
    #[serde(default)]
    pub verify_bundle_ms: f64,
    pub merge_ms: f64,
    pub discard_ms: f64,
}

struct CleanupGuard(PathBuf);
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = crate::backend::remove_tree_safe(&self.0);
    }
}

/// Runs the end-to-end CoW benchmark in a self-cleaning ephemeral directory inside `cfg.root_dir`.
pub fn run_benchmark(cfg: &BenchConfig) -> Result<BenchReport, CowError> {
    if cfg.files == 0 || cfg.files > 100_000 {
        return Err(CowError::LimitExceeded(format!(
            "bench --files {} must be in 1..=100000",
            cfg.files
        )));
    }
    if cfg.cache_mb > 4096 {
        return Err(CowError::LimitExceeded(format!(
            "bench --cache-mb {} must be <= 4096",
            cfg.cache_mb
        )));
    }
    if cfg.forks == 0 || cfg.forks > 256 {
        return Err(CowError::LimitExceeded(format!(
            "bench --forks {} must be in 1..=256",
            cfg.forks
        )));
    }

    let parent = fs::canonicalize(&cfg.root_dir).map_err(|e| CowError::io(&cfg.root_dir, e))?;
    let bench_dir = parent.join(format!(
        ".cow-wt-bench-{}-{}",
        std::process::id(),
        crate::sys::now_ns()
    ));
    fs::create_dir_all(&bench_dir).map_err(|e| CowError::io(&bench_dir, e))?;
    let _guard = CleanupGuard(bench_dir.clone());

    let fs_type = detect_fs_type(&bench_dir);
    let base_payload_bytes = generate_synthetic_workspace(&bench_dir, cfg.files, cfg.cache_mb)?;

    let t_init = Instant::now();
    let pool_cfg = PoolConfig {
        max_files: cfg.files.saturating_mul(2).max(500_000),
        max_forks: cfg.forks.max(256),
        ..PoolConfig::default()
    };
    let pool = WorkspacePool::open_or_init(&bench_dir, pool_cfg)?;
    let init_ms = t_init.elapsed().as_secs_f64() * 1000.0;
    let strategy = pool.probe_strategy();

    let statfs_free_before = statvfs_free_bytes(&bench_dir);
    let unique_blocks_before = allocated_unique_block_bytes(&bench_dir)?;

    let labels: Vec<String> = (0..cfg.forks).map(|i| format!("bench-{i}")).collect();
    let t_forks = Instant::now();
    let per_fork_ms = fork_batch_timed(&pool, &labels)?;
    let fork_total_ms = t_forks.elapsed().as_secs_f64() * 1000.0;

    let statfs_free_after = statvfs_free_bytes(&bench_dir);
    let unique_blocks_after = allocated_unique_block_bytes(&bench_dir)?;
    let statfs_delta_bytes = statfs_free_before.saturating_sub(statfs_free_after);
    let unique_inode_blocks_delta_bytes = unique_blocks_after.saturating_sub(unique_blocks_before);

    let naive_copy_bytes = base_payload_bytes.saturating_mul(cfg.forks as u64);
    let space_savings_pct = if naive_copy_bytes > 0 {
        let delta = unique_inode_blocks_delta_bytes.min(naive_copy_bytes) as f64;
        (1.0 - delta / (naive_copy_bytes as f64)) * 100.0
    } else {
        0.0
    };

    let t_diff0 = Instant::now();
    let diff0 = pool.diff(ForkId("bench-0".into()))?;
    let diff_untouched_ms = t_diff0.elapsed().as_secs_f64() * 1000.0;
    let diff_cache_hit_rate = if diff0.stats.files_scanned > 0 {
        (diff0.stats.cache_hits as f64) / (diff0.stats.files_scanned as f64)
    } else {
        1.0
    };

    let h0 = pool.fork_handle(&ForkId("bench-0".into()))?;
    h0.write_cow(
        "src/pkg_0/mod_0.rs",
        b"pub fn bench_edited() -> u32 { 42 }\n",
    )?;
    let t_diff1 = Instant::now();
    let _diff1 = pool.diff(ForkId("bench-0".into()))?;
    let diff_1_edit_ms = t_diff1.elapsed().as_secs_f64() * 1000.0;

    let fid0 = ForkId("bench-0".into());
    let t_cp_create = Instant::now();
    pool.checkpoint_create(&fid0, "bench-cp")?;
    let checkpoint_create_ms = t_cp_create.elapsed().as_secs_f64() * 1000.0;

    h0.write_cow(
        "src/pkg_0/mod_0.rs",
        b"pub fn bench_edited() -> u32 { 99 }\n",
    )?;
    let t_cp_rb = Instant::now();
    pool.checkpoint_rollback(&fid0, "bench-cp")?;
    let checkpoint_rollback_ms = t_cp_rb.elapsed().as_secs_f64() * 1000.0;

    let t_quota = Instant::now();
    let _usage = pool.check_quota(&fid0)?;
    let quota_check_ms = t_quota.elapsed().as_secs_f64() * 1000.0;

    let plan_targets: Vec<ForkId> = if cfg.forks >= 2 {
        vec![fid0.clone(), ForkId("bench-1".into())]
    } else {
        vec![fid0.clone()]
    };
    let t_plan = Instant::now();
    let _plan_rep = pool.plan_merge(&plan_targets, false)?;
    let plan_ms = t_plan.elapsed().as_secs_f64() * 1000.0;

    let bundle_dir = parent.join(format!(
        ".cow-wt-bench-bundle-{}-{}",
        std::process::id(),
        crate::sys::now_ns()
    ));
    let _bundle_guard = CleanupGuard(bundle_dir.clone());
    let t_export = Instant::now();
    let _bundle_receipt = pool.export_patch_bundle(&fid0, &bundle_dir, false)?;
    let export_bundle_ms = t_export.elapsed().as_secs_f64() * 1000.0;

    let t_verify = Instant::now();
    let _verified =
        verify_patch_bundle(&bundle_dir, &BundleLimits::from_pool_config(pool.config()))?;
    let verify_bundle_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let t_merge = Instant::now();
    pool.merge_atomic(std::slice::from_ref(&fid0))
        .map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let merge_ms = t_merge.elapsed().as_secs_f64() * 1000.0;

    let t_disc = Instant::now();
    let fids: Vec<ForkId> = labels.iter().cloned().map(ForkId).collect();
    pool.discard_batch(&fids)?;
    let discard_ms = t_disc.elapsed().as_secs_f64() * 1000.0;

    let mut sorted = per_fork_ms;
    sorted.sort_by(|a, b| a.total_cmp(b));
    let fork_p50_ms = percentile(&sorted, 0.50);
    let fork_p95_ms = percentile(&sorted, 0.95);
    let fork_max_ms = sorted.last().copied().unwrap_or(0.0);
    let fork_mean_ms = sorted.iter().sum::<f64>() / (sorted.len().max(1) as f64);

    Ok(BenchReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        fs_type,
        strategy,
        files: cfg.files,
        cache_mb: cfg.cache_mb,
        forks: cfg.forks,
        base_payload_bytes,
        init_ms,
        fork_total_ms,
        fork_p50_ms,
        fork_p95_ms,
        fork_max_ms,
        fork_mean_ms,
        statfs_delta_bytes,
        unique_inode_blocks_delta_bytes,
        naive_copy_bytes,
        space_savings_pct,
        diff_untouched_ms,
        diff_1_edit_ms,
        diff_cache_hit_rate,
        checkpoint_create_ms,
        checkpoint_rollback_ms,
        plan_ms,
        quota_check_ms,
        export_bundle_ms,
        verify_bundle_ms,
        merge_ms,
        discard_ms,
    })
}

fn fork_batch_timed(pool: &WorkspacePool, labels: &[String]) -> Result<Vec<f64>, CowError> {
    let strategy = pool.probe_strategy();
    let src_tree = if strategy == CowStrategy::HardlinkCow {
        pool.meta_dir().join("base")
    } else {
        pool.root().to_path_buf()
    };
    let policy = pool.config().special_file_policy;
    let max_depth = pool.config().max_depth;
    let meta_dir = pool.meta_dir().to_path_buf();

    let timings: Result<Vec<f64>, CowError> = labels
        .par_iter()
        .map(|label| {
            let t0 = Instant::now();
            let fork_dir = meta_dir.join("forks").join(label);
            let tmp_dir = meta_dir.join("tmp").join(label);
            crate::backend::clone_workspace(strategy, &src_tree, &fork_dir, policy, max_depth)?;
            fs::create_dir_all(&tmp_dir).map_err(|e| CowError::io(&tmp_dir, e))?;
            Ok(t0.elapsed().as_secs_f64() * 1000.0)
        })
        .collect();
    let timings = timings?;
    pool.register_precloned_forks(labels)?;
    Ok(timings)
}

fn generate_synthetic_workspace(
    root: &Path,
    files: usize,
    cache_mb: usize,
) -> Result<u64, CowError> {
    let src_count = (files / 10).max(1);
    let nm_count = (files - src_count) / 2;
    let target_count = files - src_count - nm_count;

    // Pre-build a deterministic non-zero 64 KiB buffer so files occupy real filesystem blocks.
    let mut pattern = vec![0u8; 64 * 1024];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in &mut pattern {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = ((state & 0xFF) as u8).max(1);
    }

    let groups = 16usize;
    for g in 0..groups {
        fs::create_dir_all(root.join(format!("src/pkg_{g}"))).map_err(|e| CowError::io(root, e))?;
        fs::create_dir_all(root.join(format!("node_modules/pkg_{g}")))
            .map_err(|e| CowError::io(root, e))?;
        fs::create_dir_all(root.join(format!("target/cache_{g}")))
            .map_err(|e| CowError::io(root, e))?;
    }

    let old_mtime_ns = crate::sys::now_ns().saturating_sub(60_000_000_000);
    let mut total_bytes = 0u64;

    for i in 0..src_count {
        let g = i % groups;
        let p = root.join(format!("src/pkg_{g}/mod_{i}.rs"));
        let content = format!("pub fn fn_{i}() -> usize {{ {i} }}\n");
        let mut f = File::create(&p).map_err(|e| CowError::io(&p, e))?;
        f.write_all(content.as_bytes())
            .map_err(|e| CowError::io(&p, e))?;
        let _ = crate::sys::set_fd_mtime_ns(&f, old_mtime_ns);
        total_bytes += content.len() as u64;
    }

    for i in 0..nm_count {
        let g = i % groups;
        let p = root.join(format!("node_modules/pkg_{g}/file_{i}.js"));
        let mut f = File::create(&p).map_err(|e| CowError::io(&p, e))?;
        f.write_all(&pattern[..512])
            .map_err(|e| CowError::io(&p, e))?;
        let _ = crate::sys::set_fd_mtime_ns(&f, old_mtime_ns);
        total_bytes += 512;
    }

    let cache_bytes = (cache_mb as u64) * 1024 * 1024;
    let blob_files = target_count.max(1);
    let per_blob = cache_bytes / (blob_files as u64);
    let remainder = cache_bytes % (blob_files as u64);

    for i in 0..target_count {
        let g = i % groups;
        let p = root.join(format!("target/cache_{g}/obj_{i}.bin"));
        let target_len = per_blob + if i == 0 { remainder } else { 0 };
        let mut f = File::create(&p).map_err(|e| CowError::io(&p, e))?;
        let mut left = target_len as usize;
        while left > 0 {
            let chunk = left.min(pattern.len());
            f.write_all(&pattern[..chunk])
                .map_err(|e| CowError::io(&p, e))?;
            left -= chunk;
        }
        let _ = crate::sys::set_fd_mtime_ns(&f, old_mtime_ns);
        total_bytes += target_len;
    }

    Ok(total_bytes)
}

fn allocated_unique_block_bytes(root: &Path) -> Result<u64, CowError> {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut total_blocks = 0u64;
    walk_blocks(root, &mut seen, &mut total_blocks)?;
    Ok(total_blocks.saturating_mul(512))
}

fn walk_blocks(
    dir: &Path,
    seen: &mut HashSet<(u64, u64)>,
    total_blocks: &mut u64,
) -> Result<(), CowError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| CowError::io(dir, e))?;
    if seen.insert((meta.dev(), meta.ino())) {
        *total_blocks = total_blocks.saturating_add(meta.blocks());
    }
    for entry_res in fs::read_dir(dir).map_err(|e| CowError::io(dir, e))? {
        let entry = entry_res.map_err(|e| CowError::io(dir, e))?;
        let p = entry.path();
        let m = fs::symlink_metadata(&p).map_err(|e| CowError::io(&p, e))?;
        if m.file_type().is_dir() {
            walk_blocks(&p, seen, total_blocks)?;
        } else if seen.insert((m.dev(), m.ino())) {
            *total_blocks = total_blocks.saturating_add(m.blocks());
        }
    }
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
