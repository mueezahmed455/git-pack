use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use git_pack::idx::PackIndex;
use git_pack::pack::{PackFile, VerifyReport, resolve_pair_paths};
use git_pack::{Oid, PackError};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "verify" => cmd_verify(Path::new(path)),
        [cmd, pack, oid] if cmd == "cat" => cmd_cat(Path::new(pack), oid),
        [cmd, dir] if cmd == "inspect" => cmd_inspect(Path::new(dir)),
        [flag] if flag == "--bench" => cmd_bench(),
        [flag] if flag == "-h" || flag == "--help" => {
            print_usage();
            Ok(())
        }
        _ => {
            print_usage();
            Err("invalid arguments".into())
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
Usage:
  git-pack verify <pack-or-idx-path>
  git-pack cat <pack-path> <hex-oid>
  git-pack inspect <git-dir>
  git-pack --bench"
    );
}

fn cmd_verify(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let (pack_path, idx_path) = resolve_pair_paths(path);
    let pack = if idx_path.exists() {
        PackFile::open_with_idx(&pack_path, &idx_path)?
    } else {
        PackFile::open(&pack_path)?
    };
    let report = pack.verify_all()?;
    print_report(&pack_path, &report);
    Ok(())
}

fn cmd_cat(pack_path: &Path, hex_oid: &str) -> Result<(), Box<dyn std::error::Error>> {
    let oid = Oid::from_hex(hex_oid)?;
    let pack = PackFile::open(pack_path)?;
    let obj = pack.read_object(&oid)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&obj.data)?;
    Ok(())
}

fn cmd_inspect(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let pack_dir = find_pack_dir(dir)?;
    let mut packs = Vec::new();
    for entry in fs::read_dir(&pack_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("pack") {
            packs.push(path);
        }
    }
    packs.sort();

    if packs.is_empty() {
        println!("No packfiles found in {}", pack_dir.display());
        return Ok(());
    }

    for pack_path in packs {
        let pack = PackFile::open(&pack_path)?;
        let report = pack.verify_all()?;
        print_report(&pack_path, &report);
    }
    Ok(())
}

fn find_pack_dir(dir: &Path) -> Result<PathBuf, PackError> {
    let candidates = [
        dir.join(".git").join("objects").join("pack"),
        dir.join("objects").join("pack"),
        dir.to_path_buf(),
    ];
    for c in candidates {
        if c.is_dir() {
            return Ok(c);
        }
    }
    Err(PackError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no pack directory found under {}", dir.display()),
    )))
}

fn print_report(path: &Path, r: &VerifyReport) {
    let ratio = if r.pack_bytes > 0 {
        r.unpacked_bytes as f64 / r.pack_bytes as f64
    } else {
        0.0
    };
    let deltas = r.ofs_deltas + r.ref_deltas;
    println!("pack:        {}", path.display());
    println!("checksum:    {}", r.pack_checksum);
    println!(
        "objects:     {} (commits: {}, trees: {}, blobs: {}, tags: {})",
        r.object_count, r.commits, r.trees, r.blobs, r.tags
    );
    println!(
        "deltas:      {} (ofs: {}, ref: {}, max depth: {})",
        deltas, r.ofs_deltas, r.ref_deltas, r.max_delta_depth
    );
    println!(
        "size:        {} bytes packed -> {} bytes unpacked ({ratio:.2}x)",
        r.pack_bytes, r.unpacked_bytes
    );
    println!(
        "status:      OK ({})",
        if r.idx_verified {
            "pack + idx + CRC32 + SHA-1 verified"
        } else {
            "pack + SHA-1 verified (no .idx)"
        }
    );
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Bench")
        .env("GIT_AUTHOR_EMAIL", "bench@example.com")
        .env("GIT_COMMITTER_NAME", "Bench")
        .env("GIT_COMMITTER_EMAIL", "bench@example.com")
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("git {:?} failed: {stderr}", args).into());
    }
    Ok(())
}

fn cmd_bench() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("git-pack-bench")?;
    let repo = tmp.path();

    run_git(repo, &["init", "-q", "-b", "main"])?;
    run_git(repo, &["config", "user.name", "Bench"])?;
    run_git(repo, &["config", "user.email", "bench@example.com"])?;

    let mut files: Vec<(String, Vec<String>)> = (0..6)
        .map(|f| {
            let lines: Vec<String> = (0..220)
                .map(|l| {
                    format!(
                        "fn module_{f}_entry_{l:03}(x: u64) -> u64 {{ x.wrapping_mul({}).wrapping_add({l}) }}",
                        (f + 1) * 2654435761u64
                    )
                })
                .collect();
            (format!("src/mod_{f}.rs"), lines)
        })
        .collect();
    fs::create_dir_all(repo.join("src"))?;

    let commits = 150usize;
    for c in 0..commits {
        let f_idx = c % files.len();
        let line_idx = (c * 7) % files[f_idx].1.len();
        files[f_idx].1[line_idx] = format!(
            "fn module_{f_idx}_entry_{line_idx:03}(x: u64) -> u64 {{ x.rotate_left({}) ^ 0x{:08x} }} // rev {c}",
            (c % 31) + 1,
            c * 0x9e37_79b9
        );
        if c % 5 == 0 {
            files[f_idx]
                .1
                .push(format!("// appended revision record {c} for delta growth"));
        }

        if c == 0 {
            for (name, lines) in &files {
                fs::write(repo.join(name), lines.join("\n"))?;
            }
        } else {
            let (name, lines) = &files[f_idx];
            fs::write(repo.join(name), lines.join("\n"))?;
        }

        run_git(repo, &["add", "."])?;
        let msg = format!("commit {c:03}");
        run_git(repo, &["commit", "-q", "-m", &msg])?;
    }

    run_git(repo, &["gc", "-q", "--aggressive", "--prune=now"])?;

    let pack_dir = repo.join(".git").join("objects").join("pack");
    let pack_path = fs::read_dir(&pack_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("pack"))
        .ok_or("git gc produced no packfile")?;
    let idx_path = pack_path.with_extension("idx");

    let pack_bytes = fs::read(&pack_path)?;
    let idx_bytes = fs::read(&idx_path)?;

    // Warmup
    let warmup_idx = PackIndex::parse(&idx_bytes)?;
    let warmup_pack = PackFile::parse(pack_bytes.clone(), Some(warmup_idx))?;
    let report = warmup_pack.verify_all()?;

    let mut samples = Vec::new();
    let bench_start = Instant::now();
    for i in 0..200 {
        let iter_pack = pack_bytes.clone();
        let t0 = Instant::now();
        let idx = PackIndex::parse(&idx_bytes)?;
        let pack = PackFile::parse(iter_pack, Some(idx))?;
        let r = pack.verify_all()?;
        let dt = t0.elapsed();
        assert_eq!(r.object_count, report.object_count);
        samples.push(dt);
        if i >= 9 && bench_start.elapsed() >= Duration::from_millis(500) {
            break;
        }
    }

    samples.sort();
    let median = samples[samples.len() / 2];
    let best = samples[0];
    let secs = median.as_secs_f64();
    let objs_per_sec = report.object_count as f64 / secs;
    let mb_per_sec = (report.unpacked_bytes as f64 / (1024.0 * 1024.0)) / secs;
    let ratio = report.unpacked_bytes as f64 / report.pack_bytes as f64;

    println!("=== git-pack benchmark ===");
    println!("commits:     {commits}");
    println!(
        "objects:     {} (commits: {}, trees: {}, blobs: {}, tags: {})",
        report.object_count, report.commits, report.trees, report.blobs, report.tags
    );
    println!(
        "deltas:      {} (ofs: {}, ref: {}, max depth: {})",
        report.ofs_deltas + report.ref_deltas,
        report.ofs_deltas,
        report.ref_deltas,
        report.max_delta_depth
    );
    println!(
        "size:        {} bytes packed -> {} bytes unpacked ({ratio:.2}x)",
        report.pack_bytes, report.unpacked_bytes
    );
    println!(
        "iterations:  {} (median: {:.2} ms, best: {:.2} ms)",
        samples.len(),
        median.as_secs_f64() * 1000.0,
        best.as_secs_f64() * 1000.0
    );
    println!("throughput:  {objs_per_sec:.0} objs/sec | {mb_per_sec:.2} MiB/sec (unpacked + SHA-1 + CRC32)");
    Ok(())
}
