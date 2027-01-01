use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use git_pack::ObjectKind;
use git_pack::idx::PackIndex;
use git_pack::pack::PackFile;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("git-pack-test-{name}-{}-{nanos}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("git binary must be available");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn build_fixture_repo(repo: &Path) {
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["config", "user.name", "Tester"]);
    git(repo, &["config", "user.email", "tester@example.com"]);

    fs::create_dir_all(repo.join("nested/dir")).unwrap();

    // High-entropy binary blob (triggers stored/incompressible deflate blocks)
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut random_bin = Vec::with_capacity(8192);
    for _ in 0..8192 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        random_bin.push((state & 0xff) as u8);
    }
    fs::write(repo.join("nested/dir/random.bin"), &random_bin).unwrap();

    // Large structured text file edited across 20 commits to guarantee deep OFS_DELTA chains
    let mut lines: Vec<String> = (0..400)
        .map(|i| format!("record_{i:04}: alpha beta gamma delta epsilon value={}", i * 17))
        .collect();

    for rev in 0..20 {
        let idx = (rev * 19) % lines.len();
        lines[idx] = format!("record_{idx:04}: UPDATED at revision {rev} with extra payload!");
        lines.push(format!("tail_line_{rev:02}: appended delta content"));

        fs::write(repo.join("large.txt"), lines.join("\n")).unwrap();
        fs::write(repo.join("small.txt"), format!("small rev {rev}\n")).unwrap();

        git(repo, &["add", "."]);
        let msg = format!("revision {rev}");
        git(repo, &["commit", "-q", "-m", &msg]);
    }

    git(repo, &["tag", "-a", "v1.0", "-m", "annotated release tag"]);
}

fn find_single_pack(dir: &Path) -> (PathBuf, PathBuf) {
    let packs: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("pack"))
        .collect();
    assert_eq!(packs.len(), 1, "expected 1 packfile in {}", dir.display());
    let pack = packs.into_iter().next().unwrap();
    let idx = pack.with_extension("idx");
    assert!(idx.exists(), "companion .idx missing");
    (pack, idx)
}

#[test]
fn real_git_ofs_delta_pack_matches_git_cat_file_and_verify_pack() {
    let tmp = TempDir::new("ofs-delta");
    let repo = tmp.path();
    build_fixture_repo(repo);

    git(repo, &["gc", "-q", "--aggressive", "--prune=now"]);

    let pack_dir = repo.join(".git/objects/pack");
    let (pack_path, idx_path) = find_single_pack(&pack_dir);

    // Confirm git verify-pack succeeds and inspect its object/delta counts
    let vp_out = String::from_utf8(git(
        repo,
        &["verify-pack", "-v", pack_path.to_str().unwrap()],
    ))
    .unwrap();
    assert!(vp_out.contains("chain length"));

    let pack = PackFile::open_with_idx(&pack_path, &idx_path).unwrap();
    let report = pack.verify_all().unwrap();

    assert!(report.idx_verified);
    assert!(report.commits >= 20);
    assert!(report.trees >= 20);
    assert!(report.blobs >= 20);
    assert_eq!(report.tags, 1);
    assert!(
        report.ofs_deltas >= 15,
        "expected >= 15 OFS_DELTA objects, got {}",
        report.ofs_deltas
    );
    assert!(report.max_delta_depth >= 2);

    // Byte-for-byte comparison of EVERY object against `git cat-file`
    let idx = pack.index().unwrap();
    for entry in idx.entries() {
        let hex = entry.oid.to_hex();
        let obj = pack.read_object(&entry.oid).unwrap();

        let git_type = String::from_utf8(git(repo, &["cat-file", "-t", &hex])).unwrap();
        assert_eq!(obj.kind.as_str(), git_type.trim(), "type mismatch for {hex}");

        let raw_git = git(repo, &["cat-file", obj.kind.as_str(), &hex]);
        assert_eq!(obj.data, raw_git, "raw payload mismatch for {hex}");

        if matches!(
            obj.kind,
            ObjectKind::Blob | ObjectKind::Commit | ObjectKind::Tag
        ) {
            let pretty_git = git(repo, &["cat-file", "-p", &hex]);
            assert_eq!(obj.data, pretty_git, "cat-file -p mismatch for {hex}");
        }
    }
}

#[test]
fn real_git_ref_delta_pack_matches_git_cat_file() {
    let tmp = TempDir::new("ref-delta");
    let repo = tmp.path();
    build_fixture_repo(repo);

    // Collect all object OIDs
    let rev_list = git(repo, &["rev-list", "--objects", "--all"]);

    // Run `git pack-objects --stdout` WITHOUT `--delta-base-offset` to force REF_DELTA
    let mut pack_proc = Command::new("git")
        .current_dir(repo)
        .args(["pack-objects", "--stdout", "--window=50", "--depth=50", "-q"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        pack_proc.stdin.as_mut().unwrap().write_all(&rev_list).unwrap();
    }
    let pack_out = pack_proc.wait_with_output().unwrap();
    assert!(
        pack_out.status.success(),
        "pack-objects failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );

    let custom_pack = repo.join("refdelta.pack");
    fs::write(&custom_pack, &pack_out.stdout).unwrap();
    git(repo, &["index-pack", custom_pack.to_str().unwrap()]);
    let custom_idx = custom_pack.with_extension("idx");

    let idx = PackIndex::from_file(&custom_idx).unwrap();
    let pack = PackFile::parse(fs::read(&custom_pack).unwrap(), Some(idx)).unwrap();
    let report = pack.verify_all().unwrap();

    assert!(report.idx_verified);
    assert_eq!(report.ofs_deltas, 0);
    assert!(
        report.ref_deltas >= 15,
        "expected >= 15 REF_DELTA objects, got {}",
        report.ref_deltas
    );

    for entry in pack.index().unwrap().entries() {
        let hex = entry.oid.to_hex();
        let obj = pack.read_object(&entry.oid).unwrap();
        let raw_git = git(repo, &["cat-file", obj.kind.as_str(), &hex]);
        assert_eq!(obj.data, raw_git, "REF_DELTA payload mismatch for {hex}");
    }
}

#[test]
fn cli_verify_cat_and_inspect() {
    let tmp = TempDir::new("cli-e2e");
    let repo = tmp.path();
    build_fixture_repo(repo);
    git(repo, &["gc", "-q", "--aggressive", "--prune=now"]);

    let bin = env!("CARGO_BIN_EXE_git-pack");
    let (pack_path, idx_path) = find_single_pack(&repo.join(".git/objects/pack"));

    // verify via .idx path
    let out = Command::new(bin)
        .args(["verify", idx_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status:      OK"));

    // inspect via repo root
    let out = Command::new(bin)
        .args(["inspect", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("status:      OK"));

    // cat HEAD:large.txt blob and compare byte-for-byte with `git cat-file -p`
    let blob_oid = String::from_utf8(git(repo, &["rev-parse", "HEAD:large.txt"]))
        .unwrap()
        .trim()
        .to_string();
    let expected = git(repo, &["cat-file", "-p", &blob_oid]);
    let out = Command::new(bin)
        .args(["cat", pack_path.to_str().unwrap(), &blob_oid])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, expected);
}
