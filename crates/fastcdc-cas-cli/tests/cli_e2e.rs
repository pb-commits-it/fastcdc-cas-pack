use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, ExitStatus, Stdio};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fastcdc-pack")
}

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = vec![0u8; len];
    let mut i = 0;
    while i < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let b = z.to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&b[..take]);
        i += take;
    }
    out
}

/// Spawn `fastcdc-pack` with stdout connected to a Unix socket whose peer read end
/// is ALREADY closed, guaranteeing a deterministic `EPIPE` / `BrokenPipe` on the very
/// first stdout write without relying on buffer sizes or timing!
fn run_with_closed_stdout_pipe(args: &[&str]) -> (ExitStatus, String) {
    let (rx, tx) = UnixStream::pair().unwrap();
    drop(rx);
    let write_fd: OwnedFd = tx.into();

    let out = Command::new(bin())
        .args(args)
        .stdout(Stdio::from(write_fd))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_init_snapshot_ls_verify_inspect_restore_rm_roundtrip() {
    let repo = TempDir::new().unwrap();
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();

    fs::create_dir_all(src.path().join("pkg")).unwrap();
    let content = b"fn compute(x: u64) -> u64 { x.wrapping_mul(3) }\n".repeat(300);
    fs::write(src.path().join("pkg/lib.rs"), &content).unwrap();

    // 1. init
    let out = Command::new(bin())
        .args(["init", repo.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. snapshot --json
    let out = Command::new(bin())
        .args([
            "snapshot",
            repo.path().to_str().unwrap(),
            src.path().to_str().unwrap(),
            "--tag",
            "env=test",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let snap_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let snap_id = snap_json["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(snap_id.len(), 64);

    // 3. ls --json
    let out = Command::new(bin())
        .args(["ls", repo.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);

    // 4. verify --deep --json
    let out = Command::new(bin())
        .args(["verify", repo.path().to_str().unwrap(), "--deep", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let vr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(vr["ok"], true);

    // 5. inspect --json
    let out = Command::new(bin())
        .args(["inspect", repo.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let ins: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ins["snapshot_count"], 1);

    // 6. restore
    let out = Command::new(bin())
        .args([
            "restore",
            repo.path().to_str().unwrap(),
            &snap_id,
            dst.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(dst.path().join("pkg/lib.rs")).unwrap(), content);

    // 7. rm
    let out = Command::new(bin())
        .args(["rm", repo.path().to_str().unwrap(), &snap_id])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(bin())
        .args(["ls", repo.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listed2: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(listed2.as_array().unwrap().is_empty());

    // 8. gc --repack-threshold 0.0 --json
    let out = Command::new(bin())
        .args([
            "gc",
            repo.path().to_str().unwrap(),
            "--repack-threshold",
            "0.0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gc_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(gc_json["live_chunks"], 0);
    assert!(gc_json["packs_deleted"].as_u64().unwrap() >= 1);
}

#[test]
fn cli_gc_dry_run_is_read_only_and_repack_coalesces_packs() {
    let repo = TempDir::new().unwrap();
    let repo_s = repo.path().to_str().unwrap();

    assert!(Command::new(bin())
        .args([
            "init",
            repo_s,
            "--min-size",
            "512",
            "--avg-size",
            "2048",
            "--max-size",
            "8192",
            "--pack-target-bytes",
            "262144",
        ])
        .status()
        .unwrap()
        .success());

    let mut snap_ids = Vec::new();
    for i in 0..6u64 {
        let src = TempDir::new().unwrap();
        fs::write(src.path().join("f.bin"), prng_bytes(10 + i, 10 * 1024)).unwrap();
        let out = Command::new(bin())
            .args(["snapshot", repo_s, src.path().to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        snap_ids.push(v["snapshot_id"].as_str().unwrap().to_string());
    }

    // Delete 2 snapshots -> 2 dead packs, 4 small live packs.
    for dead in &snap_ids[..2] {
        assert!(Command::new(bin())
            .args(["rm", repo_s, dead])
            .status()
            .unwrap()
            .success());
    }

    // gc --dry-run --json leaves CURRENT byte-identical and matches actual gc!
    let current_before = fs::read(repo.path().join("CURRENT")).unwrap();
    let dry_out = Command::new(bin())
        .args([
            "gc",
            repo_s,
            "--repack-threshold",
            "0.0",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    assert_eq!(
        fs::read(repo.path().join("CURRENT")).unwrap(),
        current_before
    );
    let gc_plan: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(gc_plan["packs_to_delete"], 2);
    assert_eq!(gc_plan["packs_to_keep"], 4);

    let gc_out = Command::new(bin())
        .args(["gc", repo_s, "--repack-threshold", "0.0", "--json"])
        .output()
        .unwrap();
    assert!(gc_out.status.success());
    let gc_stats: serde_json::Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(gc_stats["live_chunks"], gc_plan["live_chunks"]);
    assert_eq!(gc_stats["dead_chunks"], gc_plan["dead_chunks"]);
    assert_eq!(gc_stats["packs_kept"], gc_plan["packs_to_keep"]);

    // repack --dry-run --json followed by repack --min-fill-ratio 0.99 --json coalesces 4 -> 1 pack!
    let current_mid = fs::read(repo.path().join("CURRENT")).unwrap();
    let rdry = Command::new(bin())
        .args([
            "repack",
            repo_s,
            "--min-fill-ratio",
            "0.99",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rdry.status.success());
    assert_eq!(fs::read(repo.path().join("CURRENT")).unwrap(), current_mid);
    let rplan: serde_json::Value = serde_json::from_slice(&rdry.stdout).unwrap();
    assert_eq!(rplan["packs_to_coalesce"], 4);

    let rrun = Command::new(bin())
        .args(["repack", repo_s, "--min-fill-ratio", "0.99", "--json"])
        .output()
        .unwrap();
    assert!(rrun.status.success());
    let rstats: serde_json::Value = serde_json::from_slice(&rrun.stdout).unwrap();
    assert_eq!(rstats["packs_coalesced"], 4);
    assert_eq!(rstats["packs_created"], 1);
    assert_eq!(rstats["packs_deleted"], 4);

    let verify_out = Command::new(bin())
        .args(["verify", repo_s, "--deep", "--json"])
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let vr: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(vr["ok"], true);
    assert_eq!(vr["packs_verified"], 1);
}

#[test]
fn cli_diff_merkle_inspect_and_incremental_export_import() {
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let a_s = repo_a.path().to_str().unwrap();
    let b_s = repo_b.path().to_str().unwrap();

    for r in [a_s, b_s] {
        assert!(Command::new(bin())
            .args([
                "init",
                r,
                "--min-size",
                "512",
                "--avg-size",
                "2048",
                "--max-size",
                "8192"
            ])
            .status()
            .unwrap()
            .success());
    }

    let d1 = work.path().join("v1");
    let d2 = work.path().join("v2");
    fs::create_dir_all(&d1).unwrap();
    fs::create_dir_all(&d2).unwrap();
    let shared = prng_bytes(0xaa, 32 * 1024);
    fs::write(d1.join("a.bin"), &shared).unwrap();
    fs::write(d1.join("b.bin"), b"removed-in-v2").unwrap();

    fs::write(
        d2.join("a.bin"),
        [&shared[..64], &[0x77; 24], &shared[64..]].concat(),
    )
    .unwrap();
    fs::write(d2.join("c.bin"), prng_bytes(0xbb, 12 * 1024)).unwrap();

    let out1 = Command::new(bin())
        .args(["snapshot", a_s, d1.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out1.status.success());
    let s1 = serde_json::from_slice::<serde_json::Value>(&out1.stdout).unwrap()["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let out2 = Command::new(bin())
        .args(["snapshot", a_s, d2.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let s2 = serde_json::from_slice::<serde_json::Value>(&out2.stdout).unwrap()["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // diff --limit 1 --json reports truncated == true and total_entries == 3!
    let diff_out = Command::new(bin())
        .args(["diff", a_s, &s1, &s2, "--limit", "1", "--json"])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let diff_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_json["truncated"], true);
    assert_eq!(diff_json["total_entries"], 3);
    assert_eq!(diff_json["entries"].as_array().unwrap().len(), 1);

    // inspect --merkle <id> --json returns exact 64-hex root matching diff!
    let m_out = Command::new(bin())
        .args(["inspect", a_s, "--merkle", &s1, "--json"])
        .output()
        .unwrap();
    assert!(m_out.status.success());
    let m_json: serde_json::Value = serde_json::from_slice(&m_out.stdout).unwrap();
    assert_eq!(m_json["merkle_root"], diff_json["base_merkle_root"]);

    // Export v1 full and v1->v2 incremental delta to bundle files.
    let b1_path = work.path().join("v1.bundle");
    let b2_path = work.path().join("v2.delta.bundle");
    let e1 = Command::new(bin())
        .args(["export", a_s, &s1, b1_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(e1.status.success());
    let e2 = Command::new(bin())
        .args([
            "export",
            a_s,
            &s2,
            b2_path.to_str().unwrap(),
            "--base",
            &s1,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(e2.status.success());
    let e2_json: serde_json::Value = serde_json::from_slice(&e2.stdout).unwrap();
    assert!(e2_json["chunks_skipped_from_base"].as_u64().unwrap() > 0);

    // import --expect <wrong-id> fails closed without advancing CURRENT!
    let b_current_before = fs::read(repo_b.path().join("CURRENT")).unwrap();
    let bad_imp = Command::new(bin())
        .args([
            "import",
            b_s,
            b1_path.to_str().unwrap(),
            "--expect",
            &s2,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_imp.status.success());
    assert_eq!(
        fs::read(repo_b.path().join("CURRENT")).unwrap(),
        b_current_before
    );

    // Import both with pinned --expect <exact-id>, restore v2 bit-exact, verify --deep!
    let imp1 = Command::new(bin())
        .args([
            "import",
            b_s,
            b1_path.to_str().unwrap(),
            "--expect",
            &s1,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(imp1.status.success());

    let imp2 = Command::new(bin())
        .args([
            "import",
            b_s,
            b2_path.to_str().unwrap(),
            "--expect",
            &s2,
            "--max-total-bytes",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(imp2.status.success());

    let restored = work.path().join("restored-v2");
    assert!(Command::new(bin())
        .args(["restore", b_s, &s2, restored.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert_eq!(
        fs::read(restored.join("a.bin")).unwrap(),
        fs::read(d2.join("a.bin")).unwrap()
    );
    assert_eq!(
        fs::read(restored.join("c.bin")).unwrap(),
        fs::read(d2.join("c.bin")).unwrap()
    );

    let vr_out = Command::new(bin())
        .args(["verify", b_s, "--deep", "--json"])
        .output()
        .unwrap();
    assert!(vr_out.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&vr_out.stdout).unwrap()["ok"],
        true
    );
}

#[test]
fn cli_scrub_clean_corrupted_epipe_and_standalone_zstddict_pack() {
    let repo = TempDir::new().unwrap();
    let src = TempDir::new().unwrap();
    let repo_s = repo.path().to_str().unwrap();

    assert!(Command::new(bin())
        .args([
            "init",
            repo_s,
            "--min-size",
            "512",
            "--avg-size",
            "1024",
            "--max-size",
            "4096",
        ])
        .status()
        .unwrap()
        .success());

    // Write structured JSON to train a Zstd dictionary, then commit a second snapshot using it.
    let mut doc = Vec::new();
    for i in 0..320u64 {
        let salt = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        doc.extend_from_slice(
            format!("{{\"schema\":\"cli-scrub\",\"service\":\"pack\",\"seq\":{i},\"salt\":\"{salt:016x}\"}}\n")
                .as_bytes(),
        );
    }
    let f1 = src.path().join("seed.json");
    fs::write(&f1, &doc).unwrap();
    assert!(Command::new(bin())
        .args(["snapshot", repo_s, f1.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(bin())
        .args([
            "train-dict",
            repo_s,
            "--max-samples",
            "128",
            "--dict-size",
            "16384"
        ])
        .status()
        .unwrap()
        .success());

    let mut doc2 = doc.clone();
    doc2.extend_from_slice(
        b"{\"schema\":\"cli-scrub\",\"service\":\"pack\",\"extra\":\"dict-encoded-pack-2\"}\n",
    );
    let f2 = src.path().join("v2.json");
    fs::write(&f2, &doc2).unwrap();
    assert!(Command::new(bin())
        .args(["snapshot", repo_s, f2.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    // 1. Clean repo scrub exits 0.
    let clean = Command::new(bin())
        .args(["scrub", repo_s, "--deep", "--threads", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(clean.status.code(), Some(0));
    let clean_json: serde_json::Value = serde_json::from_slice(&clean.stdout).unwrap();
    assert_eq!(clean_json["ok"], true);

    // Find pack 1 and pack 2 (pack 2 contains ZstdDict chunks).
    let mut pack_paths: Vec<std::path::PathBuf> = fs::read_dir(repo.path().join("packs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    pack_paths.sort();
    assert_eq!(pack_paths.len(), 2);
    let pack1_path = pack_paths[0].clone();
    let pack2_path = pack_paths[1].clone();

    // 2. Standalone scrub of healthy ZstdDict pack 2:
    //    - without --repo: exits 0 with missing-dict warning
    //    - with --repo: exits 0 with 0 warnings!
    let stand_warn = Command::new(bin())
        .args([
            "scrub",
            "--pack-file",
            pack2_path.to_str().unwrap(),
            "--deep",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(stand_warn.status.code(), Some(0));
    let sw_json: serde_json::Value = serde_json::from_slice(&stand_warn.stdout).unwrap();
    assert_eq!(sw_json["ok"], true);
    assert!(
        sw_json["chunks_unverifiable_missing_dict"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(!sw_json["findings"].as_array().unwrap().is_empty());

    let stand_ok = Command::new(bin())
        .args([
            "scrub",
            "--pack-file",
            pack2_path.to_str().unwrap(),
            "--repo",
            repo_s,
            "--deep",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(stand_ok.status.code(), Some(0));
    let so_json: serde_json::Value = serde_json::from_slice(&stand_ok.stdout).unwrap();
    assert_eq!(so_json["ok"], true);
    assert_eq!(so_json["chunks_unverifiable_missing_dict"], 0);
    assert!(so_json["findings"].as_array().unwrap().is_empty());

    // Over-budget standalone scrub MUST exit 1 (never 0!) with budget_exceeded!
    let stand_budget = Command::new(bin())
        .args([
            "scrub",
            "--pack-file",
            pack2_path.to_str().unwrap(),
            "--max-pack-bytes",
            "64",
            "--deep",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(stand_budget.status.code(), Some(1));
    let sb_json: serde_json::Value = serde_json::from_slice(&stand_budget.stdout).unwrap();
    assert_eq!(sb_json["ok"], false);
    assert_eq!(sb_json["findings"][0]["category"], "budget_exceeded");

    // 3. Corrupt 1 payload byte in pack 1 -> default repo scrub (no --deep flag needed!)
    //    and explicit --deep scrub BOTH exit 1 with valid JSON & pack_payload_crc!
    let mut p1 = fs::read(&pack1_path).unwrap();
    p1[40] ^= 0x01;
    fs::write(&pack1_path, &p1).unwrap();

    let bad_default = Command::new(bin())
        .args(["scrub", repo_s, "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_default.status.code(), Some(1));
    let bad_default_json: serde_json::Value = serde_json::from_slice(&bad_default.stdout).unwrap();
    assert_eq!(bad_default_json["ok"], false);
    assert!(bad_default_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["category"] == "pack_payload_crc"));

    let bad = Command::new(bin())
        .args(["scrub", repo_s, "--deep", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let bad_json: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_json["ok"], false);
    assert!(bad_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["category"] == "pack_payload_crc"));

    // Explicit --shallow scrub clearly labels output as `(structure-only)`.
    let shallow_out = Command::new(bin())
        .args(["scrub", repo_s, "--shallow"])
        .output()
        .unwrap();
    assert_eq!(shallow_out.status.code(), Some(0));
    let shallow_txt = String::from_utf8_lossy(&shallow_out.stdout);
    assert!(
        shallow_txt.contains("(structure-only)"),
        "shallow scrub must label human output as structure-only: {shallow_txt:?}"
    );

    // Default standalone scrub (without --deep) on corrupted pack 1 also exits 1!
    let stand_bad = Command::new(bin())
        .args([
            "scrub",
            "--pack-file",
            pack1_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(stand_bad.status.code(), Some(1));
    let stand_bad_json: serde_json::Value = serde_json::from_slice(&stand_bad.stdout).unwrap();
    assert_eq!(stand_bad_json["ok"], false);
    assert!(stand_bad_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["category"] == "pack_payload_crc"));

    // 4. Close stdout early (guaranteed EPIPE!) on `scrub --deep --json` over the corrupted repo:
    //    MUST STILL exit 1 (NEVER 0, NEVER panic 101)!
    let (epipe_status, epipe_stderr) =
        run_with_closed_stdout_pipe(&["scrub", repo_s, "--deep", "--json"]);
    assert_eq!(
        epipe_status.code(),
        Some(1),
        "corrupted scrub with EPIPE must exit 1, got {epipe_status:?} stderr={epipe_stderr:?}"
    );
    assert!(
        !epipe_stderr.contains("panicked"),
        "scrub panicked on EPIPE: {epipe_stderr}"
    );
}

#[test]
fn cli_inspect_pack_chunks_limit_broken_pipe_and_terminal_escape_sanitization() {
    let repo = TempDir::new().unwrap();
    let repo_s = repo.path().to_str().unwrap();

    assert!(Command::new(bin())
        .args([
            "init",
            repo_s,
            "--min-size",
            "512",
            "--avg-size",
            "1024",
            "--max-size",
            "4096",
        ])
        .status()
        .unwrap()
        .success());

    // Create a directory with enough chunks for dict training + pack inspection,
    // plus a second snapshot whose filename & tag contain raw ESC (\x1b[31m) and bidi (\u{202e})!
    let d1 = TempDir::new().unwrap();
    let mut json_payload = Vec::new();
    for i in 0..320u64 {
        let salt = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        json_payload.extend_from_slice(
            format!("{{\"schema\":\"ins\",\"seq\":{i},\"salt\":\"{salt:016x}\"}}\n").as_bytes(),
        );
    }
    fs::write(d1.path().join("base.json"), &json_payload).unwrap();

    let out1 = Command::new(bin())
        .args(["snapshot", repo_s, d1.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out1.status.success());
    let s1 = serde_json::from_slice::<serde_json::Value>(&out1.stdout).unwrap()["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    assert!(Command::new(bin())
        .args([
            "train-dict",
            repo_s,
            "--max-samples",
            "128",
            "--dict-size",
            "16384"
        ])
        .status()
        .unwrap()
        .success());

    // 1. inspect --dicts --json
    let dicts_out = Command::new(bin())
        .args(["inspect", repo_s, "--dicts", "--json"])
        .output()
        .unwrap();
    assert!(dicts_out.status.success());
    let dicts_json: serde_json::Value = serde_json::from_slice(&dicts_out.stdout).unwrap();
    assert_eq!(dicts_json["active_dict_id"], 1);
    assert_eq!(dicts_json["dictionaries"].as_array().unwrap().len(), 1);

    // 2. inspect --pack 1 --chunks --limit 2 --json -> entries_truncated == true, len == 2!
    let pack_out = Command::new(bin())
        .args([
            "inspect", repo_s, "--pack", "1", "--chunks", "--limit", "2", "--json",
        ])
        .output()
        .unwrap();
    assert!(pack_out.status.success());
    let pack_json: serde_json::Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    assert_eq!(pack_json["entries_truncated"], true);
    assert_eq!(pack_json["entries"].as_array().unwrap().len(), 2);

    // 3. Healthy inspect --pack 1 --chunks --json with closed stdout (EPIPE) exits 0 without panic!
    let (epipe_status, epipe_stderr) = run_with_closed_stdout_pipe(&[
        "inspect", repo_s, "--pack", "1", "--chunks", "--limit", "0", "--json",
    ]);
    assert_eq!(
        epipe_status.code(),
        Some(0),
        "healthy inspect on EPIPE must exit 0, got {epipe_status:?} stderr={epipe_stderr:?}"
    );
    assert!(
        !epipe_stderr.contains("panicked"),
        "inspect panicked on EPIPE: {epipe_stderr}"
    );

    // 4. Terminal-escape, line-separator & Unicode bidi/format sanitization in human `diff` and `ls`!
    let d2 = TempDir::new().unwrap();
    fs::write(d2.path().join("base.json"), &json_payload).unwrap();
    let hostile_name = "evil-\x1b[31mred-\u{202e}\u{2028}\u{200b}txt.bin";
    fs::write(d2.path().join(hostile_name), b"hostile-terminal-test").unwrap();

    let hostile_tag = "note=bad\x1b[31m-\u{202e}\u{2029}tag";
    let out2 = Command::new(bin())
        .args([
            "snapshot",
            repo_s,
            d2.path().to_str().unwrap(),
            "--tag",
            hostile_tag,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let s2 = serde_json::from_slice::<serde_json::Value>(&out2.stdout).unwrap()["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let diff_human = Command::new(bin())
        .args(["diff", repo_s, &s1, &s2])
        .output()
        .unwrap();
    assert!(diff_human.status.success());
    let diff_txt = String::from_utf8_lossy(&diff_human.stdout);
    assert!(
        !diff_txt.contains('\x1b'),
        "raw ESC leaked into human diff output: {diff_txt:?}"
    );
    assert!(
        !diff_txt.contains('\u{202e}')
            && !diff_txt.contains('\u{2028}')
            && !diff_txt.contains('\u{200b}'),
        "raw bidi/format/separator leaked into human diff output: {diff_txt:?}"
    );
    assert!(diff_txt.contains("\\x1b[31mred-\\u{202e}\\u{2028}\\u{200b}txt.bin"));

    let ls_human = Command::new(bin()).args(["ls", repo_s]).output().unwrap();
    assert!(ls_human.status.success());
    let ls_txt = String::from_utf8_lossy(&ls_human.stdout);
    assert!(!ls_txt.contains('\x1b'), "raw ESC leaked into ls output");
    assert!(
        !ls_txt.contains('\u{202e}') && !ls_txt.contains('\u{2029}'),
        "raw bidi/paragraph-separator leaked into ls output"
    );
    assert!(ls_txt.contains("\\x1b[31m-\\u{202e}\\u{2029}tag"));
}
