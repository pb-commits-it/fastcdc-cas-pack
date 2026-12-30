use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fastcdc-pack")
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
