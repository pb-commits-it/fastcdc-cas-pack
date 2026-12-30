use std::env;
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_avx512_stdarch)");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let Ok(output) = Command::new(rustc).arg("--version").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let version = String::from_utf8_lossy(&output.stdout);
    // Format: "rustc 1.89.0 (...)" or "rustc 1.100.1 (...)"
    let Some(ver_token) = version.split_whitespace().nth(1) else {
        return;
    };
    let mut parts = ver_token.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // stdarch_x86_avx512 & avx512f/avx512vl target_feature stabilized in Rust 1.89.0.
    if (major, minor) >= (1, 89) {
        println!("cargo:rustc-cfg=has_avx512_stdarch");
    }
}
