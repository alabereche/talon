use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Declare the custom cfg so rustc 1.80+ never emits unexpected_cfgs warnings.
    println!("cargo:rustc-check-cfg=cfg(has_native_vision)");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let native_dir = manifest_dir.join("../../native/talon_vision");
    let c_src = native_dir.join("talon_vision.c");
    let c_hdr = native_dir.join("talon_vision.h");

    println!("cargo:rerun-if-changed={}", native_dir.display());
    println!("cargo:rerun-if-changed={}", c_src.display());
    println!("cargo:rerun-if-changed={}", c_hdr.display());
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    println!("cargo:rerun-if-env-changed=TALON_DISABLE_NATIVE_VISION");

    if env::var("TALON_DISABLE_NATIVE_VISION").ok().as_deref() == Some("1") {
        return;
    }

    if !c_src.is_file() || !c_hdr.is_file() {
        // Pure-Rust fallback remains active until native/talon_vision lands.
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if target_env == "msvc" {
        let obj_path = out_dir.join("talon_vision.obj");
        let lib_path = out_dir.join("talon_vision.lib");
        let cl = env::var("CC").unwrap_or_else(|_| "cl.exe".to_string());
        let lib_tool = env::var("AR").unwrap_or_else(|_| "lib.exe".to_string());

        let cc_ok = Command::new(&cl)
            .arg("/nologo")
            .arg("/O2")
            .arg("/W3")
            .arg("/GS")
            .arg("/std:c11")
            .arg("/c")
            .arg(format!("/I{}", native_dir.display()))
            .arg(&c_src)
            .arg(format!("/Fo{}", obj_path.display()))
            .status()
            .is_ok_and(|s| s.success());

        if !cc_ok {
            println!(
                "cargo:warning=MSVC C11 compiler '{}' unavailable or failed; using pure-Rust vision engine",
                cl
            );
            return;
        }

        let ar_ok = Command::new(&lib_tool)
            .arg("/nologo")
            .arg(format!("/OUT:{}", lib_path.display()))
            .arg(&obj_path)
            .status()
            .is_ok_and(|s| s.success());

        if !ar_ok {
            println!(
                "cargo:warning=MSVC archiver '{}' unavailable or failed; using pure-Rust vision engine",
                lib_tool
            );
            return;
        }

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=talon_vision");
        println!("cargo:rustc-cfg=has_native_vision");
        return;
    }

    let obj_path = out_dir.join("talon_vision.o");
    let lib_path = out_dir.join("libtalon_vision.a");

    let cc = env::var("CC").unwrap_or_else(|_| {
        if target_os == "windows" {
            "gcc".to_string()
        } else {
            "cc".to_string()
        }
    });
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());

    let mut cc_cmd = Command::new(&cc);
    cc_cmd
        .arg("-O3")
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra");
    if target_os != "windows" {
        cc_cmd
            .arg("-fPIC")
            .arg("-fstack-protector-strong")
            .arg("-D_FORTIFY_SOURCE=2");
    }
    let cc_status = cc_cmd
        .arg("-I")
        .arg(&native_dir)
        .arg("-c")
        .arg(&c_src)
        .arg("-o")
        .arg(&obj_path)
        .status();

    match cc_status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            if target_os == "windows" {
                println!(
                    "cargo:warning=C11 compiler '{}' exited with {}; using pure-Rust vision fallback",
                    cc, status
                );
                return;
            }
            panic!(
                "Failed to compile {} with {} (exit status: {})",
                c_src.display(),
                cc,
                status
            );
        }
        Err(err) => {
            if target_os == "windows" {
                println!(
                    "cargo:warning=C11 compiler '{}' not found ({}); using pure-Rust vision fallback",
                    cc, err
                );
                return;
            }
            panic!(
                "Failed to spawn C compiler '{}' for {}: {}",
                cc,
                c_src.display(),
                err
            );
        }
    }

    let ar_status = Command::new(&ar)
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status();

    match ar_status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            if target_os == "windows" {
                println!(
                    "cargo:warning=Archiver '{}' exited with {}; using pure-Rust vision fallback",
                    ar, status
                );
                return;
            }
            panic!(
                "Failed to archive {} with {} (exit status: {})",
                lib_path.display(),
                ar,
                status
            );
        }
        Err(err) => {
            if target_os == "windows" {
                println!(
                    "cargo:warning=Archiver '{}' not found ({}); using pure-Rust vision fallback",
                    ar, err
                );
                return;
            }
            panic!(
                "Failed to spawn archiver '{}' for {}: {}",
                ar,
                lib_path.display(),
                err
            );
        }
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=talon_vision");
    println!("cargo:rustc-cfg=has_native_vision");
}
