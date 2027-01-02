use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Declare the custom cfg so rustc never emits unexpected_cfgs warnings.
    println!("cargo:rustc-check-cfg=cfg(has_native_x11)");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let native_dir = manifest_dir.join("../../native/talon_x11");
    let c_src = native_dir.join("talon_x11.c");
    let c_hdr = native_dir.join("talon_x11.h");

    println!("cargo:rerun-if-changed={}", native_dir.display());
    println!("cargo:rerun-if-changed={}", c_src.display());
    println!("cargo:rerun-if-changed={}", c_hdr.display());
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    println!("cargo:rerun-if-env-changed=TALON_DISABLE_NATIVE_X11");

    if env::var("TALON_DISABLE_NATIVE_X11").ok().as_deref() == Some("1") {
        return;
    }

    if !c_src.is_file() || !c_hdr.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("talon_x11.o");
    let lib_path = out_dir.join("libtalon_x11.a");

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_string());

    let cc_status = Command::new(&cc)
        .arg("-O3")
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-fPIC")
        .arg("-fstack-protector-strong")
        .arg("-D_FORTIFY_SOURCE=2")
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
            panic!(
                "Failed to compile {} with {} (exit status: {})",
                c_src.display(),
                cc,
                status
            );
        }
        Err(err) => {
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
            panic!(
                "Failed to archive {} with {} (exit status: {})",
                lib_path.display(),
                ar,
                status
            );
        }
        Err(err) => {
            panic!(
                "Failed to spawn archiver '{}' for {}: {}",
                ar,
                lib_path.display(),
                err
            );
        }
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=talon_x11");
    println!("cargo:rustc-link-lib=dylib=X11");
    println!("cargo:rustc-link-lib=dylib=Xext");
    println!("cargo:rustc-link-lib=dylib=dl");
    println!("cargo:rustc-cfg=has_native_x11");
}
