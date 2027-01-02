use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rc_path = manifest_dir.join("talon.rc");
    let manifest_path = manifest_dir.join("talon.manifest");
    let icon_path = manifest_dir.join("../../assets/talon.ico");

    println!("cargo:rerun-if-changed={}", rc_path.display());
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    println!("cargo:rerun-if-changed={}", icon_path.display());
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");

    if !rc_path.is_file() || !icon_path.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        let res_path = out_dir.join("talon.res");
        let rc_bin = env::var("RC").unwrap_or_else(|_| "rc.exe".to_string());
        let ok = Command::new(&rc_bin)
            .arg("/nologo")
            .arg(format!("/fo{}", res_path.display()))
            .arg(&rc_path)
            .current_dir(&manifest_dir)
            .status()
            .is_ok_and(|s| s.success());
        if ok && res_path.is_file() {
            println!("cargo:rustc-link-arg-bin=talon={}", res_path.display());
        } else {
            println!(
                "cargo:warning=Windows Resource Compiler '{}' not found; talon.exe will build without embedded .ico resource",
                rc_bin
            );
        }
    } else {
        let res_obj = out_dir.join("talon_res.o");
        let windres = env::var("WINDRES").unwrap_or_else(|_| "windres".to_string());
        let ok = Command::new(&windres)
            .arg(&rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&res_obj)
            .current_dir(&manifest_dir)
            .status()
            .is_ok_and(|s| s.success());
        if ok && res_obj.is_file() {
            println!("cargo:rustc-link-arg-bin=talon={}", res_obj.display());
        } else {
            println!(
                "cargo:warning=GNU '{}' not found; talon.exe will build without embedded .ico resource",
                windres
            );
        }
    }
}
