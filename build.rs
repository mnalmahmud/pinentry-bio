//! Compiles the Swift part of the Mac program with Apple's own compiler, which is there
//! wherever Rust can link. Other systems need nothing.
use std::{env, error::Error, path::Path, process::Command};

fn main() -> Result<(), Box<dyn Error>> {
    const SOURCES: [&str; 2] = [
        "src/auth/local_authentication.swift",
        "src/store/keychain.swift",
    ];
    for source in SOURCES {
        println!("cargo::rerun-if-changed={source}");
    }
    if env::var("CARGO_CFG_TARGET_OS")? != "macos" {
        return Ok(());
    }
    let object = Path::new(&env::var("OUT_DIR")?).join("macos.o");
    let status = Command::new("xcrun")
        .args(["swiftc", "-O", "-parse-as-library", "-warnings-as-errors"])
        .args(["-module-name", "PinentryBio", "-emit-object"])
        .arg("-whole-module-optimization") // for one object of both files
        .args(SOURCES)
        // The oldest macOS that runs on Apple silicon, and what Rust builds for too.
        .args(["-target", "arm64-apple-macos11.0", "-o"])
        .arg(&object)
        .status()?;
    if !status.success() {
        return Err("swiftc failed".into());
    }
    println!("cargo::rustc-link-arg={}", object.display());
    // Swift's own libraries are part of macOS. The compiler has small ones for older systems.
    let ask = |words: &[&str]| -> Result<String, Box<dyn Error>> {
        let answer = Command::new("xcrun").args(words).output()?;
        Ok(String::from_utf8(answer.stdout)?.trim().into())
    };
    let sdk = ask(&["--sdk", "macosx", "--show-sdk-path"])?;
    println!("cargo::rustc-link-search=native={sdk}/usr/lib/swift");
    let compiler = ask(&["--find", "swiftc"])?;
    let toolchain = Path::new(&compiler)
        .ancestors()
        .nth(2)
        .ok_or("no toolchain")?;
    println!(
        "cargo::rustc-link-search=native={}/lib/swift/macosx",
        toolchain.display()
    );
    Ok(())
}
