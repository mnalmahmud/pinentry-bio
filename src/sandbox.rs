//! Limits what this process can still do, once it has everything it needs open.
//!
//! Call `start` when normal pinentry runs and the folder and TPM are open, while there is a
//! single thread. `pinentry` is its process. It returns what is on. An error is no reason to stop.
cfg_select! {
    target_os = "linux" => {
        mod linux;
        pub use linux::start;
    }
    target_os = "openbsd" => {
        mod openbsd;
        pub use openbsd::{allow, start};
    }
    target_os = "freebsd" => {
        mod freebsd;
        pub use freebsd::{ask_to_stop, connect, start};
    }
    _ => {
        pub fn start(_: Option<&Folder>, _: Option<u32>) -> anyhow::Result<&'static str> {
            anyhow::bail!("this system has none that fits")
        }
    }
}

use crate::{commands::Report, store::Folder};

/// For `--check`. Also starts it.
pub fn check(folder: Option<&Folder>, report: &Report) {
    #[cfg(target_os = "linux")]
    linux::report_policy(report);
    match start(folder, None) {
        Ok(on) => report.works(&format!("Extra protection is on ({on})")),
        Err(_) if cfg!(any(windows, target_os = "macos", target_os = "dragonfly")) => (),
        Err(error) => report.note(&format!("Extra protection is off, because {error:#}")),
    }
}

/// For tests of limits that cover the whole process: runs `test` again in one of its own.
/// `false` means that this is that process.
#[cfg(all(test, any(target_os = "openbsd", target_os = "freebsd")))]
fn run_alone(test: &str) -> anyhow::Result<bool> {
    const ALONE: &str = "PINENTRY_BIO_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return Ok(false);
    }
    let mut again = std::process::Command::new(std::env::current_exe()?);
    let again = again.args(["--exact", &format!("sandbox::{test}"), "--test-threads=1"]);
    let output = again.env(ALONE, "1").output()?;
    let output = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(output.contains("1 passed"), "{output}");
    Ok(true)
}
