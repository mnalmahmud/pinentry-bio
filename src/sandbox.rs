//! Limits what this process can still do, once it has everything it needs open.
//!
//! Call `start` when normal pinentry runs and the folder and TPM are open, while there is a
//! single thread. It returns what is on. An error is no reason to stop.
cfg_select! {
    target_os = "linux" => {
        mod linux;
        pub use linux::start;
    }
    target_os = "openbsd" => {
        mod openbsd;
        pub use openbsd::{allow, start};
    }
    _ => {
        /// `FreeBSD`'s Capsicum would stop us from connecting to D-Bus later on.
        pub fn start(_: Option<&OwnedFd>) -> anyhow::Result<&'static str> {
            anyhow::bail!("this system has none that fits; entries are protected without it")
        }
    }
}

use crate::commands::Report;
use std::os::fd::OwnedFd;

/// For `--check`. Also starts it.
pub fn check(folder: Option<&OwnedFd>, report: &mut Report) {
    #[cfg(target_os = "linux")]
    linux::report_policy(report);
    match start(folder) {
        Ok(on) => report.add("sandbox", Ok(on)),
        Err(error) => report.note("sandbox", &format!("{error:#}")),
    }
}
