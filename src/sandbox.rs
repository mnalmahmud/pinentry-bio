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
        pub fn start(_: Option<&Folder>) -> anyhow::Result<&'static str> {
            anyhow::bail!("this system has none that fits")
        }
    }
}

use crate::{commands::Report, store::Folder};

/// For `--check`. Also starts it.
pub fn check(folder: Option<&Folder>, report: &Report) {
    #[cfg(target_os = "linux")]
    linux::report_policy(report);
    match start(folder) {
        Ok(on) => report.works(&format!("Extra protection is on ({on})")),
        Err(_) if cfg!(not(any(target_os = "linux", target_os = "openbsd"))) => (),
        Err(error) => report.note(&format!("Extra protection is off, because {error:#}")),
    }
}
