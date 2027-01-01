//! Asking the person at the computer for approval.
pub mod request;

cfg_select! {
    windows => {
        pub mod hello;
        use hello as backend;
    }
    target_os = "macos" => {
        pub mod local_authentication;
        use local_authentication as backend;
    }
    _ => {
        mod fprintd;
        mod polkit;
        mod screen;
        use polkit as backend;
        pub use fprintd::can_ask as can_ask_for_finger;
        pub use polkit::ask;
    }
}

use crate::{key::KeyIdentifier, secret::Secret};
use anyhow::{Error, Result};
pub use backend::check;
use request::Asker;
use std::fmt::{self, Display, Formatter};

/// What came of asking for something that needs approval.
pub enum Outcome {
    /// The passphrase, or on Windows first the key that opens it.
    Secret(Secret),
    /// Beyond repair, so saving again makes sense.
    Unreadable(Error),
}

/// The error if the person refuses, cancels or does not answer in time. Nothing is broken then.
#[derive(Debug)]
pub struct NotApproved;

impl Display for NotApproved {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("not approved")
    }
}

/// Who has to approve before an entry opens.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Rule {
    /// Only for tests and `--check`.
    #[cfg(target_os = "macos")]
    Nobody = 0,
    AnyWay = 1,
    /// On macOS only those added now. Another finger, or one less, and it opens never again.
    Finger = 2,
}

/// Notes in the system log that a passphrase is about to be returned. Call it before that,
/// so that a program which got one by trickery cannot stop the note by killing us.
pub fn record(key: &KeyIdentifier, asker: &Asker) -> Result<()> {
    let mut text = format!("returning the saved passphrase of key {key} to {asker}");
    if !asker.chain.is_empty() {
        text = format!("{text} ({})", asker.chain);
    }
    crate::log::always(&text)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use std::time::Duration;

    /// With the command from the README. The log can take a moment.
    #[test]
    fn the_note_can_be_read() -> Result<()> {
        let key = format!("test/{}", std::process::id());
        let id = KeyIdentifier::parse(key.as_bytes()).context("no identifier")?;
        record(&id, &Asker::default())?;
        let expected = format!("returning the saved passphrase of key {key} to GnuPG");
        let what = "eventMessage CONTAINS \"returning the saved passphrase\"";
        for _ in 0..10_u8 {
            let mut command = std::process::Command::new("/usr/bin/log");
            let command = command.args(["show", "--last", "1m", "--predicate", what]);
            if String::from_utf8_lossy(&command.output()?.stdout).contains(&expected) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        anyhow::bail!("it is not in the log")
    }
}
