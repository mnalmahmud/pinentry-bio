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

use anyhow::Result;
pub use backend::check;
use request::Asker;

/// Notes in the system log that a passphrase is about to be returned. Call it before that,
/// so that a program which got one by trickery cannot stop the note by killing us.
pub fn record(key: &[u8], asker: &Asker) -> Result<()> {
    let mut text = format!(
        "returning the saved passphrase of key {} to {asker}",
        key.escape_ascii()
    );
    if !asker.chain.is_empty() {
        text = format!("{text} ({})", asker.chain);
    }
    crate::log::always(&text)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::time::Duration;

    /// With the command from the README. The log can take a moment.
    #[test]
    fn the_note_can_be_read() -> Result<()> {
        let key = format!("test/{}", std::process::id());
        record(key.as_bytes(), &Asker::default())?;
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
