//! Asking the person at the computer for approval.
pub mod request;

cfg_select! {
    windows => {
        pub mod hello;
        use hello as backend;
    }
    target_os = "macos" => {
        pub mod macos;
        use macos as backend;
    }
    _ => {
        mod fprintd;
        mod polkit;
        use polkit as backend;
        pub use polkit::approve;
    }
}

use anyhow::Result;
pub use backend::check;
use request::Asker;

/// Notes in the system log that a passphrase is about to be returned. Call it before that,
/// so that a program which got one by trickery cannot stop the note by killing us.
pub fn record(key: &[u8], asker: &Asker) -> Result<()> {
    let text = format!(
        "returning the saved passphrase of key {} to {asker}",
        key.escape_ascii()
    );
    write_to_log(&text)
}

#[cfg(unix)]
fn write_to_log(text: &str) -> Result<()> {
    use nix::libc;
    let text = std::ffi::CString::new(text)?;
    open_log();
    // SAFETY: both strings end in a zero byte.
    unsafe { libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), text.as_ptr()) };
    Ok(())
}

/// Connects to the system log and reads the time zone, which `FreeBSD`'s sandbox would stop.
#[cfg(unix)]
pub fn open_log() {
    use nix::libc;
    let options = libc::LOG_PID | libc::LOG_NDELAY;
    // SAFETY: the name ends in a zero byte, and is kept but never freed. A fixed one, because
    // whoever starts us chooses the default.
    unsafe {
        libc::openlog(c"pinentry-bio".as_ptr(), options, libc::LOG_AUTHPRIV);
        libc::tzset();
    }
}

/// The "Application" part of the event log. Only administrators can empty it.
#[cfg(windows)]
fn write_to_log(text: &str) -> Result<()> {
    use crate::windows::wide;
    use std::{io::Error, ptr};
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, RegisterEventSourceW, ReportEventW,
    };
    let (name, text) = (wide("pinentry-bio"), wide(text));
    let texts = [text.as_ptr()];
    // SAFETY: the texts end in a zero and live until the calls return. The log is closed once.
    unsafe {
        let log = RegisterEventSourceW(ptr::null(), name.as_ptr());
        anyhow::ensure!(!log.is_null(), Error::last_os_error());
        let kind = EVENTLOG_INFORMATION_TYPE;
        let none = ptr::null_mut();
        let noted = ReportEventW(log, kind, 0, 1, none, 1, 0, texts.as_ptr(), ptr::null());
        let result = if noted == 0 {
            Err(Error::last_os_error().into())
        } else {
            Ok(())
        };
        DeregisterEventSource(log);
        result
    }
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
