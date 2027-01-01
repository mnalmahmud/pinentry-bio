//! The system log. `gpg-agent` usually throws away what we write to stderr.
use anyhow::Result;
use serde::Deserialize;
use std::sync::OnceLock;

/// How much to tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Off,
    Error,
    Warn,
    Info,
    Debug,
}

/// Nothing is told until this is set, such as during `--check`.
pub static LEVEL: OnceLock<Level> = OnceLock::new();

/// To stderr and the system log, as in `log!(Warn, "it is {late}")`.
#[macro_export]
macro_rules! log {
    ($level:ident, $($text:tt)*) => {
        $crate::log::tell($crate::log::Level::$level, &format!($($text)*))
    };
}

pub fn tell(level: Level, text: &str) {
    if LEVEL.get().is_some_and(|most| level <= *most) {
        // Parts can come from other programs, which must not add lines.
        let text = format!("{level:?}: {text}").replace(char::is_control, " ");
        eprintln!("pinentry-bio: {text}");
        let _ = always(&text);
    }
}

#[cfg(unix)]
pub fn always(text: &str) -> Result<()> {
    use nix::libc;
    let text = std::ffi::CString::new(text)?;
    // SAFETY: the strings end in a zero byte, and the name is kept but never freed. A fixed
    // one, because whoever starts us chooses the default.
    unsafe {
        libc::openlog(c"pinentry-bio".as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV);
        libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), text.as_ptr());
    }
    Ok(())
}

/// The "Application" part of the event log. Only administrators can empty it.
#[cfg(windows)]
pub fn always(text: &str) -> Result<()> {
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
