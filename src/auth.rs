//! Asking the person at the computer for approval.
pub mod request;

cfg_select! {
    target_os = "macos" => {
        mod macos;
        use macos as backend;
    }
    _ => {
        mod fprintd;
        mod polkit;
        use polkit as backend;
    }
}

use anyhow::Result;
pub use backend::check;
use nix::libc;
use request::{Asker, Request};
use std::{ffi::CString, time::Duration};

/// `Ok(false)` means denied, cancelled or timed out.
pub async fn approve(request: &Request<'_>, limit: Duration) -> Result<bool> {
    let answer = tokio::time::timeout(limit, backend::ask(request, limit)).await;
    answer.unwrap_or(Ok(false))
}

/// Notes in the system log that a passphrase is about to be returned. Call it before that,
/// so that a program which got one by trickery cannot stop the note by killing us.
pub fn record(key: &[u8], asker: &Asker) -> Result<()> {
    let text = format!(
        "returning the saved passphrase of key {} to {asker}",
        key.escape_ascii()
    );
    let text = CString::new(text)?;
    // SAFETY: all strings end in a zero byte. The name, which is kept, is never freed. A
    // fixed one, because whoever starts us chooses the default.
    unsafe {
        libc::openlog(c"pinentry-bio".as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV);
        libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), text.as_ptr());
    }
    Ok(())
}
