//! Windows has no setgid, so installing gives no extra rights. Only Windows Hello opens what
//! is saved.
use anyhow::Result;
use windows_sys::Win32::System::{
    Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode},
    LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
};

pub struct Privilege;

/// Call first in `main`.
#[expect(clippy::unnecessary_wraps, reason = "as on other systems")]
pub fn start() -> Result<Privilege> {
    // No report with our memory after a crash, and no library from another program's folder.
    // SAFETY: both only take numbers.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    Ok(Privilege)
}

impl Privilege {
    #[expect(clippy::unused_self, reason = "as on other systems")]
    pub fn with_group<T>(self, action: impl FnOnce(Option<()>) -> T) -> T {
        action(None)
    }
}
