//! What several parts need from Windows.
use anyhow::{Context as _, Result, ensure};
use std::{io, os::windows::ffi::OsStringExt as _, path::PathBuf, ptr, slice};
pub use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, LocalFree},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::{
            Com::CoTaskMemFree,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::Shell::SHGetKnownFolderPath,
    },
    core::{GUID, PCWSTR},
};

/// Text as Windows takes it, with a zero at the end.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// # Safety
/// `text` ends in a zero and stays valid during the call.
pub unsafe fn from_wide(text: PCWSTR) -> std::ffi::OsString {
    // SAFETY: the caller promises it, and the length is counted up to that zero.
    let text = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        slice::from_raw_parts(text, length)
    };
    std::ffi::OsString::from_wide(text)
}

/// A folder of the user running us, from Windows and not from the environment.
pub fn folder(which: &GUID) -> Result<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: `path` receives a text that is ours to free, also after a failure.
    let folder = unsafe {
        let result = SHGetKnownFolderPath(which, 0, ptr::null_mut(), &raw mut path);
        let folder = (!result.is_negative()).then(|| from_wide(path));
        CoTaskMemFree(path.cast());
        folder
    };
    Ok(folder
        .context("Windows does not say where your files are")?
        .into())
}

/// The identifier of the user running us. Unlike the name, it is never given to another one.
pub fn user_id() -> Result<String> {
    let mut token = ptr::null_mut();
    // Room for `TOKEN_USER` and the identifier it points to, aligned for both.
    let mut buffer = [0_u64; 32];
    let mut text = ptr::null_mut();
    // SAFETY: each call gets valid places to write to, with their sizes. The token is closed
    // and the text freed once.
    unsafe {
        let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token);
        ensure!(opened != 0, io::Error::last_os_error());
        let size = u32::try_from(size_of_val(&buffer))?;
        let place = buffer.as_mut_ptr().cast();
        let known = GetTokenInformation(token, TokenUser, place, size, &mut 0);
        let error = io::Error::last_os_error(); // the next call can replace it
        CloseHandle(token);
        ensure!(known != 0, error);
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let made = ConvertSidToStringSidW(user.User.Sid, &raw mut text);
        ensure!(made != 0, io::Error::last_os_error());
        let id = from_wide(text);
        LocalFree(text.cast());
        Ok(id.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_user() -> Result<()> {
        assert!(user_id()?.starts_with("S-1-"));
        assert!(folder(&FOLDERID_LocalAppData)?.is_dir());
        assert_ne!(
            folder(&FOLDERID_LocalAppData)?,
            folder(&FOLDERID_RoamingAppData)?
        );
        Ok(())
    }
}
