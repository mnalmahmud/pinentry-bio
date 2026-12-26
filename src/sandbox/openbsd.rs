//! `pledge` and `unveil`.
use anyhow::{Context as _, Result};
use nix::{errno::Errno, libc};
use std::{
    ffi::{CStr, CString},
    os::{fd::OwnedFd, unix::ffi::OsStrExt as _},
    path::Path,
};

/// OpenBSD limits files by path, and only our group can reach our folder's path. So call
/// this with the group active. From then on only that folder and, until `start`, the
/// account database can be opened.
pub fn allow(folder: &Path) -> Result<()> {
    unveil(Path::new("/etc"), c"r")
        .and_then(|()| unveil(folder, c"rwc"))
        .context("cannot limit file access")
}

fn unveil(path: &Path, rights: &CStr) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: both strings end in a zero byte and outlive the call.
    Errno::result(unsafe { libc::unveil(path.as_ptr(), rights.as_ptr()) })?;
    Ok(())
}

/// Afterwards no program can be started, no network used, and only our folder and the
/// D-Bus sockets opened. `proc` is for stopping pinentry, `fattr` for `fchmod`.
pub fn start(_: Option<&OwnedFd>) -> Result<&'static str> {
    let _ = unveil(Path::new("/etc"), c"");
    for socket in crate::bus::sockets() {
        // One that does not exist fails later, with a message of its own.
        let _ = unveil(&socket, c"w");
    }
    // With `error`, a forbidden call fails. Without it we would be killed, and a
    // passphrase just typed would be lost.
    let promises = c"stdio rpath wpath cpath fattr unix proc error";
    // SAFETY: the string ends in a zero byte, and null leaves started programs alone.
    Errno::result(unsafe { libc::pledge(promises.as_ptr(), std::ptr::null()) })
        .context("pledge")?;
    Ok("pledge and unveil are on")
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use std::{
        fs::{self, File},
        net::TcpStream,
        process::Command,
    };

    /// The limits cover the whole process, so this runs again in one of its own.
    #[test]
    fn only_our_folder_stays_reachable() -> Result<()> {
        const ALONE: &str = "PINENTRY_BIO_TEST_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let module = module_path!().split_once("::").map_or("", |(_, path)| path);
            let test = format!("{module}::only_our_folder_stays_reachable");
            let mut again = Command::new(std::env::current_exe()?);
            let again = again.args(["--exact", &test, "--test-threads=1"]);
            assert!(again.env(ALONE, "1").status()?.success());
            return Ok(());
        }
        let folder = tempfile::tempdir()?;
        let opened = File::open(folder.path())?.into();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        TcpStream::connect(listener.local_addr()?)?;
        super::allow(folder.path())?;
        assert!(nix::unistd::User::from_uid(nix::unistd::getuid())?.is_some());
        assert!(fs::read("/usr/bin/true").is_err());
        super::start(Some(&opened))?;

        assert!(Command::new("/usr/bin/true").status().is_err());
        assert!(File::open("/etc/passwd").is_err() && fs::read_dir("/").is_err());
        assert!(TcpStream::connect(listener.local_addr()?).is_err());
        assert!(super::allow("/tmp".as_ref()).is_err());
        let (new, name) = (folder.path().join("new"), folder.path().join("name"));
        fs::write(&new, "x")?;
        fs::rename(&new, &name)?;
        assert_eq!(fs::read(&name)?, b"x");
        assert_eq!(fs::read_dir(folder.path())?.count(), 1);
        fs::remove_file(&name)?;
        Ok(())
    }
}
