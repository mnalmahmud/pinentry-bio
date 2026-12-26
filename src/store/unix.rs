//! Our folder on Unix, always reached through its open handle.
use super::Store;
use crate::account::{self, Account};
use anyhow::{Context as _, Result, ensure};
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{AtFlags, OFlag, openat, renameat},
    sys::stat::{FileStat, Mode, fchmod, fstat, fstatat},
    unistd::{UnlinkatFlags, fsync, geteuid, getuid, unlinkat},
};
use std::{fs::File, io::Write as _, os::fd::OwnedFd};

pub type Folder = OwnedFd;

impl Store {
    pub(super) fn exists(&self, name: &str) -> bool {
        fstatat(&self.folder, name, AtFlags::AT_SYMLINK_NOFOLLOW).is_ok()
    }

    /// Other readers see the old file or the whole new one, never part of it.
    pub(super) fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temporary = format!("{name}.{}.new", std::process::id());
        let flags =
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        // Left by a crashed process that had our process ID.
        let _ = unlinkat(&self.folder, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
        let private = Mode::S_IRUSR | Mode::S_IWUSR;
        let mut file = File::from(openat(&self.folder, temporary.as_str(), flags, private)?);
        let written = (|| {
            fchmod(&file, private)?; // whatever the umask is
            file.write_all(bytes)?;
            file.sync_all()?;
            renameat(&self.folder, temporary.as_str(), &self.folder, name)?;
            fsync(&self.folder)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = unlinkat(&self.folder, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        written
    }

    pub(super) fn files(&self) -> Result<Vec<String>> {
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let mut folder = Dir::openat(&self.folder, ".", flags, Mode::empty())?;
        let mut files = Vec::new();
        for file in folder.iter() {
            let file = file?.file_name().to_string_lossy().into_owned();
            if file != "." && file != ".." {
                files.push(file);
            }
        }
        Ok(files)
    }

    pub(super) fn remove(&self, files: &[String]) -> Result<()> {
        for file in files {
            match unlinkat(&self.folder, file.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(error) => return Err(error).context("cannot delete an entry"),
            }
        }
        fsync(&self.folder)?;
        Ok(())
    }
}

/// The user running us, never a name from the environment. Refuses users we cannot serve.
pub fn served_user() -> Result<&'static Account> {
    let user = getuid();
    ensure!(!user.is_root(), "root is never served");
    ensure!(user == geteuid(), "real and effective users differ");
    account::own()?.context("this user has no account name")
}

pub fn check_private(folder: &OwnedFd, shown: &str) -> Result<()> {
    let stat = fstat(folder)?;
    ensure!(
        stat.st_uid == getuid().as_raw() && permissions(&stat) == 0o700,
        "{shown} has an unsafe owner or permissions"
    );
    Ok(())
}

pub const fn permissions(stat: &FileStat) -> u32 {
    #[allow(clippy::unnecessary_cast, reason = "u16 on some systems")]
    let mode = stat.st_mode as u32;
    mode & 0o7777
}
