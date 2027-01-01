//! Our folder on Unix, always reached through its open handle.
use super::MAX_FILE;
use crate::account::{self, Account};
use anyhow::{Context as _, Result, ensure};
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{OFlag, openat, renameat},
    sys::stat::{FileStat, Mode, SFlag, fchmod, fstat},
    unistd::{UnlinkatFlags, fsync, geteuid, getuid, unlinkat},
};
use std::{
    fs::File,
    io::{Read as _, Write as _},
    os::fd::OwnedFd,
};
use zeroize::Zeroizing;

pub struct Folder(pub OwnedFd);

impl Folder {
    #[cfg(target_os = "macos")]
    pub fn exists(&self, name: &str) -> bool {
        use nix::{fcntl::AtFlags, sys::stat::fstatat};
        fstatat(&self.0, name, AtFlags::AT_SYMLINK_NOFOLLOW).is_ok()
    }

    pub fn read(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let file = openat(&self.0, name, flags, Mode::empty())?;
        let stat = fstat(&file)?;
        ensure!(
            SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG
                && stat.st_uid == getuid().as_raw()
                && permissions(&stat) == 0o600,
            "unsafe type, owner or permissions on an entry"
        );
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
        crate::secret::keep_out_of_swap(bytes.spare_capacity_mut());
        let limit = u64::try_from(MAX_FILE + 1)?;
        File::from(file).take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Other readers see the old file or the whole new one, never part of it.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temporary = format!("{name}.{}.new", std::process::id());
        let flags =
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        // Left by a crashed process that had our process ID.
        let _ = unlinkat(&self.0, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
        let private = Mode::S_IRUSR | Mode::S_IWUSR;
        let mut file = File::from(openat(&self.0, temporary.as_str(), flags, private)?);
        let written = (|| {
            fchmod(&file, private)?; // whatever the umask is
            file.write_all(bytes)?;
            file.sync_all()?;
            renameat(&self.0, temporary.as_str(), &self.0, name)?;
            fsync(&self.0)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = unlinkat(&self.0, temporary.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        written
    }

    pub fn files(&self) -> Result<Vec<String>> {
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let mut folder = Dir::openat(&self.0, ".", flags, Mode::empty())?;
        let mut files = Vec::new();
        for file in folder.iter() {
            let file = file?.file_name().to_string_lossy().into_owned();
            if file != "." && file != ".." {
                files.push(file);
            }
        }
        Ok(files)
    }

    pub fn remove(&self, files: &[String]) -> Result<()> {
        for file in files {
            match unlinkat(&self.0, file.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(error) => return Err(error).context("cannot delete an entry"),
            }
        }
        fsync(&self.0)?;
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
