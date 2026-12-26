//! Saved entries, named by the SHA-256 of the key's identifier. Each is a file, except on
//! macOS, where the folder only has the "never" markers.
//!
//! The backend does the actual storing.
cfg_select! {
    target_os = "macos" => {
        mod keychain;
        use keychain as backend;
    }
    _ => {
        mod folder;
        mod format;
        mod keyring;
        mod tpm;
        use folder as backend;
    }
}

use crate::secret::Secret;
use anyhow::{Context as _, Error, Result, ensure};
pub use backend::Store;
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{AtFlags, OFlag, openat, renameat},
    sys::stat::{FileStat, Mode, fchmod, fstat, fstatat},
    unistd::{UnlinkatFlags, User, fsync, geteuid, getuid, unlinkat},
};
use sha2::{Digest as _, Sha256};
use std::{fmt::Write as _, fs::File, io::Write as _, os::fd::OwnedFd, thread, time::Duration};
use tokio::{sync::oneshot, time::timeout};

const MAX_PASSPHRASE: usize = 255;

pub enum Loaded {
    Passphrase(Secret),
    /// Beyond repair, so saving again makes sense.
    Unreadable(Error),
}

/// What the backends have in common: a private folder.
impl Store {
    pub const fn folder(&self) -> &OwnedFd {
        &self.folder
    }

    pub fn may_save(&self, id: &[u8]) -> bool {
        backend::is_protected() && !self.exists(&never(id))
    }

    fn exists(&self, name: &str) -> bool {
        fstatat(&self.folder, name, AtFlags::AT_SYMLINK_NOFOLLOW).is_ok()
    }

    /// Also deletes an entry that cannot be read. It would still ask for approval each time.
    pub async fn save_never(&self, id: &[u8]) -> Result<()> {
        self.write(&never(id), b"")?;
        self.delete(id).await
    }

    /// Other readers see the old file or the whole new one, never part of it.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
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

    /// Every entry, or those of some keys, including "never" markers.
    pub fn files_of(&self, ids: Option<&[String]>) -> Result<Vec<String>> {
        let mut files = self.names()?;
        if let Some(ids) = ids {
            let names: Vec<_> = ids.iter().map(|id| hash(id.as_bytes())).collect();
            files.retain(|file| names.iter().any(|name| file.starts_with(name)));
        }
        Ok(files)
    }

    fn files(&self) -> Result<Vec<String>> {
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

    fn remove(&self, files: &[String]) -> Result<()> {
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
fn served_user() -> Result<User> {
    let user = getuid();
    ensure!(!user.is_root(), "root is never served");
    ensure!(user == geteuid(), "real and effective users differ");
    User::from_uid(user)?.context("this user has no account name")
}

fn check_private(folder: &OwnedFd, shown: &str) -> Result<()> {
    let stat = fstat(folder)?;
    ensure!(
        stat.st_uid == getuid().as_raw() && permissions(&stat) == 0o700,
        "unsafe owner or permissions on {shown}"
    );
    Ok(())
}

const fn permissions(stat: &FileStat) -> u32 {
    #[allow(clippy::unnecessary_cast, reason = "u16 on some systems")]
    let mode = stat.st_mode as u32;
    mode & 0o7777
}

/// For what can hang or wait for a person, so that it cannot keep us from ending. `None` if
/// there is no result in time.
async fn in_thread<T: Send + 'static>(
    limit: Duration,
    action: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (reply, answer) = oneshot::channel();
    thread::spawn(move || reply.send(action()));
    timeout(limit, answer).await.ok()?.ok()
}

/// `gpg-agent` takes no more than this in one line.
pub fn is_storable(passphrase: &[u8]) -> bool {
    (1..=MAX_PASSPHRASE).contains(&passphrase.len()) && !passphrase.contains(&0)
}

fn hash(bytes: &[u8]) -> String {
    let mut name = String::new();
    for byte in Sha256::digest(bytes) {
        let _ = write!(name, "{byte:02x}");
    }
    name
}

fn never(id: &[u8]) -> String {
    hash(id) + ".never"
}
