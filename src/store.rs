//! Saved entries, named by the SHA-256 of the key's identifier. Each is a file, except on
//! macOS, where the folder only has the "never" markers.
//!
//! The backend does the actual storing.
cfg_select! {
    windows => {
        mod format;
        mod windows;
        use windows as backend;
        pub use windows::Folder;
    }
    target_os = "macos" => {
        mod keychain;
        mod unix;
        pub use unix::Folder;
        use keychain as backend;
    }
    _ => {
        mod folder;
        mod format;
        mod keyring;
        mod tpm;
        mod unix;
        use folder as backend;
        pub use unix::Folder;
    }
}

use crate::secret::Secret;
use anyhow::{Error, Result};
pub use backend::Store;
use sha2::{Digest as _, Sha256};
use std::{fmt::Write as _, thread, time::Duration};
use tokio::{sync::oneshot, time::timeout};

const MAX_PASSPHRASE: usize = 255;

pub enum Loaded {
    Passphrase(Secret),
    /// Denied, cancelled or timed out, where opening an entry is what asks.
    #[cfg(windows)]
    Refused,
    /// Beyond repair, so saving again makes sense.
    Unreadable(Error),
}

/// What the backends have in common: a private folder.
impl Store {
    pub const fn folder(&self) -> &Folder {
        &self.folder
    }

    pub fn may_save(&self, id: &[u8]) -> bool {
        backend::is_protected() && !self.exists(&never(id))
    }

    /// Also deletes an entry that cannot be read. It would still ask for approval each time.
    pub async fn save_never(&self, id: &[u8]) -> Result<()> {
        self.write(&never(id), b"")?;
        self.delete(id).await
    }

    /// Deletes the entry's file and unfinished copies of it.
    #[cfg(not(target_os = "macos"))]
    fn remove_entry(&self, id: &[u8]) -> Result<()> {
        let name = hash(id);
        let mut files = self.names()?;
        files.retain(|file| *file == name || file.starts_with(&name) && file.contains(".new"));
        self.remove(&files)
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
