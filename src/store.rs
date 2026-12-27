//! Saved entries, named by the SHA-256 of the key's identifier. Each is a file, except on
//! macOS, where the folder only has the names and "never" markers.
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

use crate::{auth::request::clean, secret::Secret};
use anyhow::{Error, Result};
pub use backend::Store;
use sha2::{Digest as _, Sha256};
use std::{fmt::Write as _, thread, time::Duration};
use tokio::{sync::oneshot, time::timeout};

const MAX_PASSPHRASE: usize = 255;
const MAX_FILE: usize = 16 * 1024;

pub enum Loaded {
    Passphrase(Secret),
    /// Denied, cancelled or timed out, where opening an entry is what asks.
    #[cfg(any(windows, target_os = "macos"))]
    Refused,
    /// Beyond repair, so saving again makes sense.
    Unreadable(Error),
}

/// What people see of a key that has an entry or a "never" marker.
pub struct Key {
    pub id: String,
    /// Empty if `GnuPG` gave none.
    pub name: String,
    pub is_never: bool,
}

/// What the backends have in common: a private folder.
impl Store {
    pub const fn folder(&self) -> &Folder {
        &self.folder
    }

    pub fn may_save(&self, id: &[u8]) -> bool {
        backend::is_protected() && !self.is_never(id)
    }

    pub fn is_never(&self, id: &[u8]) -> bool {
        self.exists(&never(id))
    }

    /// Also deletes an entry that cannot be read. It would still ask for approval each time.
    pub async fn save_never(&self, id: &[u8]) -> Result<()> {
        self.write(&never(id), b"")?;
        self.delete(id).await
    }

    /// Deletes an entry, and its name if there is no "never" marker that needs it.
    pub async fn clear(&self, id: &[u8]) -> Result<()> {
        self.delete(id).await?;
        if self.exists(&label(&hash(id))) && !self.is_never(id) {
            self.remove(&[label(&hash(id))])?;
        }
        Ok(())
    }

    /// Keeps the key's name for `keys`. Everything else works without it.
    pub fn remember(&self, id: &[u8], name: Option<&str>) {
        let file = label(&hash(id));
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(id),
            name.unwrap_or_default()
        );
        let is_known = self
            .read(&file)
            .is_ok_and(|known| name.is_none() || known[..] == *text.as_bytes());
        if !is_known && let Err(error) = self.write(&file, text.as_bytes()) {
            tracing::warn!("cannot keep the key's name: {error:#}");
        }
    }

    /// Everything saved, by name, and how many have none because an older version saved them.
    pub fn keys(&self) -> Result<(Vec<Key>, usize)> {
        let (mut keys, mut unknown) = (Vec::new(), 0);
        for file in self.names()? {
            let (hash, is_never) = match file.split_once('.') {
                None => (&*file, false),
                Some((hash, "never")) => (hash, true),
                Some(_) => continue,
            };
            if let Some((id, name)) = self.known(hash) {
                keys.push(Key { id, name, is_never });
            } else {
                unknown += 1;
            }
        }
        keys.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok((keys, unknown))
    }

    /// The identifier and name. On Windows, other programs could have changed the file.
    fn known(&self, name: &str) -> Option<(String, String)> {
        let bytes = self.read(&label(name)).ok()?;
        let (id, shown) = str::from_utf8(&bytes).ok()?.split_once('\n')?;
        (hash(id.as_bytes()) == name).then(|| (id.into(), clean(shown)))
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

/// The file with the name of the key whose entry has this name.
fn label(hash: &str) -> String {
    format!("{hash}.name")
}

fn never(id: &[u8]) -> String {
    hash(id) + ".never"
}
