//! Saved entries, named by the SHA-256 of the key's identifier. Each is a file, except on
//! macOS, where the folder only has the names and "never" markers.
//!
//! The backend does the actual storing.
cfg_select! {
    windows => {
        mod format;
        mod windows;
        use windows as backend;
    }
    target_os = "macos" => {
        mod keychain;
        mod unix;
        use keychain as backend;
    }
    _ => {
        mod folder;
        mod format;
        mod keyring;
        mod tpm;
        mod unix;
        use folder as backend;
    }
}

#[cfg(unix)]
use crate::report::{Report, counted};
use crate::{auth::request::clean, key::KeyIdentifier};
use anyhow::Result;
pub use backend::Store;
use sha2::{Digest as _, Sha256};
use std::{
    fmt::{self, Write as _},
    thread,
    time::Duration,
};
use tokio::{sync::oneshot, time::timeout};

const MAX_PASSPHRASE: usize = 255;
const MAX_FILE: usize = 16 * 1024;

/// The error if the person cancels while saving, or does not answer. Only Windows asks then.
#[derive(Debug)]
pub struct NotApproved;

impl fmt::Display for NotApproved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not approved")
    }
}

/// What people see of a key that has an entry or a "never" marker.
pub struct SavedKey {
    /// Nothing if the file that says it is missing or damaged.
    pub id: Option<KeyIdentifier>,
    /// Empty if `GnuPG` gave none.
    pub name: String,
    pub is_never: bool,
}

/// What the backends have in common: a private folder.
impl Store {
    pub fn may_save(&self, id: &KeyIdentifier) -> bool {
        backend::is_protected() && !self.is_never(id)
    }

    fn is_never(&self, id: &KeyIdentifier) -> bool {
        self.exists(&never(id))
    }

    /// Also deletes an entry that cannot be read. It would still ask for approval each time.
    pub async fn save_never(&self, id: &KeyIdentifier) -> Result<()> {
        self.write(&never(id), b"")?;
        self.delete(id).await
    }

    /// Deletes an entry, and its name if there is no "never" marker that needs it.
    pub async fn clear(&self, id: &KeyIdentifier) -> Result<()> {
        self.delete(id).await?;
        self.forget_taken(id)?;
        if self.exists(&label(&entry_file(id))) && !self.is_never(id) {
            self.remove(&[label(&entry_file(id))])?;
        }
        Ok(())
    }

    /// Whether this was taken over from normal pinentry, and nobody said yet what happens to the
    /// old copy. Kept in a file, because the person can cancel the first approval.
    pub fn is_taken(&self, id: &KeyIdentifier) -> bool {
        self.exists(&taken(id))
    }

    pub fn mark_taken(&self, id: &KeyIdentifier) -> Result<()> {
        self.write(&taken(id), b"")
    }

    pub fn forget_taken(&self, id: &KeyIdentifier) -> Result<()> {
        if self.is_taken(id) {
            self.remove(&[taken(id)])?;
        }
        Ok(())
    }

    /// Keeps the key's name for `keys`. Everything else works without it.
    pub fn remember(&self, id: &KeyIdentifier, name: Option<&str>) {
        let file = label(&entry_file(id));
        let text = format!("{}\n{}", id.as_str(), name.unwrap_or_default());
        if let Err(error) = self.write(&file, text.as_bytes()) {
            crate::log!(Warn, "cannot keep the key's name: {error:#}");
        }
    }

    /// Everything saved, by name. A key whose name file is missing or changed has no `id`.
    pub fn keys(&self) -> Result<Vec<SavedKey>> {
        let mut keys = Vec::new();
        for file in self.names()? {
            let (hash, is_never) = match file.split_once('.') {
                None => (&*file, false),
                Some((hash, "never")) => (hash, true),
                Some(_) => continue,
            };
            let (id, name) = self.known(hash).unzip();
            let name = name.unwrap_or_default();
            keys.push(SavedKey { id, name, is_never });
        }
        keys.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok(keys)
    }

    /// The identifier and name. On Windows, other programs could have changed the file.
    fn known(&self, name: &str) -> Option<(KeyIdentifier, String)> {
        let bytes = self.read(&label(name)).ok()?;
        let (id, shown) = str::from_utf8(&bytes).ok()?.split_once('\n')?;
        let id = KeyIdentifier::parse(id.as_bytes())?;
        (entry_file(&id) == name).then(|| (id, clean(shown)))
    }

    /// Deletes the entry's file and unfinished copies of it.
    #[cfg(not(target_os = "macos"))]
    fn remove_entry(&self, id: &KeyIdentifier) -> Result<()> {
        let name = entry_file(id);
        let mut files = self.names()?;
        files.retain(|file| *file == name || file.starts_with(&name) && file.contains(".new"));
        self.remove(&files)
    }

    /// Every entry, or those of some keys, including "never" markers.
    pub fn files_of(&self, ids: Option<&[KeyIdentifier]>) -> Result<Vec<String>> {
        let mut files = self.names()?;
        if let Some(ids) = ids {
            let names: Vec<_> = ids.iter().map(entry_file).collect();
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

/// For `--check`: what normal pinentry saved itself.
#[cfg(unix)]
fn old_copies(report: &Report, count: usize, place: &str) {
    let copies = counted(count, "passphrase");
    report.note(&format!(
        "Your {place} still has {copies} that your passphrase window saved there. Other \
         programs may be able to read that.\n    \
         To clean up, delete what \"GnuPG\" saved in your {place}'s app."
    ));
}

fn hash(bytes: &[u8]) -> String {
    let mut name = String::new();
    for byte in Sha256::digest(bytes) {
        let _ = write!(name, "{byte:02x}");
    }
    name
}

fn entry_file(id: &KeyIdentifier) -> String {
    hash(id.as_str().as_bytes())
}

/// The file with the name of the key whose entry has this name.
fn label(hash: &str) -> String {
    format!("{hash}.name")
}

/// Exists if only a fingerprint may open the entry. On macOS it holds which fingers those are.
#[cfg(unix)]
fn finger(id: &KeyIdentifier) -> String {
    entry_file(id) + ".finger"
}

fn taken(id: &KeyIdentifier) -> String {
    entry_file(id) + ".taken"
}

fn never(id: &KeyIdentifier) -> String {
    entry_file(id) + ".never"
}
