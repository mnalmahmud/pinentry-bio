//! Saved entries, named by the SHA-256 of the key's identifier.
//!
//! The backend does the actual storing.
cfg_select! {
    windows => {
        mod format;
        mod old;
        mod windows;
        use windows as backend;
    }
    target_os = "macos" => {
        mod keychain;
        mod old;
        mod unix;
        use keychain as backend;
    }
    _ => {
        mod entry;
        mod folder;
        mod keyring;
        mod tpm;
        mod unix;
        use folder as backend;
    }
}

#[cfg(unix)]
use crate::report::{Report, counted};
use crate::{auth::Rule, key::KeyIdentifier};
pub use backend::Store;
use sha2::{Digest as _, Sha256};
use std::{fmt::Write as _, thread, time::Duration};
use tokio::{sync::oneshot, time::timeout};

const MAX_PASSPHRASE: usize = 255;
const MAX_FILE: usize = 16 * 1024;

/// What to delete.
pub enum Which {
    Everything,
    Keys(Vec<KeyIdentifier>),
}

impl Which {
    pub fn includes(&self, key: &SavedKey) -> bool {
        match self {
            Self::Everything => true,
            Self::Keys(ids) => ids.iter().any(|id| entry_file(id) == key.file),
        }
    }
}

/// A passphrase that `GnuPG` accepted, or that normal pinentry had saved.
pub struct ToSave<'a> {
    pub id: &'a KeyIdentifier,
    /// For people. Empty if `GnuPG` gave none.
    pub name: &'a str,
    pub passphrase: &'a [u8],
    pub rule: Rule,
    /// Whether this was taken over from normal pinentry, and nobody said yet what happens to the
    /// old copy. Kept with the entry, because the person can cancel the first approval.
    pub taken: bool,
}

/// What people see of a key for which something is saved, or never will be.
pub struct SavedKey {
    /// The name of the entry.
    pub file: String,
    /// Nothing if the file that says it is missing or damaged.
    pub id: Option<KeyIdentifier>,
    /// Empty if `GnuPG` gave none.
    pub name: String,
    pub is_never: bool,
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

pub fn entry_file(id: &KeyIdentifier) -> String {
    hash(id.as_str().as_bytes())
}
