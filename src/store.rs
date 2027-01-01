//! Saved entries: one file for each key, named by the SHA-256 of its identifier.
//!
//! What guards them depends on the system. Each has a `Guard`, which also asks the person, and
//! where the encrypted passphrase is not in the file, keeps that.
mod entry;
cfg_select! {
    windows => {
        mod windows;
        use windows::{Folder, Guard};
    }
    target_os = "macos" => {
        mod keychain;
        mod unix;
        use keychain::Guard;
        use unix::Folder;
    }
    _ => {
        mod folder;
        mod keyring;
        mod tpm;
        mod unix;
        use folder::Guard;
        use unix::Folder;
    }
}

#[cfg(unix)]
use crate::report::counted;
use crate::{
    auth::{
        Outcome, Rule,
        request::{Request, clean},
    },
    key::KeyIdentifier,
    privilege::Privilege,
    report::Report,
    secret::Secret,
};
use anyhow::{Context as _, Result, ensure};
use entry::{Entry, Owner, Sealed};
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

pub struct Store {
    folder: Folder,
    owner: Owner,
    guard: Guard,
}

impl Store {
    pub fn open(privilege: Privilege) -> Result<Self> {
        let (folder, owner, guard) = Guard::open(privilege)?;
        Ok(Self {
            folder,
            owner,
            guard,
        })
    }

    /// For `--check`.
    pub async fn report(&self, report: &mut Report, rule: Rule) {
        let files = self.folder.files().unwrap_or_default();
        let saved: Vec<_> = files
            .iter()
            .filter_map(|file| self.entry(file).ok()?.sealed)
            .collect();
        self.guard.report(report, rule, &saved).await;
    }

    /// An error also if the file is of another key, account or version. Then it counts as not
    /// there, and saving replaces it.
    fn entry(&self, file: &str) -> Result<Entry> {
        let entry = Entry::from_file(&self.owner, &self.folder.read(file)?)?;
        ensure!(
            entry_file(&entry.id) == file,
            "entry belongs to another key"
        );
        Ok(entry)
    }

    fn write(&self, entry: &Entry) -> Result<()> {
        let bytes = entry.to_file(&self.owner)?;
        self.folder.write(&entry_file(&entry.id), &bytes)
    }

    pub fn contains(&self, id: &KeyIdentifier) -> bool {
        self.entry(&entry_file(id))
            .is_ok_and(|entry| entry.sealed.is_some())
    }

    /// Unless the person chose "never", or nothing could ask them later.
    pub fn may_save(&self, id: &KeyIdentifier) -> bool {
        self.guard.can_ask() && !self.is_never(id)
    }

    fn is_never(&self, id: &KeyIdentifier) -> bool {
        self.entry(&entry_file(id))
            .is_ok_and(|entry| entry.sealed.is_none())
    }

    /// Asks the person first. An error means "not now": the entry may still be fine.
    pub async fn load(
        &self,
        id: &KeyIdentifier,
        request: &Request<'_>,
        rule: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        let file = entry_file(id);
        let sealed = self.entry(&file).map(|entry| entry.sealed);
        match sealed.and_then(|sealed| sealed.context("nothing is saved")) {
            Ok(sealed) => {
                // Also as it was when this was saved: other programs can change the settings.
                let only_finger = [rule, sealed.rule].contains(&Rule::Finger);
                let rule = if only_finger { Rule::Finger } else { rule };
                self.guard
                    .ask_to_open(&file, &sealed, request, rule, limit)
                    .await
            }
            Err(error) => Ok(Outcome::Unreadable(error)),
        }
    }

    /// With the best protection there is. If that one fails, nothing is saved: the next would
    /// quietly give less.
    pub async fn save(&self, new: &ToSave<'_>) -> Result<()> {
        let file = entry_file(new.id);
        let before = self.version_elsewhere(&file);
        let (key, protection, guarded_key) = self.guard.new_key(&file, new.rule).await?;
        let mut sealed = Sealed::new(&self.owner, new, &key, protection, guarded_key)?;
        let version = sealed.version();
        let is_elsewhere = protection.keeps_passphrase_elsewhere();
        // The file last, so that it never refers to something that is not there.
        let saving = async {
            if is_elsewhere {
                let passphrase = std::mem::take(&mut sealed.passphrase);
                self.guard.save(&file, &version, &passphrase).await?;
            }
            self.write(&Entry {
                id: new.id.clone(),
                name: new.name.into(),
                taken: new.taken,
                sealed: Some(sealed),
            })
        };
        let result = saving.await;
        // Without its file, a leftover is useless, so failing to delete it is no error.
        if result.is_err() {
            if is_elsewhere {
                let _ = self.guard.delete(&file, Some(&version)).await;
            }
        } else if let Some(before) = before {
            let _ = self.guard.delete(&file, Some(&before)).await;
        }
        result
    }

    /// Instead of a passphrase, also one that cannot be read. That would still ask for approval
    /// each time.
    pub async fn save_never(&self, id: &KeyIdentifier, name: &str) -> Result<()> {
        let file = entry_file(id);
        let before = self.version_elsewhere(&file);
        self.write(&Entry {
            id: id.clone(),
            name: name.into(),
            taken: false,
            sealed: None,
        })?;
        if before.is_some() {
            let _ = self.guard.delete(&file, None).await;
        }
        Ok(())
    }

    /// Deletes a passphrase, but not the choice never to save one. Asks nobody.
    pub async fn clear(&self, id: &KeyIdentifier) -> Result<()> {
        if self.is_never(id) {
            return Ok(());
        }
        let file = entry_file(id);
        let before = self.version_elsewhere(&file);
        self.folder
            .remove(&self.files_of(&Which::Keys(vec![id.clone()]))?)?;
        if before.is_some() {
            let _ = self.guard.delete(&file, None).await;
        }
        Ok(())
    }

    /// Of the encrypted passphrase, if it is not in the file.
    fn version_elsewhere(&self, file: &str) -> Option<String> {
        let sealed = self.entry(file).ok()?.sealed?;
        let is_elsewhere = sealed.protection.keeps_passphrase_elsewhere();
        is_elsewhere.then(|| sealed.version())
    }

    /// Whether normal pinentry saved this key's passphrase itself, where other programs may be
    /// able to read it. Asks nobody.
    pub async fn has_old(&self, id: &KeyIdentifier) -> Result<bool> {
        self.guard.has_old(id).await
    }

    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        self.guard.load_old(id).await
    }

    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        self.guard.delete_old(id).await
    }

    /// See `ToSave`.
    pub fn is_taken(&self, id: &KeyIdentifier) -> bool {
        self.entry(&entry_file(id)).is_ok_and(|entry| entry.taken)
    }

    pub fn forget_taken(&self, id: &KeyIdentifier) -> Result<()> {
        let mut entry = self.entry(&entry_file(id))?;
        if entry.taken {
            entry.taken = false;
            self.write(&entry)?;
        }
        Ok(())
    }

    /// Everything saved, by name.
    pub fn keys(&self) -> Result<Vec<SavedKey>> {
        let mut keys = Vec::new();
        for file in self.folder.files()? {
            if file.contains('.') {
                continue; // unfinished
            }
            let entry = self.entry(&file).ok();
            keys.push(SavedKey {
                file,
                is_never: entry.as_ref().is_some_and(|entry| entry.sealed.is_none()),
                name: entry
                    .as_ref()
                    .map_or_else(String::new, |it| clean(&it.name)),
                id: entry.map(|entry| entry.id),
            });
        }
        keys.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok(keys)
    }

    pub fn has_files_of(&self, which: &Which) -> Result<bool> {
        Ok(!self.files_of(which)?.is_empty())
    }

    /// Their entries, and unfinished copies of them.
    fn files_of(&self, which: &Which) -> Result<Vec<String>> {
        let mut files = self.folder.files()?;
        if let Which::Keys(ids) = which {
            let names: Vec<_> = ids.iter().map(entry_file).collect();
            files.retain(|file| names.iter().any(|name| file.starts_with(name)));
        }
        Ok(files)
    }

    /// `false` if the keyring or Keychain kept its copies, which are useless without the files.
    pub async fn forget(&self, which: &Which) -> Result<bool> {
        let files = self.files_of(which)?;
        let had_copies = files.iter().any(|name| {
            let file = self.folder.read(name);
            file.is_ok_and(|file| entry::is_elsewhere(&file))
        });
        self.folder.remove(&files)?;
        Ok(self.guard.forget(which, &self.folder).await.is_ok() || !had_copies)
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

pub fn entry_file(id: &KeyIdentifier) -> String {
    hash(id.as_str().as_bytes())
}
