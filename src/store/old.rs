//! What Windows and macOS have in common until they use the format in `entry.rs` too. Each entry
//! is a file, except on macOS, where the folder only has the names and "never" markers.
use super::{SavedKey, Store, ToSave, Which, backend, entry_file};
use crate::{auth::request::clean, key::KeyIdentifier};
use anyhow::Result;

impl Store {
    pub fn may_save(&self, id: &KeyIdentifier) -> bool {
        backend::is_protected() && !self.is_never(id)
    }

    fn is_never(&self, id: &KeyIdentifier) -> bool {
        self.folder.exists(&never(id))
    }

    /// Also deletes an entry that cannot be read. It would still ask for approval each time.
    pub async fn save_never(&self, id: &KeyIdentifier, name: &str) -> Result<()> {
        self.folder.write(&never(id), b"")?;
        self.remember(id, name);
        self.delete(id).await
    }

    pub async fn save(&self, new: &ToSave<'_>) -> Result<()> {
        if new.taken {
            self.folder.write(&taken(new.id), b"")?;
        }
        self.save_passphrase(new.id, new.passphrase, new.rule)
            .await?;
        self.remember(new.id, new.name);
        Ok(())
    }

    /// Deletes an entry, and its name if there is no "never" marker that needs it.
    pub async fn clear(&self, id: &KeyIdentifier) -> Result<()> {
        self.delete(id).await?;
        self.forget_taken(id)?;
        if self.folder.exists(&label(&entry_file(id))) && !self.is_never(id) {
            self.folder.remove(&[label(&entry_file(id))])?;
        }
        Ok(())
    }

    /// See `ToSave`.
    pub fn is_taken(&self, id: &KeyIdentifier) -> bool {
        self.folder.exists(&taken(id))
    }

    pub fn forget_taken(&self, id: &KeyIdentifier) -> Result<()> {
        if self.is_taken(id) {
            self.folder.remove(&[taken(id)])?;
        }
        Ok(())
    }

    /// Keeps the key's name for `keys`. Everything else works without it.
    fn remember(&self, id: &KeyIdentifier, name: &str) {
        let file = label(&entry_file(id));
        let text = format!("{}\n{name}", id.as_str());
        if let Err(error) = self.folder.write(&file, text.as_bytes()) {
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
            keys.push(SavedKey {
                file: hash.into(),
                id,
                name: name.unwrap_or_default(),
                is_never,
            });
        }
        keys.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
        Ok(keys)
    }

    /// The identifier and name. On Windows, other programs could have changed the file.
    fn known(&self, name: &str) -> Option<(KeyIdentifier, String)> {
        let bytes = self.folder.read(&label(name)).ok()?;
        let (id, shown) = str::from_utf8(&bytes).ok()?.split_once('\n')?;
        let id = KeyIdentifier::parse(id.as_bytes())?;
        (entry_file(&id) == name).then(|| (id, clean(shown)))
    }

    /// Deletes the entry's file and unfinished copies of it.
    #[cfg(windows)]
    pub(super) fn remove_entry(&self, id: &KeyIdentifier) -> Result<()> {
        let name = entry_file(id);
        let mut files = self.names()?;
        files.retain(|file| *file == name || file.starts_with(&name) && file.contains(".new"));
        self.folder.remove(&files)
    }

    pub fn has_files_of(&self, which: &Which) -> Result<bool> {
        Ok(!self.files_of(which)?.is_empty())
    }

    /// Their entries, "never" markers and everything else we keep.
    pub(super) fn files_of(&self, which: &Which) -> Result<Vec<String>> {
        let mut files = self.names()?;
        if let Which::Keys(ids) = which {
            let names: Vec<_> = ids.iter().map(entry_file).collect();
            files.retain(|file| names.iter().any(|name| file.starts_with(name)));
        }
        Ok(files)
    }
}

/// The file with the name of the key whose entry has this name.
fn label(hash: &str) -> String {
    format!("{hash}.name")
}

/// Exists if only a fingerprint may open the entry. On macOS it holds which fingers those are.
#[cfg(unix)]
pub fn finger(id: &KeyIdentifier) -> String {
    entry_file(id) + ".finger"
}

fn taken(id: &KeyIdentifier) -> String {
    entry_file(id) + ".taken"
}

fn never(id: &KeyIdentifier) -> String {
    entry_file(id) + ".never"
}
