//! One file per entry. The key that opens it, or the passphrase itself, may be elsewhere.
use super::{
    SavedKey, ToSave, Which,
    entry::{Entry, EntryKey, GuardedKey, Owner, Protection, Sealed, is_in_keyring},
    entry_file,
    keyring::{self, Items, Keyring},
    old_copies,
    tpm::Tpm,
    unix::{Folder, check_private, permissions, served_user},
};
use crate::{
    auth::{
        self, Outcome, Rule,
        request::{Request, clean},
    },
    key::KeyIdentifier,
    privilege::Privilege,
    report::Report,
    secret::Secret,
};
use anyhow::{Context as _, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{OFlag, open, openat},
    sys::{
        stat::{Mode, fstat, mkdirat, umask},
        statvfs::{FsFlags, statvfs},
    },
    unistd::{Gid, Group, getgroups, getuid},
};
use std::{
    os::{fd::OwnedFd, unix::fs::MetadataExt as _},
    time::Duration,
};

/// Only our group can enter it. Each user owns one folder inside.
const PARENT: &str = if cfg!(target_os = "linux") {
    "/var/lib/pinentry-bio"
} else {
    "/var/db/pinentry-bio"
};

pub struct Store {
    folder: Folder,
    owner: Owner,
    tpm: Tpm,
}

impl Store {
    /// The folder and the TPM stay open, so our group is not needed again.
    pub fn open(privilege: Privilege) -> Result<Self> {
        // Before our group is active, but it must be given up also if this fails.
        let user = served_user();
        // `DragonFly` lists the active group too, as if this user were in it.
        let groups = getgroups();
        privilege.with_group(|group| {
            let owner = Owner {
                uid: getuid().as_raw(),
                name: user?.name.clone(),
            };
            let folder = Folder(open_own(group, &groups?, &owner)?);
            let tpm = Tpm::open();
            Ok(Self { folder, owner, tpm })
        })
    }

    /// For `--check`.
    pub async fn report(&self, report: &mut Report, _: Rule) {
        report.works("Other programs can't read your saved passphrases");
        let tpm = &self.tpm;
        if matches!(tpm, Tpm::Denied) {
            report.problem("Can't use the TPM chip. Install pinentry-bio again.");
        } else if let Some(result) = tpm.check().await {
            report.add("Can't use the TPM chip", result);
        }
        let old = Keyring::connect(false).await.ok().flatten();
        if let Some(keyring) = old
            && let Ok(count @ 1..) = keyring.count_old(None).await
        {
            old_copies(report, count, "keyring");
        }
        // With a broken TPM, nothing is saved.
        if matches!(tpm, Tpm::Absent | Tpm::Denied) {
            report.add(
                "Your desktop keyring doesn't work",
                keyring::describe().await,
            );
        }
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

    /// Unless the person chose "never".
    pub fn may_save(&self, id: &KeyIdentifier) -> bool {
        !self
            .entry(&entry_file(id))
            .is_ok_and(|entry| entry.sealed.is_none())
    }

    /// Asks the person first, and may then show the keyring's unlock dialog. An error means
    /// "not now": the entry may still be fine.
    pub async fn load(
        &self,
        id: &KeyIdentifier,
        request: &Request<'_>,
        rule: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        let unreadable = |error| Ok(Outcome::Unreadable(error));
        let file = entry_file(id);
        let sealed = self.entry(&file).map(|entry| entry.sealed);
        let sealed = match sealed.and_then(|sealed| sealed.context("nothing is saved")) {
            Ok(sealed) => sealed,
            Err(error) => return unreadable(error),
        };
        // Also as it was when this was saved: other programs can change the settings.
        let only_finger = [rule, sealed.rule].contains(&Rule::Finger);
        let rule = if only_finger { Rule::Finger } else { rule };
        auth::ask(request, rule, limit).await?;
        let key = match sealed.protection {
            Protection::Tpm => match self.tpm.unseal(&sealed.guarded_key).await? {
                Ok(key) => key,
                Err(error) => return unreadable(error),
            },
            Protection::Keyring | Protection::FolderOnly => EntryKey::read(&sealed.guarded_key)?,
        };
        let passphrase = match sealed.protection {
            Protection::Tpm | Protection::FolderOnly => sealed.open(&key, &sealed.passphrase),
            Protection::Keyring => {
                let keyring = Keyring::connect(true).await?.context("no session bus")?;
                let found = keyring.load(&file, &sealed.version()).await?;
                found
                    .context("its other half is gone from the keyring")
                    .and_then(|found| sealed.open(&key, &found))
            }
        };
        passphrase.map_or_else(unreadable, |passphrase| Ok(Outcome::Secret(passphrase)))
    }

    /// Uses the TPM, otherwise the keyring, otherwise only the folder. If the one to
    /// use fails, nothing is saved: the next would quietly give less protection.
    pub async fn save(&self, new: &ToSave<'_>) -> Result<()> {
        if new.rule == Rule::Finger {
            auth::can_ask_for_finger().await?;
        }
        let file = entry_file(new.id);
        let before = self.version_in_keyring(&file);
        let key = EntryKey::new()?;
        let seal =
            |protection, guarded_key| Sealed::new(&self.owner, new, &key, protection, guarded_key);
        let write = |sealed| {
            self.write(&Entry {
                id: new.id.clone(),
                name: new.name.into(),
                taken: new.taken,
                sealed: Some(sealed),
            })
        };
        if let Some(guarded_key) = self.tpm.seal(&key).await? {
            write(seal(Protection::Tpm, guarded_key)?)?;
        } else if let Some(keyring) = Keyring::connect(false).await? {
            let mut sealed = seal(Protection::Keyring, GuardedKey::plain(&key))?;
            let passphrase = std::mem::take(&mut sealed.passphrase);
            let version = sealed.version();
            // The file last, so that it never refers to an item that is not there.
            let mut result = keyring.save(&file, &version, &passphrase).await;
            if result.is_ok() {
                result = write(sealed);
            }
            if result.is_err() {
                let _ = keyring.delete(Items::Version(&file, &version)).await;
                return result;
            }
        } else {
            write(seal(Protection::FolderOnly, GuardedKey::plain(&key))?)?;
        }
        if let Some(before) = before {
            delete_from_keyring(Items::Version(&file, &before)).await;
        }
        Ok(())
    }

    /// Instead of a passphrase, also one that cannot be read. That would still ask for approval
    /// each time.
    pub async fn save_never(&self, id: &KeyIdentifier, name: &str) -> Result<()> {
        let file = entry_file(id);
        let before = self.version_in_keyring(&file);
        self.write(&Entry {
            id: id.clone(),
            name: name.into(),
            taken: false,
            sealed: None,
        })?;
        if before.is_some() {
            delete_from_keyring(Items::Entry(&file)).await;
        }
        Ok(())
    }

    /// Deletes a passphrase, but not the choice never to save one.
    pub async fn clear(&self, id: &KeyIdentifier) -> Result<()> {
        if !self.may_save(id) {
            return Ok(());
        }
        let in_keyring = self.version_in_keyring(&entry_file(id)).is_some();
        self.folder
            .remove(&self.files_of(&Which::Keys(vec![id.clone()]))?)?;
        if in_keyring {
            delete_from_keyring(Items::Entry(&entry_file(id))).await;
        }
        Ok(())
    }

    /// Of the keyring's half, if it has one.
    fn version_in_keyring(&self, file: &str) -> Option<String> {
        let sealed = self.entry(file).ok()?.sealed?;
        (sealed.protection == Protection::Keyring).then(|| sealed.version())
    }

    /// Whether normal pinentry saved this key's passphrase itself, where every program can read it.
    pub async fn has_old(&self, id: &KeyIdentifier) -> Result<bool> {
        let Some(keyring) = Keyring::connect(false).await? else {
            return Ok(false);
        };
        Ok(keyring.count_old(Some(id)).await? > 0)
    }

    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        match Keyring::connect(false).await? {
            Some(keyring) => keyring.load_old(id).await,
            None => Ok(None),
        }
    }

    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        if let Some(keyring) = Keyring::connect(false).await? {
            keyring.delete_old(id).await?;
        }
        Ok(())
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

    /// `false` if the keyring kept its copies, which are useless without the files.
    pub async fn forget(&self, which: &Which) -> Result<bool> {
        let files = self.files_of(which)?;
        let had_copies = files.iter().any(|name| {
            let file = self.folder.read(name);
            file.is_ok_and(|file| is_in_keyring(&file))
        });
        self.folder.remove(&files)?;
        Ok(forget_in_keyring(which).await.is_ok() || !had_copies)
    }
}

/// Without the file, a leftover item is useless, so failing here is no error.
async fn delete_from_keyring(items: Items<'_>) {
    if let Ok(Some(keyring)) = Keyring::connect(false).await {
        let _ = keyring.delete(items).await;
    }
}

async fn forget_in_keyring(which: &Which) -> Result<()> {
    let keyring = Keyring::connect(false).await?;
    let keyring = keyring.context("no keyring is running")?;
    match which {
        Which::Everything => keyring.ask_to_delete(Items::All).await?,
        Which::Keys(ids) => {
            for id in ids {
                let entry = entry_file(id);
                keyring.ask_to_delete(Items::Entry(&entry)).await?;
            }
        }
    }
    Ok(())
}

/// Whether install.sh gave us our rights, but the file system we are on takes them away.
fn is_nosuid() -> bool {
    let program = std::env::current_exe().unwrap_or_default();
    program
        .metadata()
        .is_ok_and(|file| file.mode() & 0o2000 != 0)
        && statvfs(&program).is_ok_and(|system| system.flags().contains(FsFlags::ST_NOSUID))
}

/// Opens this user's folder, and creates it first if needed. Call with our group active.
/// Refuses users we cannot protect.
fn open_own(group: Option<Gid>, groups: &[Gid], user: &Owner) -> Result<OwnedFd> {
    let group = group.with_context(|| {
        if is_nosuid() {
            "the disk it is on has the nosuid option. Install it on another one."
        } else {
            "pinentry-bio isn't fully installed. Install it again."
        }
    })?;
    let member = Group::from_gid(group)?.is_some_and(|group| group.mem.contains(&user.name));
    ensure!(
        !member && !groups.contains(&group),
        "{0} is in the group pinentry-bio, so nothing would be protected. Remove {0} from it.",
        user.name
    );
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let parent =
        open(PARENT, flags, Mode::empty()).with_context(|| format!("it can't open {PARENT}"))?;
    let stat = fstat(&parent)?;
    ensure!(
        stat.st_uid == 0 && stat.st_gid == group.as_raw() && permissions(&stat) == 0o1770,
        "{PARENT} has an unsafe owner or permissions. Install pinentry-bio again."
    );

    let name = user.uid.to_string();
    let path = format!("{PARENT}/{name}");
    let previous = umask(Mode::empty());
    let made = mkdirat(&parent, name.as_str(), Mode::S_IRWXU);
    umask(previous);
    if let Err(error) = made
        && error != Errno::EEXIST
    {
        return Err(error).with_context(|| format!("it can't create {path}"));
    }
    let own = openat(&parent, name.as_str(), flags, Mode::empty())
        .with_context(|| format!("it can't open {path}"))?;
    check_private(&own, &path)?;
    Ok(own)
}
