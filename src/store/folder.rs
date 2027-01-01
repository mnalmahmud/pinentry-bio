//! One file per entry. The key that opens it, or the passphrase itself, may be elsewhere.
use super::{
    entry_file, finger,
    format::{self, Entry, EntryKey, Owner, Sealed, Storage},
    hash,
    keyring::{self, Keyring},
    old_copies,
    tpm::Tpm,
    unix::{check_private, permissions, served_user},
};
use crate::{
    auth::{self, Outcome, request::Request},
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

/// Opening the store already checked this.
pub const fn is_protected() -> bool {
    true
}

pub struct Store {
    pub(super) folder: OwnedFd,
    fingerprint_only: bool,
    owner: Owner,
    tpm: Tpm,
}

impl Store {
    /// The folder and the TPM stay open, so our group is not needed again.
    pub fn open(privilege: Privilege, fingerprint_only: bool) -> Result<Self> {
        // Before our group is active, but it must be given up also if this fails.
        let user = served_user();
        // `DragonFly` lists the active group too, as if this user were in it.
        let groups = getgroups();
        privilege.with_group(|group| {
            let owner = Owner {
                uid: getuid().as_raw(),
                name: user?.name.clone(),
            };
            let folder = open_own(group, &groups?, &owner)?;
            let tpm = Tpm::open();
            Ok(Self {
                folder,
                fingerprint_only,
                owner,
                tpm,
            })
        })
    }

    /// For `--check`.
    pub async fn report(&self, report: &mut Report) {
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

    pub fn contains(&self, id: &KeyIdentifier) -> bool {
        self.exists(&entry_file(id))
    }

    /// Asks the person first, and may then show the keyring's unlock dialog. An error means
    /// "not now": the entry may still be fine.
    pub async fn load(
        &self,
        id: &KeyIdentifier,
        request: &Request<'_>,
        limit: Duration,
    ) -> Result<Outcome> {
        // Also as it was when this was saved: other programs can change the settings.
        let fingerprint_only = self.fingerprint_only || self.exists(&finger(id));
        if !auth::ask(request, limit, fingerprint_only).await? {
            return Ok(Outcome::Refused);
        }
        let unreadable = |error| Ok(Outcome::Unreadable(error));
        let file = match self.read(&entry_file(id)) {
            Ok(file) => file,
            Err(error) => return unreadable(error),
        };
        let entry = match Entry::parse(&self.owner, id, &file) {
            Ok(entry) => entry,
            Err(error) => return unreadable(error),
        };
        let key = match entry.storage {
            Storage::Tpm => match self.tpm.unseal(entry.stored).await? {
                Ok(key) => key,
                Err(error) => return unreadable(error),
            },
            Storage::Keyring | Storage::Folder => EntryKey::read(entry.stored)?,
        };
        let passphrase = match entry.storage {
            Storage::Tpm | Storage::Folder => entry.open(&key, entry.body),
            Storage::Keyring => {
                let keyring = Keyring::connect(true).await?.context("no session bus")?;
                let body = keyring.load(&entry_file(id), &hash(entry.header)).await?;
                body.context("its other half is gone from the keyring")
                    .and_then(|body| entry.open(&key, &body))
            }
        };
        passphrase.map_or_else(unreadable, |passphrase| Ok(Outcome::Secret(passphrase)))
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

    /// The version of this entry's keyring item, if it has one.
    fn keyring_version(&self, id: &KeyIdentifier) -> Option<String> {
        let file = self.read(&entry_file(id)).ok()?;
        let entry = Entry::parse(&self.owner, id, &file).ok()?;
        (entry.storage == Storage::Keyring).then(|| hash(entry.header))
    }

    /// Uses the TPM, otherwise the keyring, otherwise only the folder. If the one to
    /// use fails, nothing is saved: the next would quietly give less protection.
    pub async fn save(&self, id: &KeyIdentifier, passphrase: &[u8]) -> Result<()> {
        let name = entry_file(id);
        let had_entry = self.contains(id);
        let old = self.keyring_version(id);
        if self.fingerprint_only {
            auth::can_ask_for_finger().await?;
            self.write(&finger(id), b"")?;
        }
        let saved = self.save_entry(&name, id, passphrase).await;
        if saved.is_err() {
            if self.fingerprint_only && !had_entry {
                let _ = self.remove(&[finger(id)]);
            }
            return saved;
        }
        // Only now, so that the entry before this one never opened with less.
        if !self.fingerprint_only {
            self.remove(&[finger(id)])?;
        }
        if let Some(old) = old
            && let Ok(Some(keyring)) = Keyring::connect(false).await
        {
            let _ = keyring.delete(Some(&name), Some(&old), false).await;
        }
        Ok(())
    }

    async fn save_entry(&self, name: &str, id: &KeyIdentifier, passphrase: &[u8]) -> Result<()> {
        let key = EntryKey::new()?;
        let seal = |storage, stored: &[u8]| {
            format::seal(&self.owner, id, passphrase, &key, storage, stored)
        };
        if let Some(sealed_key) = self.tpm.seal(&key).await? {
            self.write_whole(name, seal(Storage::Tpm, &sealed_key)?)?;
        } else if let Some(keyring) = Keyring::connect(false).await? {
            let sealed = seal(Storage::Keyring, &key)?;
            let version = hash(&sealed.header);
            // The file last, so that it never refers to an item that is not there.
            let mut result = keyring.save(name, &version, &sealed.body).await;
            if result.is_ok() {
                result = self.write(name, &sealed.header);
            }
            if result.is_err() {
                let _ = keyring.delete(Some(name), Some(&version), false).await;
                return result;
            }
        } else {
            self.write_whole(name, seal(Storage::Folder, &key)?)?;
        }
        Ok(())
    }

    fn write_whole(&self, name: &str, sealed: Sealed) -> Result<()> {
        let mut file = sealed.header; // has spare room, so a key in it is not copied
        file.extend_from_slice(&sealed.body);
        self.write(name, &file)
    }

    /// Keeps a "never" marker.
    pub async fn delete(&self, id: &KeyIdentifier) -> Result<()> {
        let in_keyring = self.keyring_version(id).is_some();
        self.remove_entry(id)?;
        self.remove(&[finger(id)])?;
        // Without the file, a leftover item is useless, so failing here is no error.
        if in_keyring && let Ok(Some(keyring)) = Keyring::connect(false).await {
            let _ = keyring.delete(Some(&entry_file(id)), None, false).await;
        }
        Ok(())
    }

    pub fn names(&self) -> Result<Vec<String>> {
        self.files()
    }

    /// Deletes everything of some keys, or all. `false` if the keyring kept its copies, which
    /// are useless without the files.
    pub async fn forget(&self, ids: Option<&[KeyIdentifier]>) -> Result<bool> {
        let files = self.files_of(ids)?;
        let had_copies = files.iter().any(|name| {
            self.read(name)
                .is_ok_and(|file| format::is_in_keyring(&file))
        });
        self.remove(&files)?;
        Ok(forget_in_keyring(ids).await.is_ok() || !had_copies)
    }
}

async fn forget_in_keyring(ids: Option<&[KeyIdentifier]>) -> Result<()> {
    let keyring = Keyring::connect(false).await?;
    let keyring = keyring.context("no keyring is running")?;
    let Some(ids) = ids else {
        return keyring.delete(None, None, true).await;
    };
    for id in ids {
        let entry = entry_file(id);
        keyring.delete(Some(&entry), None, true).await?;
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
