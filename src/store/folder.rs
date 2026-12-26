//! One file per entry. The key that opens it, or the passphrase itself, may be elsewhere.
use super::{
    Loaded,
    format::{self, Entry, Owner, Sealed, Storage},
    hash,
    keyring::{self, Keyring},
    tpm::Tpm,
    unix::{check_private, permissions, served_user},
};
use crate::{
    auth::request::Request,
    commands::{CANNOT_SAVE, Report},
    privilege::Privilege,
    secret::Secret,
};
use anyhow::{Context as _, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{OFlag, open, openat},
    sys::{
        stat::{Mode, SFlag, fstat, mkdirat, umask},
        statvfs::{FsFlags, statvfs},
    },
    unistd::{Gid, Group, getgroups, getuid},
};
use std::{
    fs::File,
    io::Read as _,
    os::{fd::OwnedFd, unix::fs::MetadataExt as _},
    time::Duration,
};
use zeroize::Zeroizing;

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
    owner: Owner,
    tpm: Tpm,
}

impl Store {
    /// The folder and the TPM stay open, so our group is not needed again.
    pub fn open(privilege: Privilege) -> Result<Self> {
        // Before our group is active, but it must be given up also if this fails.
        let user = served_user();
        privilege.with_group(|group| {
            let owner = Owner {
                uid: getuid().as_raw(),
                name: user?.name.clone(),
            };
            let folder = open_own(group, &owner)?;
            let tpm = Tpm::open();
            Ok(Self { folder, owner, tpm })
        })
    }

    /// For `--check`.
    pub async fn report(&self, report: &mut Report) {
        report.add(
            CANNOT_SAVE,
            Ok("Other programs can't read your saved passphrases"),
        );
        let tpm = &self.tpm;
        if let Some(result) = tpm.check().await {
            if matches!(tpm, Tpm::Denied) {
                report.problem("Can't use the TPM chip. Run install.sh again.");
            } else {
                report.add("Can't use the TPM chip", result);
            }
        }
        if !matches!(tpm, Tpm::Ready(_)) {
            report.add(
                "Your desktop keyring doesn't work",
                keyring::describe().await,
            );
        }
    }

    pub fn contains(&self, id: &[u8]) -> bool {
        self.exists(&hash(id))
    }

    /// May show the keyring's unlock dialog. An error means "not now": the entry may
    /// still be fine.
    pub async fn load(&self, id: &[u8], _: &Request<'_>, _: Duration) -> Result<Loaded> {
        let unreadable = |error| Ok(Loaded::Unreadable(error));
        let file = match self.read(id) {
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
            Storage::Keyring | Storage::Folder => Secret::new(entry.stored),
        };
        let passphrase = match entry.storage {
            Storage::Tpm | Storage::Folder => entry.open(&key, entry.body),
            Storage::Keyring => {
                let keyring = Keyring::connect(true).await?.context("no session bus")?;
                let body = keyring.load(&hash(id), &hash(entry.header)).await?;
                body.context("its other half is gone from the keyring")
                    .and_then(|body| entry.open(&key, &body))
            }
        };
        passphrase.map_or_else(unreadable, |passphrase| Ok(Loaded::Passphrase(passphrase)))
    }

    fn read(&self, id: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        let file = openat(&self.folder, hash(id).as_str(), flags, Mode::empty())?;
        let stat = fstat(&file)?;
        ensure!(
            SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG
                && stat.st_uid == self.owner.uid
                && permissions(&stat) == 0o600,
            "unsafe type, owner or permissions on an entry"
        );
        let mut bytes = Zeroizing::new(Vec::with_capacity(format::MAX_FILE + 1));
        let limit = u64::try_from(format::MAX_FILE + 1)?;
        File::from(file).take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// The version of this entry's keyring item, if it has one.
    fn keyring_version(&self, id: &[u8]) -> Option<String> {
        let file = self.read(id).ok()?;
        let entry = Entry::parse(&self.owner, id, &file).ok()?;
        (entry.storage == Storage::Keyring).then(|| hash(entry.header))
    }

    /// Uses the TPM, otherwise the keyring, otherwise only the folder. If the one to
    /// use fails, nothing is saved: the next would quietly give less protection.
    pub async fn save(&self, id: &[u8], passphrase: &[u8]) -> Result<()> {
        let name = hash(id);
        let old = self.keyring_version(id);
        let key = format::new_key()?;
        let seal = |storage, stored: &[u8]| {
            format::seal(&self.owner, id, passphrase, &key, storage, stored)
        };
        if let Some(sealed_key) = self.tpm.seal(&key).await? {
            self.write_whole(&name, seal(Storage::Tpm, &sealed_key)?)?;
        } else if let Some(keyring) = Keyring::connect(false).await? {
            let sealed = seal(Storage::Keyring, &*key)?;
            let version = hash(&sealed.header);
            // The file last, so that it never refers to an item that is not there.
            let mut result = keyring.save(&name, &version, &sealed.body).await;
            if result.is_ok() {
                result = self.write(&name, &sealed.header);
            }
            if result.is_err() {
                let _ = keyring.delete(Some(&name), Some(&version)).await;
                return result;
            }
        } else {
            self.write_whole(&name, seal(Storage::Folder, &*key)?)?;
        }
        if let Some(old) = old
            && let Ok(Some(keyring)) = Keyring::connect(false).await
        {
            let _ = keyring.delete(Some(&name), Some(&old)).await;
        }
        Ok(())
    }

    fn write_whole(&self, name: &str, sealed: Sealed) -> Result<()> {
        let mut file = sealed.header; // has spare room, so a key in it is not copied
        file.extend_from_slice(&sealed.body);
        self.write(name, &file)
    }

    /// Deletes the entry and unfinished copies of it. Keeps a "never" marker.
    pub async fn delete(&self, id: &[u8]) -> Result<()> {
        let in_keyring = self.keyring_version(id).is_some();
        let name = hash(id);
        let mut files = self.names()?;
        files.retain(|file| *file == name || file.starts_with(&name) && file.contains(".new"));
        self.remove(&files)?;
        // Without the file, a leftover item is useless, so failing here is no error.
        if in_keyring && let Ok(Some(keyring)) = Keyring::connect(false).await {
            let _ = keyring.delete(Some(&name), None).await;
        }
        Ok(())
    }

    pub fn names(&self) -> Result<Vec<String>> {
        self.files()
    }

    /// Deletes everything of some keys, or all. `false` if the keyring kept its copies, which
    /// are useless without the files.
    pub async fn forget(&self, ids: Option<&[String]>) -> Result<bool> {
        self.remove(&self.files_of(ids)?)?;
        Ok(forget_in_keyring(ids).await.unwrap_or(false))
    }
}

async fn forget_in_keyring(ids: Option<&[String]>) -> Result<bool> {
    let Some(keyring) = Keyring::connect(false).await? else {
        return Ok(true);
    };
    let Some(ids) = ids else {
        return keyring.delete(None, None).await;
    };
    let mut gone = true;
    for id in ids {
        gone &= keyring.delete(Some(&hash(id.as_bytes())), None).await?;
    }
    Ok(gone)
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
fn open_own(group: Option<Gid>, user: &Owner) -> Result<OwnedFd> {
    let group = group.with_context(|| {
        if is_nosuid() {
            "the disk it is on has the nosuid option. Install it on another one."
        } else {
            "pinentry-bio isn't fully installed. Run install.sh again."
        }
    })?;
    let member = Group::from_gid(group)?.is_some_and(|group| group.mem.contains(&user.name));
    ensure!(
        !member && !getgroups()?.contains(&group),
        "{0} is in the group pinentry-bio, so nothing would be protected. Remove {0} from it.",
        user.name
    );
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let parent =
        open(PARENT, flags, Mode::empty()).with_context(|| format!("it can't open {PARENT}"))?;
    let stat = fstat(&parent)?;
    ensure!(
        stat.st_uid == 0 && stat.st_gid == group.as_raw() && permissions(&stat) == 0o1770,
        "{PARENT} has an unsafe owner or permissions. Run install.sh again."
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
    #[cfg(target_os = "openbsd")]
    crate::sandbox::allow(path.as_ref())?;
    Ok(own)
}
