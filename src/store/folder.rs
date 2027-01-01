//! Linux and the BSDs: our folder, which other programs cannot open, and the TPM or the desktop
//! keyring, if there is one.
use super::{
    Which,
    entry::{EntryKey, GuardedKey, Owner, Protection, Sealed},
    entry_file,
    keyring::{self, Items, Keyring},
    old_copies,
    tpm::Tpm,
    unix::{Folder, check_private, permissions, served_user},
};
use crate::{
    auth::{self, Outcome, Rule, request::Request},
    key::KeyIdentifier,
    privilege::Privilege,
    report::Report,
    secret::Secret,
};
use anyhow::{Context as _, Result, anyhow, ensure};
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

pub struct Guard {
    tpm: Tpm,
}

impl Guard {
    /// The folder and the TPM stay open, so our group is not needed again.
    pub fn open(privilege: Privilege) -> Result<(Folder, Owner, Self)> {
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
            Ok((folder, owner, Self { tpm }))
        })
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub const fn can_ask(&self) -> bool {
        true // or the passphrase is typed each time, as without us
    }

    /// For `--check`.
    pub async fn report(&self, report: &mut Report, _: Rule, _: &[Sealed]) {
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

    /// May then show the keyring's unlock dialog.
    pub async fn ask_to_open(
        &self,
        file: &str,
        sealed: &Sealed,
        request: &Request<'_>,
        rule: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        let unreadable = |error| Ok(Outcome::Unreadable(error));
        auth::ask(request, rule, limit).await?;
        let passphrase = match sealed.protection {
            Protection::Tpm => match self.tpm.unseal(&sealed.guarded_key).await? {
                Ok(key) => sealed.open(&key, &sealed.passphrase),
                Err(error) => Err(error),
            },
            Protection::Keyring => {
                let key = EntryKey::read(&sealed.guarded_key)?;
                let keyring = Keyring::connect(true).await?.context("no session bus")?;
                let found = keyring.load(file, &sealed.version()).await?;
                found
                    .context("its other half is gone from the keyring")
                    .and_then(|found| sealed.open(&key, &found))
            }
            Protection::FolderOnly => {
                let key = EntryKey::read(&sealed.guarded_key)?;
                sealed.open(&key, &sealed.passphrase)
            }
            Protection::Hello | Protection::Chip => Err(anyhow!("it is from another system")),
        };
        passphrase.map_or_else(unreadable, |passphrase| Ok(Outcome::Secret(passphrase)))
    }

    /// The TPM if there is one, otherwise the keyring, otherwise only the folder.
    pub async fn new_key(&self, _: &str, rule: Rule) -> Result<(EntryKey, Protection, GuardedKey)> {
        if rule == Rule::Finger {
            auth::can_ask_for_finger().await?;
        }
        let key = EntryKey::new()?;
        if let Some(guarded_key) = self.tpm.seal(&key).await? {
            return Ok((key, Protection::Tpm, guarded_key));
        }
        let protection = if Keyring::connect(false).await?.is_some() {
            Protection::Keyring
        } else {
            Protection::FolderOnly
        };
        let guarded_key = GuardedKey::plain(&key);
        Ok((key, protection, guarded_key))
    }

    /// An encrypted passphrase, in the keyring.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn save(&self, file: &str, version: &str, passphrase: &[u8]) -> Result<()> {
        let keyring = Keyring::connect(false).await?;
        let keyring = keyring.context("the keyring is gone")?;
        keyring.save(file, version, passphrase).await
    }

    /// From the keyring: one version, or every one. Asks nobody.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn delete(&self, file: &str, version: Option<&str>) -> Result<()> {
        let keyring = Keyring::connect(false).await?;
        let keyring = keyring.context("no keyring is running")?;
        let items = version.map_or(Items::Entry(file), |version| Items::Version(file, version));
        keyring.delete(items).await
    }

    /// From the keyring, which may ask the person.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn forget(&self, which: &Which, _: &Folder) -> Result<()> {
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

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn has_old(&self, id: &KeyIdentifier) -> Result<bool> {
        let Some(keyring) = Keyring::connect(false).await? else {
            return Ok(false);
        };
        Ok(keyring.count_old(Some(id)).await? > 0)
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        match Keyring::connect(false).await? {
            Some(keyring) => keyring.load_old(id).await,
            None => Ok(None),
        }
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        if let Some(keyring) = Keyring::connect(false).await? {
            keyring.delete_old(id).await?;
        }
        Ok(())
    }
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
