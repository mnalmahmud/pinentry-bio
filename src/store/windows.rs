//! One file per entry in the user's own folder. Every program of the user can read and delete
//! them, but only Windows Hello has the keys, and it asks before it gives one.
#![allow(
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    reason = "as on other systems"
)]
use super::{
    MAX_FILE, Which,
    entry::{EntryKey, GuardedKey, KEY_SIZE, Owner, Protection, Sealed},
    in_thread,
};
use crate::{
    auth::{Outcome, Rule, hello, request::Request},
    key::KeyIdentifier,
    privilege::Privilege,
    report::Report,
    secret::{Secret, fill_with_random},
    windows::{FOLDERID_LocalAppData, folder, user_id},
};
use anyhow::{Context as _, Result, anyhow, ensure};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read as _, Write as _},
    path::PathBuf,
    time::Duration,
};

/// The number of our key in Hello. Useless without the person.
const HELLO: &str = "hello.key";
/// For each question while saving.
const LIMIT: Duration = Duration::from_secs(60);
/// For Hello to notice that time is up.
const GRACE: Duration = Duration::from_secs(5);

pub struct Folder(PathBuf);

impl Folder {
    pub fn files(&self) -> Result<Vec<String>> {
        let mut files = Vec::new();
        for file in fs::read_dir(&self.0)? {
            let file = file?.file_name().to_string_lossy().into_owned();
            if file != HELLO {
                files.push(file);
            }
        }
        Ok(files)
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_FILE + 1)?;
        let file = File::open(self.0.join(name))?;
        file.take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Other readers see the old file or the whole new one, never part of it.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temporary = self.0.join(format!("{name}.{}.new", std::process::id()));
        let written = (|| {
            let mut file = File::create(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.0.join(name))
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written.with_context(|| format!("cannot write to {}", self.0.display()))
    }

    pub fn remove(&self, files: &[String]) -> Result<()> {
        for file in files {
            match fs::remove_file(self.0.join(file)) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(error).context("cannot delete an entry");
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub struct Guard {
    /// For the number of our key.
    folder: Folder,
}

impl Guard {
    pub fn open(_: Privilege) -> Result<(Folder, Owner, Self)> {
        let folder = folder(&FOLDERID_LocalAppData)?.join("pinentry-bio");
        fs::create_dir_all(&folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
        // Windows has no user numbers like Unix. The name is one here, and never reused.
        let (uid, name) = (0, user_id()?);
        let owner = Owner { uid, name };
        let guard = Self {
            folder: Folder(folder.clone()),
        };
        Ok((Folder(folder), owner, guard))
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub fn can_ask(&self) -> bool {
        hello::available().is_ok()
    }

    /// For `--check`.
    #[allow(clippy::needless_pass_by_ref_mut, reason = "as on other systems")]
    pub async fn report(&self, report: &mut Report, _: Rule, _: &[Sealed]) {
        let works = "Only Windows Hello can open your saved passphrases";
        if hello::available().is_ok() {
            report.works(works);
        }
    }

    pub async fn ask_to_open(
        &self,
        _: &str,
        sealed: &Sealed,
        request: &Request<'_>,
        rule: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        hello::can_keep_to(rule)?;
        let unreadable = |error| Ok(Outcome::Unreadable(error));
        let (Protection::Hello, Some((salt, number))) =
            (sealed.protection, sealed.guarded_key.split_first_chunk())
        else {
            return unreadable(anyhow!("damaged entry"));
        };
        match ask(number, salt, request.to_string(), limit).await? {
            Outcome::Secret(key) => EntryKey::read(&key)
                .and_then(|key| sealed.open(&key, &sealed.passphrase))
                .map_or_else(unreadable, |passphrase| Ok(Outcome::Secret(passphrase))),
            Outcome::Unreadable(error) => unreadable(error),
        }
    }

    /// Asks once, and the first time more often: see `set_up`. The file gets the salt and the
    /// number of our key in Hello.
    pub async fn new_key(&self, _: &str, rule: Rule) -> Result<(EntryKey, Protection, GuardedKey)> {
        hello::can_keep_to(rule)?;
        let mut salt = [0; KEY_SIZE];
        fill_with_random(&mut salt)?;
        let text = "Save your passphrase with Windows Hello";
        let known = match self.folder.read(HELLO) {
            Ok(number) => match ask(&number, &salt, text.into(), LIMIT).await? {
                Outcome::Unreadable(_) => None,
                Outcome::Secret(key) => Some((number, EntryKey::read(&key)?)),
            },
            Err(_) => None,
        };
        let (number, key) = match known {
            Some(known) => known,
            None => self.set_up(&salt).await?,
        };
        let guarded_key = GuardedKey::read(&[&salt[..], &number].concat());
        Ok((key, Protection::Hello, guarded_key))
    }

    /// Makes our key in Hello. Everything saved depends on Hello always giving the same answer
    /// for the same salt, so this is tried first, on each computer.
    async fn set_up(&self, salt: &[u8; KEY_SIZE]) -> Result<(Vec<u8>, EntryKey)> {
        let made = in_thread(LIMIT + GRACE, || hello::ask_to_create(LIMIT)).await;
        let number = made.context("Windows Hello did not answer")??;
        let text = |step: &str| format!("Setting up pinentry-bio, step {step} of 3");
        let tried = async {
            let first = key_in(ask(&number, salt, text("2"), LIMIT).await?)?;
            let second = key_in(ask(&number, salt, text("3"), LIMIT).await?)?;
            ensure!(
                *first == *second,
                "Windows Hello gives a different key each time, so nothing could be opened again"
            );
            self.folder.write(HELLO, &number)?;
            Ok(first)
        };
        match tried.await {
            Ok(key) => Ok((number, key)),
            Err(error) => {
                let _ = hello::delete(&number);
                Err(error)
            }
        }
    }

    /// Everything is in the file, so there is nothing elsewhere to save or delete.
    pub async fn save(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        Err(anyhow!("not supported"))
    }

    pub async fn delete(&self, _: &str, _: Option<&str>) -> Result<()> {
        Ok(())
    }

    /// Once nothing is left, our keys in Hello go too.
    pub async fn forget(&self, _: &Which, folder: &Folder) -> Result<()> {
        if folder.files()?.is_empty() {
            hello::delete_all();
            folder.remove(&[HELLO.into()])?;
        }
        Ok(())
    }

    /// Windows' pinentries save nothing themselves.
    pub async fn has_old(&self, _: &KeyIdentifier) -> Result<bool> {
        Ok(false)
    }

    pub async fn load_old(&self, _: &KeyIdentifier) -> Result<Option<Secret>> {
        Ok(None)
    }

    pub async fn delete_old(&self, _: &KeyIdentifier) -> Result<()> {
        Ok(())
    }
}

async fn ask(
    number: &[u8],
    salt: &[u8; KEY_SIZE],
    text: String,
    limit: Duration,
) -> Result<Outcome> {
    let (number, salt) = (number.to_vec(), *salt);
    in_thread(limit + GRACE, move || {
        hello::ask_for_key(&number, salt, &text, limit)
    })
    .await
    .context("Windows Hello did not answer")?
}

fn key_in(outcome: Outcome) -> Result<EntryKey> {
    match outcome {
        Outcome::Secret(key) => EntryKey::read(&key),
        Outcome::Unreadable(error) => Err(error),
    }
}
