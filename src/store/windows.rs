//! One file per entry in the user's own folder. Every program of the user can read and delete
//! them, but only Windows Hello has the keys, and it asks before it gives one.
#![allow(
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    reason = "as on other systems"
)]
use super::{
    Loaded, MAX_FILE, NotApproved,
    format::{self, Entry, KEY, Owner, Storage},
    hash, in_thread,
};
use crate::{
    auth::{
        hello::{self, Answer},
        request::Request,
    },
    privilege::Privilege,
    report::Report,
    secret::Secret,
    windows::{FOLDERID_LocalAppData, folder, user_id},
};
use anyhow::{Context as _, Result, ensure};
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

pub fn is_protected() -> bool {
    hello::available().is_ok()
}

pub struct Store {
    pub(super) folder: PathBuf,
    owner: Owner,
}

impl Store {
    pub fn open(_: Privilege, _fingerprint_only: bool) -> Result<Self> {
        let folder = folder(&FOLDERID_LocalAppData)?.join("pinentry-bio");
        fs::create_dir_all(&folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
        // Windows has no user numbers like Unix. The name is one here, and never reused.
        let (uid, name) = (0, user_id()?);
        let owner = Owner { uid, name };
        Ok(Self { folder, owner })
    }

    /// For `--check`.
    #[allow(clippy::needless_pass_by_ref_mut, reason = "as on other systems")]
    pub async fn report(&self, report: &mut Report) {
        let works = "Only Windows Hello can open your saved passphrases";
        if hello::available().is_ok() {
            report.works(works);
        }
    }

    pub fn contains(&self, id: &[u8]) -> bool {
        self.exists(&hash(id))
    }

    /// This is what asks the person. An error means "not now": the entry may still be fine.
    pub async fn load(&self, id: &[u8], request: &Request<'_>, limit: Duration) -> Result<Loaded> {
        let unreadable = |error| Ok(Loaded::Unreadable(error));
        let file = match self.read(&hash(id)) {
            Ok(file) => file,
            Err(error) => return unreadable(error),
        };
        let entry = match Entry::parse(&self.owner, id, &file) {
            Ok(entry) => entry,
            Err(error) => return unreadable(error),
        };
        let (Storage::Hello, Some((salt, hello_key))) =
            (entry.storage, entry.stored.split_first_chunk())
        else {
            return unreadable(anyhow::anyhow!("damaged entry"));
        };
        match ask(hello_key, salt, request.to_string(), limit).await? {
            Answer::Key(key) => entry
                .open(&key, entry.body)
                .map_or_else(unreadable, |passphrase| Ok(Loaded::Passphrase(passphrase))),
            Answer::Refused => Ok(Loaded::Refused),
            Answer::Gone => unreadable(anyhow::anyhow!("its key was deleted from Windows Hello")),
        }
    }

    /// Windows' pinentries save nothing themselves.
    pub async fn has_old(&self, _: &[u8]) -> Result<bool> {
        Ok(false)
    }

    pub async fn load_old(&self, _: &[u8]) -> Result<Option<Secret>> {
        Ok(None)
    }

    pub async fn delete_old(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Asks once, and the first time more often: see `new_key`.
    pub async fn save(&self, id: &[u8], passphrase: &[u8]) -> Result<()> {
        let salt = format::new_key()?;
        let text = "Save your passphrase with Windows Hello";
        let known = match self.read(HELLO) {
            Ok(number) => match ask(&number, &salt, text.into(), LIMIT).await? {
                Answer::Gone => None,
                answer @ (Answer::Key(_) | Answer::Refused) => Some((number, approved(answer)?)),
            },
            Err(_) => None,
        };
        let (number, key) = match known {
            Some(known) => known,
            None => self.new_key(&salt).await?,
        };
        let stored = [&salt[..], &number].concat();
        let key = (&*key).try_into().context("a key of the wrong size")?;
        let sealed = format::seal(&self.owner, id, passphrase, key, Storage::Hello, &stored)?;
        self.write(&hash(id), &[&sealed.header[..], &sealed.body].concat())
    }

    /// Makes our key in Hello. Everything saved depends on Hello always giving the same answer
    /// for the same salt, so this is tried first, on each computer.
    async fn new_key(&self, salt: &[u8; KEY]) -> Result<(Vec<u8>, Secret)> {
        let made = in_thread(LIMIT + GRACE, || hello::ask_to_create(LIMIT)).await;
        let number = made.context("Windows Hello did not answer")??;
        let number = number.context(NotApproved)?;
        let text = |step: &str| format!("Setting up pinentry-bio, step {step} of 3");
        let tried = async {
            let first = approved(ask(&number, salt, text("2"), LIMIT).await?)?;
            let second = approved(ask(&number, salt, text("3"), LIMIT).await?)?;
            ensure!(
                *first == *second,
                "Windows Hello gives a different key each time, so nothing could be opened again"
            );
            self.write(HELLO, &number)?;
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

    /// Keeps a "never" marker.
    pub async fn delete(&self, id: &[u8]) -> Result<()> {
        self.remove_entry(id)
    }

    pub fn names(&self) -> Result<Vec<String>> {
        let mut files = Vec::new();
        for file in fs::read_dir(&self.folder)? {
            let file = file?.file_name().to_string_lossy().into_owned();
            if file != HELLO {
                files.push(file);
            }
        }
        Ok(files)
    }

    /// Deletes everything of some keys, or all. There are no other copies. Once nothing is left,
    /// our keys in Hello go too.
    pub async fn forget(&self, ids: Option<&[String]>) -> Result<bool> {
        self.remove(&self.files_of(ids)?)?;
        if self.names()?.is_empty() {
            hello::delete_all();
            self.remove(&[HELLO.into()])?;
        }
        Ok(true)
    }

    pub(super) fn exists(&self, name: &str) -> bool {
        self.folder.join(name).exists()
    }

    pub(super) fn read(&self, name: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_FILE + 1)?;
        let file = File::open(self.folder.join(name))?;
        file.take(limit).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Other readers see the old file or the whole new one, never part of it.
    pub(super) fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let temporary = self
            .folder
            .join(format!("{name}.{}.new", std::process::id()));
        let written = (|| {
            let mut file = File::create(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, self.folder.join(name))
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written.with_context(|| format!("cannot write to {}", self.folder.display()))
    }

    pub(super) fn remove(&self, files: &[String]) -> Result<()> {
        for file in files {
            match fs::remove_file(self.folder.join(file)) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(error).context("cannot delete an entry");
                }
                _ => {}
            }
        }
        Ok(())
    }
}

async fn ask(number: &[u8], salt: &[u8; KEY], text: String, limit: Duration) -> Result<Answer> {
    let (number, salt) = (number.to_vec(), *salt);
    in_thread(limit + GRACE, move || {
        hello::ask_for_key(&number, salt, &text, limit)
    })
    .await
    .context("Windows Hello did not answer")?
}

fn approved(answer: Answer) -> Result<Secret> {
    match answer {
        Answer::Key(key) => Ok(key),
        Answer::Refused => anyhow::bail!(NotApproved),
        Answer::Gone => anyhow::bail!("its key was deleted from Windows Hello"),
    }
}
