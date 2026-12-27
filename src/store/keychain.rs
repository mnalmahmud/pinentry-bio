//! macOS keeps entries in the login Keychain. It hands an item only to the program that
//! made it, and asks the user before any other program may read it. What is in them is
//! encrypted, and only the Mac's security chip can open it.
use super::{
    Loaded, hash, in_thread, is_storable,
    unix::{check_private, served_user},
};
use crate::{
    auth::{
        macos::{self, Answer},
        request::Request,
    },
    commands::{CANNOT_SAVE, Report, counted},
    privilege::Privilege,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use core_foundation::data::CFData;
use nix::{
    fcntl::{OFlag, open},
    libc,
    sys::stat::Mode,
};
use security_framework::{
    base::Error,
    item::{ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, Limit},
    os::macos::keychain::SecKeychain,
    passwords::{PasswordOptions, generic_password},
};
use std::{
    fs::DirBuilder,
    os::{fd::OwnedFd, unix::fs::DirBuilderExt as _},
    time::Duration,
};

/// Also the name that the user sees in Keychain Access.
const SERVICE: &str = "pinentry-bio";
/// macOS may ask for the Keychain's password, or about an upgraded program.
const LIMIT: Duration = Duration::from_secs(60);
/// For the chip's dialog to close when time is up.
const GRACE: Duration = Duration::from_secs(5);
/// Without it, the chip would open entries without asking. Nobody can approve in a test.
const ASKING: bool = !cfg!(test);
/// `errSecItemNotFound`
const MISSING: i32 = -25300;

pub struct Store {
    /// Only for names and "never" markers.
    pub(super) folder: OwnedFd,
}

impl Store {
    /// macOS keeps entries apart itself and needs no group.
    pub fn open(privilege: Privilege) -> Result<Self> {
        privilege.with_group(|_| ());
        let user = served_user()?;
        ensure!(
            is_hardened(),
            "pinentry-bio isn't fully installed. Run install.sh again."
        );
        let path = user.home.join("Library/Application Support/pinentry-bio");
        let shown = path.display().to_string();
        let mut builder = DirBuilder::new();
        let made = builder.recursive(true).mode(0o700).create(&path);
        made.with_context(|| format!("it can't create {shown}"))?;
        let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let folder =
            open(&path, flags, Mode::empty()).with_context(|| format!("it can't open {shown}"))?;
        check_private(&folder, &shown)?;
        Ok(Self { folder })
    }

    /// For `--check`.
    #[allow(clippy::unused_async, reason = "as on other systems")]
    pub async fn report(&self, report: &mut Report) {
        report.add(CANNOT_SAVE, self.describe());
        report.add("Nothing new will be saved", check_protection());
    }

    fn describe(&self) -> Result<String> {
        SecKeychain::default().context("there is no login Keychain")?;
        let names = self.names().context("the login Keychain can't be used")?;
        let count = names.iter().filter(|name| !name.contains('.')).count();
        let saved = counted(count, "saved passphrase");
        Ok(format!("Your login Keychain works, with {saved}"))
    }

    /// Asks nobody, even when the Keychain is locked.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub fn contains(&self, id: &[u8]) -> bool {
        items(Some(&hash(id))).is_ok_and(|names| !names.is_empty())
    }

    /// This is what asks the person. An error means "not now": the entry may still be fine.
    pub async fn load(&self, id: &[u8], request: &Request<'_>, limit: Duration) -> Result<Loaded> {
        let name = hash(id);
        // macOS puts "pinentry-bio is trying to" before it.
        let reason = format!("{} for {}", request.purpose, request.asker);
        let found = with_dialog({
            let name = name.clone();
            move || {
                let item = PasswordOptions::new_generic_password(SERVICE, &name);
                Ok(present(generic_password(item))?)
            }
        });
        let Some(entry) = found.await? else {
            return Ok(Loaded::Unreadable(anyhow!("it is gone from the Keychain")));
        };
        let opened = in_thread(limit + GRACE, move || {
            macos::open(&name, &entry, &reason, limit)
        });
        Ok(match opened.await.context("macOS gave no answer")?? {
            Answer::Opened(passphrase) if is_storable(&passphrase) => {
                Loaded::Passphrase(passphrase)
            }
            Answer::Opened(_) => Loaded::Unreadable(anyhow!("it is not a passphrase we saved")),
            Answer::Refused => Loaded::Refused,
            Answer::Unreadable(error) => Loaded::Unreadable(error),
        })
    }

    pub async fn save(&self, id: &[u8], passphrase: &[u8]) -> Result<()> {
        ensure!(is_storable(passphrase), "this passphrase cannot be stored");
        let name = hash(id);
        let entry = macos::seal(&name, passphrase, ASKING).context("the security chip failed")?;
        with_dialog(move || {
            // Never update an item. Another program may have made it, and could then read
            // what we put in it. If one appears in between, adding ours fails.
            delete(&name)?;
            let mut item = ItemAddOptions::new(ItemAddValue::Data {
                class: ItemClass::generic_password(),
                data: CFData::from_buffer(&entry),
            });
            item.set_service(SERVICE).set_account_name(&name);
            item.add().context("the Keychain did not save it")
        })
        .await
    }

    /// Keeps a "never" marker, and never shows a dialog.
    pub async fn delete(&self, id: &[u8]) -> Result<()> {
        let name = hash(id);
        with_dialog(move || {
            let _quiet = SecKeychain::disable_user_interaction()?;
            delete(&name)
        })
        .await
    }

    pub fn names(&self) -> Result<Vec<String>> {
        Ok([self.files()?, items(None)?].concat())
    }

    /// Deletes everything of some keys, or all.
    pub async fn forget(&self, ids: Option<&[String]>) -> Result<bool> {
        let (markers, entries): (Vec<_>, Vec<_>) = self
            .files_of(ids)?
            .into_iter()
            .partition(|name| name.contains('.'));
        with_dialog(move || entries.iter().try_for_each(|name| delete(name))).await?;
        self.remove(&markers)?;
        Ok(true)
    }
}

fn query() -> ItemSearchOptions {
    let mut query = ItemSearchOptions::new();
    query
        .class(ItemClass::generic_password())
        .service(SERVICE)
        .limit(Limit::All);
    query
}

/// The names of all entries, or only this one if it exists. Does not read them.
fn items(only: Option<&str>) -> Result<Vec<String>> {
    let mut query = query();
    if let Some(name) = only {
        query.account(name);
    }
    let found = present(query.load_attributes(true).search())?.unwrap_or_default();
    Ok(found
        .iter()
        .filter_map(|item| item.simplify_dict()?.remove("acct"))
        .collect())
}

fn delete(name: &str) -> Result<()> {
    present(query().account(name).delete()).context("cannot delete from the Keychain")?;
    Ok(())
}

async fn with_dialog<T: Send + 'static>(
    action: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let answer = in_thread(LIMIT, action).await;
    answer.context("nobody answered the Keychain's dialog")?
}

fn present<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.code() == MISSING => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether other programs' code is kept out of ours. Anything running inside us could take
/// a passphrase as soon as the person approves.
pub fn is_protected() -> bool {
    // GitHub's Macs are not protected, and the tests must save something there.
    let is_test =
        cfg!(debug_assertions) && std::env::var_os("PINENTRY_BIO_TEST_SAVES_UNPROTECTED").is_some();
    is_test || !is_sip_off()
}

fn check_protection() -> Result<&'static str> {
    ensure!(
        !is_sip_off(),
        "System Integrity Protection is off, so any program could read it whenever you approve. \
         Turn it on, or run pinentry-bio --forget."
    );
    Ok("Other programs can't read your saved passphrases")
}

/// Whether we are signed so that macOS lets no other code and no debugger into us.
fn is_hardened() -> bool {
    const CS_OPS_STATUS: libc::c_uint = 0;
    const CS_GET_TASK_ALLOW: u32 = 0x4;
    const CS_RUNTIME: u32 = 0x1_0000;
    unsafe extern "C" {
        // From <sys/codesign.h>, in the system library.
        fn csops(
            pid: libc::pid_t,
            operation: libc::c_uint,
            result: *mut libc::c_void,
            size: libc::size_t,
        ) -> libc::c_int;
    }
    let mut flags = 0_u32;
    // SAFETY: this operation writes one u32, which is the size we give.
    let status = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_STATUS,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    status == 0 && flags & CS_RUNTIME != 0 && flags & CS_GET_TASK_ALLOW == 0
}

/// Without System Integrity Protection, macOS does not enforce the Hardened Runtime.
fn is_sip_off() -> bool {
    /// Debugging any program is allowed.
    const CSR_ALLOW_TASK_FOR_PID: u32 = 0x4;
    unsafe extern "C" {
        // From xnu's <sys/csr.h>, in the system library. Returns 0 if this is allowed.
        fn csr_check(mask: u32) -> libc::c_int;
    }
    // SAFETY: only takes a number.
    unsafe { csr_check(CSR_ALLOW_TASK_FOR_PID) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses the real login Keychain. Our own items cause no dialog.
    #[tokio::test]
    async fn keychain_round_trip() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = Store {
            folder: std::fs::File::open(folder.path())?.into(),
        };
        let id = format!("test/{}", std::process::id());
        let id = id.as_bytes();
        let asker = crate::auth::request::Asker::default();
        let request = Request::new(&asker, None);
        let load = || store.load(id, &request, Duration::from_secs(10));
        assert!(!store.contains(id));
        assert!(matches!(load().await?, Loaded::Unreadable(_)));
        store.delete(id).await?;
        for text in [&b"first"[..], b"p\xc3\xa4ss %\n", &[b'x'; 255]] {
            store.save(id, text).await?;
            let loaded = load().await?;
            assert!(matches!(loaded, Loaded::Passphrase(found) if found[..] == *text));
        }
        assert!(store.contains(id) && !store.contains(b"test/other"));
        assert_eq!(items(Some(&hash(id)))?.len(), 1);
        assert!(store.names()?.contains(&hash(id)));
        assert!(store.save(id, &[b'x'; 256]).await.is_err());
        store.delete(id).await?;
        assert!(!store.contains(id));
        Ok(())
    }

    /// As it is really used. Nobody approves here, so the dialog closes after a second.
    #[test]
    fn the_chip_opens_nothing_without_approval() -> Result<()> {
        let second = Duration::from_secs(1);
        let guarded = macos::seal("name", b"secret", true)?;
        assert!(!guarded.windows(6).any(|part| part == b"secret"));
        let answer = macos::open("name", &guarded, "test", second)?;
        assert!(matches!(answer, Answer::Refused));

        let entry = macos::seal("name", b"secret", false)?;
        let open = |name, bytes: &[u8]| macos::open(name, bytes, "test", second);
        assert!(matches!(open("name", &entry)?, Answer::Opened(text) if text[..] == *b"secret"));
        assert!(matches!(open("other", &entry)?, Answer::Unreadable(_)));
        for size in 0..entry.len() {
            let part = entry.get(..size).unwrap_or_default();
            assert!(
                matches!(open("name", part)?, Answer::Unreadable(_)),
                "{size}"
            );
        }
        Ok(())
    }
}
