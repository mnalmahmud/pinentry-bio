//! macOS: the login Keychain has the encrypted passphrases. It hands an item only to the program
//! that made it, and asks the user before any other program may read it. Only the Mac's security
//! chip can open the keys to them, which are in our files. `keychain.swift` has the calls.
use super::{
    Which,
    entry::{EntryKey, GuardedKey, Owner, Protection, Sealed, add_field, field},
    entry_file, in_thread, is_storable, old_copies,
    unix::{Folder, check_private, served_user},
};
use crate::{
    auth::{Outcome, Rule, local_authentication, request::Request},
    key::KeyIdentifier,
    privilege::Privilege,
    report::{CANNOT_SAVE, Report, counted},
    secret::Secret,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use nix::{
    fcntl::{OFlag, open},
    libc,
    sys::stat::Mode,
    unistd::getuid,
};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt as _,
    ptr,
    time::Duration,
};
use zeroize::Zeroizing;

/// Also the name that the user sees in Keychain Access.
const SERVICE: &CStr = c"pinentry-bio";
/// Under which pinentry-mac saves passphrases itself.
const OLD_SERVICE: &CStr = c"GnuPG";
/// macOS may ask for the Keychain's password, or about an upgraded program.
const LIMIT: Duration = Duration::from_secs(60);
/// For the chip's dialog to close when time is up.
const GRACE: Duration = Duration::from_secs(5);
/// From Swift: there is no such item.
const MISSING: isize = -4;
/// Enough for the names of 16,000 entries, or for anything about one of them.
const SIZES: (usize, usize) = (1 << 20, 16 * 1024);

unsafe extern "C" {
    fn pinentry_bio_keychain(
        action: i32,
        service: *const c_char,
        name: *const c_char,
        entry: *const c_void,
        entry_size: isize,
        out: *mut c_void,
        out_size: isize,
    ) -> isize;
}

// Not in Swift, which warns that they are old. There is nothing newer for this Keychain.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainGetStatus(keychain: *const c_void, status: *mut u32) -> i32;
    fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
}

#[derive(Clone, Copy)]
#[repr(i32)]
enum Action {
    Names = 0,
    Read = 1,
    Add = 2,
    Delete = 3,
}

pub struct Guard;

impl Guard {
    /// The folder is open to the user's other programs. What is in it is useless without the
    /// Keychain and the chip.
    pub fn open(privilege: Privilege) -> Result<(Folder, Owner, Self)> {
        privilege.give_up();
        let user = served_user()?;
        ensure!(
            is_hardened(),
            "pinentry-bio isn't fully installed. Install it again."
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
        let owner = Owner {
            uid: getuid().as_raw(),
            name: user.name.clone(),
        };
        Ok((Folder(folder), owner, Self))
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub const fn can_ask(&self) -> bool {
        true // or the passphrase is typed each time, as without us
    }

    /// For `--check`.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "as on other systems"
    )]
    pub async fn report(&self, report: &mut Report, rule: Rule, saved: &[Sealed]) {
        report.add(CANNOT_SAVE, describe(saved.len()));
        report.works("Only this Mac's security chip can open your saved passphrases");
        if local_authentication::resists_quantum_computers() {
            report.works("New ones are also protected from future quantum computers");
        } else {
            report.note(
                "New ones aren't protected from future quantum computers. That needs macOS 26, \
                 and a security chip that can do it.",
            );
        }
        let with_password = saved.iter().filter(|sealed| sealed.rule != Rule::Finger);
        if rule == Rule::Finger
            && let count @ 1.. = with_password.count()
        {
            report.note(&format!(
                "Your login password still opens {}, from before `fingerprint_only`. To change \
                 that, use --forget and save again.",
                counted(count, "saved passphrase")
            ));
        }
        if let Ok(old @ [_, ..]) = items(OLD_SERVICE, None).as_deref() {
            old_copies(report, old.len(), "Keychain");
        }
    }

    /// By the rule that the chip knows.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn ask_to_open(
        &self,
        file: &str,
        sealed: &Sealed,
        request: &Request<'_>,
        _: Rule,
        limit: Duration,
    ) -> Result<Outcome> {
        let unreadable = |error| Ok(Outcome::Unreadable(error));
        let mut by_chip = &*sealed.guarded_key;
        let fingers = match field(&mut by_chip) {
            Ok(fingers) if sealed.protection == Protection::Chip => fingers,
            _ => return unreadable(anyhow!("damaged entry")),
        };
        // The chip would refuse, but not say that this is why.
        if sealed.rule == Rule::Finger && local_authentication::fingers()? != fingers {
            return unreadable(anyhow!("your fingerprints changed"));
        }
        // macOS puts "pinentry-bio is trying to" before it.
        let reason = format!(
            "{} for {}{}",
            request.purpose,
            request.asker,
            request.branch_and_message()
        );
        let item = item(file, &sealed.version());
        let found = with_dialog(move || keychain(Action::Read, SERVICE, Some(&item), &[]));
        let Some(passphrase) = found.await? else {
            return unreadable(anyhow!("it is gone from the Keychain"));
        };
        let (name, by_chip) = (file.to_owned(), by_chip.to_vec());
        let opened = in_thread(limit + GRACE, move || {
            local_authentication::ask_to_open(&name, &by_chip, &reason, limit)
        });
        match opened.await.context("macOS gave no answer")?? {
            Outcome::Secret(key) => EntryKey::read(&key)
                .and_then(|key| sealed.open(&key, &passphrase))
                .map_or_else(unreadable, |passphrase| Ok(Outcome::Secret(passphrase))),
            Outcome::Unreadable(error) => unreadable(error),
        }
    }

    /// Only the chip can open it. The file also gets which fingers the chip knows now, if only
    /// those may approve.
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        clippy::unused_self,
        reason = "as on other systems"
    )]
    pub async fn new_key(
        &self,
        file: &str,
        rule: Rule,
    ) -> Result<(EntryKey, Protection, GuardedKey)> {
        let fingers = (rule == Rule::Finger).then(local_authentication::fingers);
        let fingers = fingers.transpose().context("Touch ID can't be used")?;
        let key = EntryKey::new()?;
        let by_chip = local_authentication::seal(file, &key, rule, true);
        let by_chip = by_chip.context("the security chip failed")?;
        let mut guarded_key = Vec::new();
        add_field(&mut guarded_key, &fingers.unwrap_or_default())?;
        guarded_key.extend_from_slice(&by_chip);
        Ok((key, Protection::Chip, GuardedKey::read(&guarded_key)))
    }

    /// An encrypted passphrase, in the Keychain. Another program cannot have made this item
    /// before us to read what we put in it, because its name is new each time.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn save(&self, file: &str, version: &str, passphrase: &[u8]) -> Result<()> {
        let (item, passphrase) = (item(file, version), passphrase.to_vec());
        with_dialog(move || {
            let added = keychain(Action::Add, SERVICE, Some(&item), &passphrase);
            let added = added.context("the Keychain did not save it")?;
            added.map(drop).context("the Keychain did not save it")
        })
        .await
    }

    /// From the Keychain: one version, or every one. Never shows a dialog.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn delete(&self, file: &str, version: Option<&str>) -> Result<()> {
        let start = version.map_or_else(|| file.into(), |version| item(file, version));
        with_dialog(move || {
            allow_dialogs(false)?;
            let deleted = delete_all(&[start]);
            let allowed = allow_dialogs(true); // whether or not that worked
            deleted.and(allowed)
        })
        .await
    }

    /// From the Keychain, which may ask the person.
    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn forget(&self, which: &Which, _: &Folder) -> Result<()> {
        let starts = match which {
            Which::Everything => vec![String::new()],
            Which::Keys(ids) => ids.iter().map(entry_file).collect(),
        };
        with_dialog(move || delete_all(&starts)).await
    }

    /// Whether pinentry-mac saved this key's passphrase itself. Asks nobody.
    #[allow(
        clippy::unused_async,
        clippy::unused_self,
        clippy::unused_async_trait_impl,
        reason = "as on other systems"
    )]
    pub async fn has_old(&self, id: &KeyIdentifier) -> Result<bool> {
        // pinentry-mac leaves out what the key is used for.
        id.without_usage().map_or(Ok(false), |name| {
            Ok(!items(OLD_SERVICE, Some(name))?.is_empty())
        })
    }

    /// macOS asks the person whether we may read it.
    pub async fn load_old(&self, id: &KeyIdentifier) -> Result<Option<Secret>> {
        if !self.has_old(id).await? {
            return Ok(None);
        }
        let name = id.without_usage().unwrap_or_default().to_owned();
        with_dialog(move || {
            let found = keychain(Action::Read, OLD_SERVICE, Some(&name), &[])?;
            let found = found.filter(|passphrase| is_storable(passphrase));
            Ok(found.map(|passphrase| Secret::new(&passphrase)))
        })
        .await
    }

    #[allow(clippy::unused_self, reason = "as on other systems")]
    pub async fn delete_old(&self, id: &KeyIdentifier) -> Result<()> {
        let name = id.without_usage().unwrap_or_default().to_owned();
        with_dialog(move || delete(OLD_SERVICE, &name)).await
    }
}

fn describe(count: usize) -> Result<String> {
    let mut state = 0;
    // SAFETY: no Keychain means the default one, and only `state` is written to.
    let status = unsafe { SecKeychainGetStatus(ptr::null(), &raw mut state) };
    ensure!(
        status == 0_i32,
        "there is no login Keychain (error {status})"
    );
    items(SERVICE, None).context("the login Keychain can't be used")?;
    let saved = counted(count, "saved passphrase");
    Ok(format!("Your login Keychain works, with {saved}"))
}

/// What the Keychain calls one version of an entry's encrypted passphrase.
fn item(file: &str, version: &str) -> String {
    format!("{file}.{version}")
}

/// Every item of ours whose name starts like one of these.
fn delete_all(starts: &[String]) -> Result<()> {
    let mut ours = items(SERVICE, None)?;
    ours.retain(|name| starts.iter().any(|start| name.starts_with(start)));
    ours.iter().try_for_each(|name| delete(SERVICE, name))
}

/// The names of all entries, or only this one if it exists. Does not read them.
fn items(service: &CStr, only: Option<&str>) -> Result<Vec<String>> {
    let found = keychain(Action::Names, service, only, &[])?;
    let names = found
        .iter()
        .flat_map(|names| names.split(|byte| *byte == 0));
    // We make none without a name.
    Ok(names
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect())
}

fn delete(service: &CStr, name: &str) -> Result<()> {
    keychain(Action::Delete, service, Some(name), &[])
        .context("cannot delete from the Keychain")?;
    Ok(())
}

/// What the Keychain answers, or nothing if there is no such item.
fn keychain(
    action: Action,
    service: &CStr,
    name: Option<&str>,
    entry: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let name = name.map(CString::new).transpose()?;
    let room = if name.is_none() { SIZES.0 } else { SIZES.1 };
    let mut out = Zeroizing::new(vec![0; room]);
    // SAFETY: the texts end with a zero, the other pointers are valid for the size after them,
    // and only `out` is written to.
    let size = unsafe {
        pinentry_bio_keychain(
            action as i32,
            service.as_ptr(),
            name.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
            entry.as_ptr().cast(),
            entry.len().cast_signed(),
            out.as_mut_ptr().cast(),
            room.cast_signed(),
        )
    };
    if size == MISSING {
        return Ok(None);
    }
    let size = local_authentication::result(&out, size)?.len();
    out.truncate(size);
    Ok(Some(out))
}

/// For the whole program.
fn allow_dialogs(allowed: bool) -> Result<()> {
    // SAFETY: it only takes a number.
    let status = unsafe { SecKeychainSetUserInteractionAllowed(allowed.into()) };
    ensure!(status == 0_i32, "the Keychain gave error {status}");
    Ok(())
}

async fn with_dialog<T: Send + 'static>(
    action: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let answer = in_thread(LIMIT, action).await;
    answer.context("nobody answered the Keychain's dialog")?
}

/// Whether we are signed so that macOS lets no other code and no debugger into us.
fn is_hardened() -> bool {
    const CS_OPS_STATUS: libc::c_uint = 0;
    const CS_VALID: u32 = 0x1;
    const CS_GET_TASK_ALLOW: u32 = 0x4;
    const CS_RUNTIME: u32 = 0x1_0000;
    unsafe extern "C" {
        // From <sys/codesign.h>, in the system library.
        fn csops(
            pid: libc::pid_t,
            operation: libc::c_uint,
            result: *mut c_void,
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
    status == 0
        && flags & CS_VALID != 0
        && flags & CS_RUNTIME != 0
        && flags & CS_GET_TASK_ALLOW == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::NotApproved,
        store::{Store, ToSave},
    };

    fn key(text: &str) -> Result<KeyIdentifier> {
        KeyIdentifier::parse(text.as_bytes()).context("no identifier")
    }

    fn store(folder: &tempfile::TempDir) -> Result<Store> {
        Ok(Store {
            folder: Folder(std::fs::File::open(folder.path())?.into()),
            owner: Owner {
                uid: 1000,
                name: "alice".into(),
            },
            guard: Guard,
        })
    }

    /// Uses the real login Keychain. Our own items cause no dialog.
    #[tokio::test]
    async fn keychain_round_trip() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let store = store(&folder)?;
        let id = &key(&format!("test/{}", std::process::id()))?;
        let asker = crate::auth::request::Asker::default();
        let request = Request::new(&asker, None);
        let load = || store.load(id, &request, Rule::AnyWay, Duration::from_secs(1));
        let new = |passphrase, rule| ToSave {
            id,
            name: "Alice",
            passphrase,
            rule,
            taken: false,
        };
        let count = || -> Result<usize> {
            let mut ours = items(SERVICE, None)?;
            ours.retain(|name| name.starts_with(&entry_file(id)));
            Ok(ours.len())
        };
        assert!(!store.contains(id));
        assert!(matches!(load().await?, Outcome::Unreadable(_)));
        store.clear(id).await?;
        for text in [&b"first"[..], b"p\xc3\xa4ss %\n", &[b'x'; 255]] {
            store.save(&new(text, Rule::Nobody)).await?;
            let loaded = load().await?;
            assert!(matches!(loaded, Outcome::Secret(found) if found[..] == *text));
            assert_eq!(count()?, 1);
        }
        assert!(store.contains(id) && !store.contains(&key("test/other")?));
        assert!(store.save(&new(&[b'x'; 256], Rule::Nobody)).await.is_err());

        // Without the Keychain's part it cannot be read.
        store.guard.delete(&entry_file(id), None).await?;
        assert!(matches!(load().await?, Outcome::Unreadable(_)) && count()? == 0);

        // As it is really used. Nobody approves here, so the dialog closes after a second.
        store.save(&new(b"guarded", Rule::AnyWay)).await?;
        assert!(load().await.is_err_and(|error| error.is::<NotApproved>()));
        store.save_never(id, "Alice").await?;
        assert!(!store.contains(id) && !store.may_save(id) && count()? == 0);

        store.save(&new(b"again", Rule::Nobody)).await?;
        assert!(store.forget(&Which::Keys(vec![id.clone()])).await?);
        assert!(!store.contains(id) && store.may_save(id) && count()? == 0);
        Ok(())
    }

    /// With an item like pinentry-mac's, but our own, so that macOS does not ask.
    #[tokio::test]
    async fn finds_what_pinentry_mac_saved() -> Result<()> {
        let name = format!("test{}", std::process::id());
        let gpg = &key(&format!("n/{name}"))?;
        keychain(Action::Add, OLD_SERVICE, Some(&name), b"right")?;
        let found = Guard.load_old(gpg).await?;
        assert!(found.is_some_and(|found| found[..] == *b"right"));
        Guard.delete_old(gpg).await?;
        assert!(!Guard.has_old(gpg).await?);

        // One that another program made without a name is none of ours.
        let service = c"pinentry-bio-test";
        keychain(Action::Add, service, None, b"x")?;
        let names = items(service, None);
        keychain(Action::Delete, service, None, &[])?;
        assert_eq!(names?, Vec::<String>::new());
        Ok(())
    }

    /// As it is really used. Nobody approves here, so the dialog closes after a second.
    #[test]
    fn the_chip_opens_nothing_without_approval() -> Result<()> {
        let second = Duration::from_secs(1);
        let guarded = local_authentication::seal("name", b"secret", Rule::AnyWay, true)?;
        assert!(!guarded.windows(6).any(|part| part == b"secret"));
        let answer = local_authentication::ask_to_open("name", &guarded, "test", second);
        assert!(answer.is_err_and(|error| error.is::<NotApproved>()));

        let open =
            |name, bytes: &[u8]| local_authentication::ask_to_open(name, bytes, "test", second);
        // The second is how older versions of macOS and pinentry-bio saved.
        for quantum in [true, false] {
            let entry = local_authentication::seal("name", b"secret", Rule::Nobody, quantum)?;
            assert!(
                matches!(open("name", &entry)?, Outcome::Secret(text) if text[..] == *b"secret")
            );
            assert!(matches!(open("other", &entry)?, Outcome::Unreadable(_)));
            for size in 0..entry.len() {
                let part = entry.get(..size).unwrap_or_default();
                assert!(
                    matches!(open("name", part)?, Outcome::Unreadable(_)),
                    "{size}"
                );
            }
        }
        Ok(())
    }
}
